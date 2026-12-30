"""FastAPI 应用（概要设计 §5 接口）。"""

from __future__ import annotations

from contextlib import asynccontextmanager
import hashlib
import html as html_lib
import re
import uuid
import zipfile
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, FastAPI, File, Form, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from ..config import Settings
from ..services import TaskService
from ..storage import Database

_UPLOAD_CHUNK = 1024 * 1024  # 上传流式读取的块大小（字节）
MAX_POLICY_CHARS = 50_000
_WEB_DIR = Path(__file__).resolve().parent.parent / "web"
_POLICY_EXTS = {".txt", ".md", ".html", ".htm"}
_TAG_RE = re.compile(r"<[^>]+>")
_SCRIPT_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1\s*>", re.IGNORECASE | re.DOTALL)


def _err(status_code: int, code: str, message: str, task_id: str | None = None) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"error_code": code, "message": message, "task_id": task_id})


def _html_to_text(raw: str) -> str:
    raw = _SCRIPT_RE.sub(" ", raw)
    raw = re.sub(r"<(br|/p|/div|/li|/h[1-6])\b[^>]*>", "\n", raw, flags=re.IGNORECASE)
    text = html_lib.unescape(_TAG_RE.sub(" ", raw))
    lines = [re.sub(r"[ \t\r\f\v]+", " ", ln).strip() for ln in text.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def _valid_apk(filename: str, path: Path, size: int, max_bytes: int, max_mb: int) -> str | None:
    """校验已落盘的 APK；返回错误信息，合法返回 None。

    只看文件名、大小、魔数、ZIP 目录（不解压），因此大文件也不会占用额外内存。
    """
    if not filename or not filename.lower().endswith(".apk"):
        return "仅接受 .apk 文件"
    if size <= 0:
        return "文件为空"
    if size > max_bytes:
        return f"APK 超过 {max_mb} MB 上限"
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
    except OSError:
        return "上传文件读取失败"
    if magic != b"PK\x03\x04":
        return "文件魔数不是 ZIP（PK\\x03\\x04）"
    try:
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
    except (zipfile.BadZipFile, OSError):
        return "文件不是合法 ZIP 归档"
    if "AndroidManifest.xml" not in names:
        return "归档内没有 AndroidManifest.xml，不是有效 APK"
    return None


class ReportRequest(BaseModel):
    formats: list[str] = ["html", "md"]


_DEFAULT_PIPELINE = object()


class _NoCacheStaticFiles(StaticFiles):
    """静态资源每次都向服务端重新验证（ETag / Last-Modified），避免升级后浏览器继续用旧版 JS。"""

    async def get_response(self, path: str, scope: Any) -> Any:
        response = await super().get_response(path, scope)
        response.headers["Cache-Control"] = "no-cache"
        return response


def create_app(
    settings: Settings | None = None,
    *,
    pipeline: Any | None = _DEFAULT_PIPELINE,
    service: TaskService | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    db = None
    if service is None:
        db = Database(Path(settings.data_dir) / "app.db")
        if pipeline is _DEFAULT_PIPELINE:
            from ..pipeline import PrivacyPipeline

            pipeline = PrivacyPipeline(settings)
        elif pipeline is None:
            pipeline = None
        service = TaskService(
            db, settings.data_dir, pipeline,
            rule_version=settings.rule_version,
            prompt_version=settings.prompt_version,
            model_name=settings.model_name,
        )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            if db is not None:
                db.close()

    app = FastAPI(title="App 隐私合规自查工具", version="0.1.0", lifespan=lifespan)
    app.state.service = service
    app.state.settings = settings

    # 正式前端：原生 HTML/CSS/JS 单页，由 FastAPI 直接静态托管，无构建步骤。
    if _WEB_DIR.is_dir():
        app.mount("/static", _NoCacheStaticFiles(directory=_WEB_DIR), name="static")

        @app.get("/", include_in_schema=False)
        def index() -> FileResponse:
            return FileResponse(
                _WEB_DIR / "index.html",
                media_type="text/html; charset=utf-8",
                headers={"Cache-Control": "no-cache"},
            )

    def svc(request: Request) -> TaskService:
        return request.app.state.service

    # ------------------------------------------------------------------ health
    @app.get("/healthz")
    def healthz() -> dict:
        return {
            "status": "ok",
            "rule_version": settings.rule_version,
            "prompt_version": settings.prompt_version,
            "model_configured": bool(settings.model_api_key),
            "max_apk_mb": settings.max_apk_mb,
            "max_apk_bytes": settings.max_apk_mb * 1024 * 1024,
        }

    # ------------------------------------------------------------------- tasks
    @app.get("/api/tasks")
    def list_tasks(request: Request, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)) -> dict:
        return {"items": svc(request).list_tasks(limit=limit, offset=offset)}

    @app.post("/api/tasks")
    async def create_task(
        request: Request,
        background: BackgroundTasks,
        apk: UploadFile | None = File(None),
        policy_text: str | None = Form(None),
        policy_file: UploadFile | None = File(None),
        features: str | None = Form(None),
    ):
        s = svc(request)
        if not settings.model_api_key:
            return _err(503, "MODEL_NOT_CONFIGURED", "未配置模型 API Key（MODEL_API_KEY），暂不能提交分析任务。")
        if apk is None:
            return _err(400, "APK_INVALID", "缺少 apk 文件字段。")
        filename = apk.filename or ""
        if not filename or not filename.lower().endswith(".apk"):
            return _err(400, "APK_INVALID", "仅接受 .apk 文件")
        max_mb = settings.max_apk_mb
        max_bytes = max_mb * 1024 * 1024
        declared = getattr(apk, "size", None)
        if declared is not None and declared > max_bytes:
            return _err(400, "APK_INVALID", f"APK 超过 {max_mb} MB 上限")

        # 流式落盘：每次只读 1 MB，边写边算 SHA-256，不在内存里持有整包字节。
        s.uploads_dir.mkdir(parents=True, exist_ok=True)
        tmp_path = s.uploads_dir / f".{uuid.uuid4().hex}.part"
        size = 0
        try:
            digest = hashlib.sha256()
            with open(tmp_path, "wb") as out:
                while True:
                    chunk = await apk.read(_UPLOAD_CHUNK)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_bytes:
                        return _err(400, "APK_INVALID", f"APK 超过 {max_mb} MB 上限")
                    digest.update(chunk)
                    out.write(chunk)
            problem = _valid_apk(filename, tmp_path, size, max_bytes, max_mb)
            if problem:
                return _err(400, "APK_INVALID", problem)
            return await _submit(s, background, filename, digest.hexdigest(), size, tmp_path, policy_file, policy_text, features)
        finally:
            # 成功时暂存文件已被移动/复制到最终位置；失败或复用时在此清理残留。
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    async def _submit(s: TaskService, background: BackgroundTasks, filename: str, sha: str, size: int,
                      tmp_path: Path, policy_file: UploadFile | None, policy_text: str | None, features: str | None):
        """APK 已落盘并通过校验后的政策/功能文本处理与建任务（暂存文件由 create_task 迁移或最终清理）。"""
        source = "auto"
        text: str | None = None
        if policy_file is not None and policy_file.filename:
            ext = Path(policy_file.filename).suffix.lower()
            if ext not in _POLICY_EXTS:
                return _err(400, "POLICY_INVALID", "政策文件仅支持 .txt / .md / .html")
            raw_bytes = await policy_file.read()
            try:
                raw = raw_bytes.decode("utf-8-sig")
            except UnicodeDecodeError:
                raw = raw_bytes.decode("gb18030", errors="replace")
            text = _html_to_text(raw) if ext in (".html", ".htm") else raw.strip()
            if not text:
                return _err(400, "POLICY_INVALID", "政策文件解码后为空")
            source = "file"
        elif policy_text is not None and policy_text.strip():
            text = policy_text.strip()
            source = "pasted"
        if text is not None and len(text) > MAX_POLICY_CHARS:
            return _err(400, "POLICY_TOO_LARGE", f"政策文本超过 {MAX_POLICY_CHARS} 字上限（当前 {len(text)} 字）。")

        feat: str | None = None
        if features:
            lines = [ln.strip() for ln in features.splitlines() if ln.strip()]
            feat = "\n".join(lines) if lines else None

        task_id, reused = s.create_task(
            filename=filename or "upload.apk", sha256=sha, size=size, file_path=tmp_path,
            policy_source=source, policy_text=text, features_text=feat,
        )
        if reused:
            return JSONResponse(status_code=200, content={"task_id": task_id, "status": "done", "reused": True})
        background.add_task(s.run_task, task_id)
        return JSONResponse(status_code=202, content={"task_id": task_id, "status": "pending", "reused": False})

    @app.get("/api/tasks/{task_id}")
    def get_task(task_id: str, request: Request):
        view = svc(request).task_view(task_id)
        if view is None:
            return _err(404, "TASK_NOT_FOUND", "任务不存在", task_id)
        return view

    @app.get("/api/tasks/{task_id}/result")
    def get_result(task_id: str, request: Request):
        view = svc(request).result_view(task_id)
        if view is None:
            return _err(404, "TASK_NOT_FOUND", "任务不存在", task_id)
        return view

    @app.get("/api/tasks/{task_id}/evidence")
    def get_evidence(task_id: str, request: Request, clause_id: str | None = None):
        view = svc(request).evidence_view(task_id, clause_id)
        if view is None:
            return _err(404, "TASK_NOT_FOUND", "任务不存在", task_id)
        return view

    @app.post("/api/tasks/{task_id}/report")
    def make_report(task_id: str, request: Request, body: ReportRequest | None = None):
        s = svc(request)
        task = s.get_task(task_id)
        if not task:
            return _err(404, "TASK_NOT_FOUND", "任务不存在", task_id)
        if task["status"] != "done":
            return _err(409, "TASK_NOT_DONE", f"任务当前状态为 {task['status']}，完成后方可生成报告。", task_id)
        formats = (body.formats if body else ["html", "md"]) or ["html", "md"]
        unknown = [f for f in formats if f not in ("html", "md")]
        if unknown:
            return _err(400, "FORMAT_INVALID", f"不支持的报告格式：{', '.join(unknown)}")
        saved = s.reports(task_id)
        missing = [f for f in formats if f not in saved]
        if missing:
            return _err(500, "REPORT_FAILED", "报告尚未生成：" + ", ".join(missing), task_id)
        files = {f: saved[f]["path"] for f in formats}
        shas = {f: saved[f]["sha256"] for f in formats}
        tpl = saved[formats[0]]["template_version"]
        return {"task_id": task_id, "files": files, "sha256": shas, "template_version": tpl}

    @app.get("/api/tasks/{task_id}/report/{fmt}", include_in_schema=False)
    def download_report(task_id: str, fmt: str, request: Request, inline: bool = False):
        """浏览器下载/预览入口：POST /report 生成后由此取回内容（文件仅来自 reports 目录）。"""
        s = svc(request)
        if not s.get_task(task_id):
            return _err(404, "TASK_NOT_FOUND", "任务不存在", task_id)
        if fmt not in ("html", "md"):
            return _err(400, "FORMAT_INVALID", f"不支持的报告格式：{fmt}")
        saved = s.reports(task_id)
        if fmt not in saved:
            return _err(404, "REPORT_NOT_FOUND", "该格式报告尚未生成", task_id)
        path = Path(saved[fmt]["path"])
        if not path.is_file():
            return _err(404, "REPORT_NOT_FOUND", "报告文件不存在", task_id)
        if fmt == "html":
            media = "text/html; charset=utf-8"
        else:
            media = "text/markdown; charset=utf-8"
        if inline:
            return FileResponse(path, media_type=media)
        return FileResponse(path, media_type=media, filename=f"privacy-selfcheck-{task_id}.{fmt}")

    return app
