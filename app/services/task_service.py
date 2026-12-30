"""任务服务：任务生命周期、持久化读写与视图拼装。

流水线（parse → locate_policy → chunking → extracting → validating → judging → rendering）
由注入的 `pipeline.run(service, task_id)` 驱动；本模块负责建任务、状态机、落库与查询视图。
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from ..domain.result import ClauseResult
from ..engine import RULE_VERSION

TERMINAL = ("done", "failed", "cancelled")

STAGE_PROGRESS = {
    "queued": 0,
    "parsing": 8,
    "locating_policy": 18,
    "chunking": 26,
    "extracting": 40,
    "validating": 68,
    "judging": 82,
    "rendering": 92,
    "done": 100,
    "failed": 100,
    "cancelled": 100,
}


class Pipeline(Protocol):
    def run(self, service: "TaskService", task_id: str) -> None:  # pragma: no cover - protocol
        ...


class PipelineNotReady(RuntimeError):
    """流水线模块尚未就绪（占位实现抛出）。"""


class _UnimplementedPipeline:
    def run(self, service: "TaskService", task_id: str) -> None:
        raise PipelineNotReady("M1-M4/M6 尚未接入，任务已受理但无法继续")


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class TaskService:
    def __init__(
        self,
        db,
        data_dir: str | Path,
        pipeline: Pipeline | None = None,
        *,
        rule_version: str = RULE_VERSION,
        prompt_version: str = "prompt-v1.0",
        model_name: str = "",
        clock=utcnow,
    ):
        self.db = db
        self.data_dir = Path(data_dir)
        self.uploads_dir = self.data_dir / "uploads"
        self.reports_dir = self.data_dir / "reports"
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.pipeline: Pipeline = pipeline or _UnimplementedPipeline()
        self.rule_version = rule_version
        self.prompt_version = prompt_version
        self.model_name = model_name
        self.clock = clock
        self._run_lock = threading.Lock()

    # ------------------------------------------------------------------ create
    def fingerprint(self, apk_sha256: str, policy_sha256: str | None, features_text: str | None) -> str:
        raw = "|".join([
            apk_sha256,
            policy_sha256 or "auto",
            (features_text or "").strip(),
            self.prompt_version,
            self.rule_version,
        ])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def save_upload(self, sha256: str, data: bytes | None = None, *, file_path: Path | None = None) -> Path:
        """把 APK 落到 uploads/{sha256}.apk（内容寻址）。

        - 传入 `file_path` 时优先 `os.replace` 原子改名（上传暂存文件与最终文件同目录、同卷）；
          跨卷或目标被占用时退化为流式复制到同目录临时文件后再改名。
        - 暂存文件在函数返回后不再存在；目标已存在（同内容）时直接复用并清理暂存文件。
        - 传入 `data` 时保持旧的直接写字节行为（单测与内部调用使用）。
        """
        path = self.uploads_dir / f"{sha256}.apk"
        if file_path is not None:
            tmp = Path(file_path)
            if path.exists():
                tmp.unlink(missing_ok=True)
                return path
            try:
                os.replace(tmp, path)
                return path
            except OSError:
                pass
            copy_tmp = self.uploads_dir / f".{uuid.uuid4().hex}.copy"
            try:
                with open(tmp, "rb") as src, open(copy_tmp, "wb") as dst:
                    shutil.copyfileobj(src, dst, 1024 * 1024)
                os.replace(copy_tmp, path)
            finally:
                copy_tmp.unlink(missing_ok=True)
                tmp.unlink(missing_ok=True)
            return path
        if not path.exists():
            # 内容寻址：同名即同内容，直接落最终文件（避免 Windows 上 rename 占用冲突）
            path.write_bytes(data if data is not None else b"")
        return path

    def create_task(
        self,
        *,
        filename: str,
        sha256: str,
        size: int,
        data: bytes | None = None,
        file_path: Path | None = None,
        policy_source: str = "auto",
        policy_text: str | None = None,
        features_text: str | None = None,
    ) -> tuple[str, bool]:
        """建任务并落盘；命中同指纹的已完成任务时直接复用。返回 (task_id, reused)。"""
        policy_sha = _sha256_text(policy_text) if policy_text else None
        fp = self.fingerprint(sha256, policy_sha, features_text)
        if policy_source == "auto":
            # auto 模式下政策文本由包内定位决定，指纹不含政策文本
            fp = self.fingerprint(sha256, None, features_text)
        old = self.db.query_one(
            "SELECT id FROM task WHERE fingerprint = ? AND status = 'done' ORDER BY created_at DESC LIMIT 1",
            (fp,),
        )
        if old:
            return old["id"], True
        self.save_upload(sha256, data, file_path=file_path)
        task_id = uuid.uuid4().hex[:16]
        self.db.execute(
            """INSERT INTO task (id, apk_filename, apk_sha256, apk_size, policy_source, policy_sha256, policy_text,
                                 features_text, status, stage, progress, rule_version, prompt_version, model_name,
                                 created_at, fingerprint)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                task_id, filename, sha256, size, policy_source, policy_sha, policy_text,
                features_text, "pending", "queued", 0, self.rule_version, self.prompt_version,
                self.model_name or None, self.clock(), fp,
            ),
        )
        return task_id, False

    # ----------------------------------------------------------------- queries
    def get_task(self, task_id: str) -> dict | None:
        return self.db.query_one("SELECT * FROM task WHERE id = ?", (task_id,))

    def list_tasks(self, limit: int = 50, offset: int = 0) -> list[dict]:
        rows = self.db.query_all(
            "SELECT id, apk_filename, apk_sha256, apk_size, status, stage, progress, degraded, "
            "created_at, finished_at FROM task ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
        return [self._public_task(r) for r in rows]

    def _public_task(self, row: dict) -> dict:
        out = dict(row)
        out.setdefault("degraded", 0)
        out["degraded"] = bool(out.get("degraded"))
        return out

    # ------------------------------------------------------------ state machine
    def _set_stage(self, task_id: str, stage: str, progress: int | None = None, **extra: Any) -> None:
        fields: dict[str, Any] = {"stage": stage, "progress": STAGE_PROGRESS.get(stage, 0) if progress is None else progress}
        fields.update(extra)
        self.db.update("task", task_id, **fields)

    def mark_stage(self, task_id: str, stage: str, progress: int | None = None) -> None:
        self._set_stage(task_id, stage, progress)

    def finish(self, task_id: str, *, degraded: bool = False, tokens_in: int = 0, tokens_out: int = 0,
               cost_estimate: float | None = None) -> None:
        task = self.get_task(task_id) or {}
        created = task.get("created_at")
        latency = None
        if created:
            try:
                latency = int((datetime.fromisoformat(self.clock()) - datetime.fromisoformat(created)).total_seconds() * 1000)
            except ValueError:
                latency = None
        fields: dict[str, Any] = {
            "status": "done", "stage": "done", "progress": 100, "finished_at": self.clock(),
            "degraded": 1 if degraded else 0, "error_code": None, "error_message": None,
            "tokens_in": tokens_in, "tokens_out": tokens_out, "latency_ms": latency,
        }
        if cost_estimate is not None:
            fields["cost_estimate"] = cost_estimate
        self.db.update("task", task_id, **fields)

    def fail(self, task_id: str, error_code: str, error_message: str = "") -> None:
        self.db.update(
            "task", task_id, status="failed", stage="failed", error_code=error_code,
            error_message=(error_message or "")[:1000], finished_at=self.clock(),
        )

    def run_task(self, task_id: str) -> None:
        """执行一次流水线；任何异常都落到 failed 终态，不让任务悬空。"""
        task = self.get_task(task_id)
        if not task or task["status"] in TERMINAL:
            return
        with self._run_lock:
            self.db.update("task", task_id, status="running", stage="parsing", progress=STAGE_PROGRESS["parsing"])
            try:
                self.pipeline.run(self, task_id)
            except PipelineNotReady as exc:
                self.fail(task_id, "PIPELINE_NOT_READY", str(exc))
            except Exception as exc:  # noqa: BLE001 - 兜底为终态
                self.fail(task_id, "INTERNAL_ERROR", f"{type(exc).__name__}: {exc}")

    # ------------------------------------------------------------- persistence
    def set_facts(self, task_id: str, facts: Any, policy_meta: dict | None = None) -> None:
        """落库 ApkFacts（dataclass 或原始 dict）。"""
        blob = asdict(facts) if hasattr(facts, "__dataclass_fields__") else facts
        fields: dict[str, Any] = {"facts_json": json.dumps(blob, ensure_ascii=False)}
        if policy_meta is not None:
            fields["policy_meta_json"] = json.dumps(policy_meta, ensure_ascii=False)
        self.db.update("task", task_id, **fields)

    def load_facts(self, task_id: str) -> dict:
        task = self.get_task(task_id)
        if not task:
            return {}
        try:
            return json.loads(task.get("facts_json") or "{}")
        except json.JSONDecodeError:
            return {}

    def save_results(self, task_id: str, results: list[ClauseResult]) -> None:
        """整体替换某任务的条款结论（重算覆盖旧值）。"""
        self.db.execute("DELETE FROM clause_result WHERE task_id = ?", (task_id,))
        rows = []
        for r in results:
            refs = [e for e in r.evidence_ids if isinstance(e, str)]
            rows.append((
                task_id, r.clause_id, r.clause_class, r.verdict, r.reason_code, r.display_text,
                r.confidence, json.dumps({"rule_factor": r.rule_factor}, ensure_ascii=False),
                json.dumps([asdict(c) for c in r.missing_categories], ensure_ascii=False),
                json.dumps(refs, ensure_ascii=False), self.rule_version, r.decided_at or self.clock(),
                json.dumps(list(r.missing_subjects), ensure_ascii=False), r.prompt_version or "",
            ))
        self.db.executemany(
            """INSERT INTO clause_result (task_id, clause_id, clause_class, verdict, reason_code, display_text,
                   confidence, rule_factor_json, missing_categories_json, evidence_refs_json, rule_version,
                   decided_at, missing_subjects_json, prompt_version)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            rows,
        )

    def add_evidence(
        self, task_id: str, clause_id: str, *, subject: str = "", declared: bool = False, quote: str = "",
        char_start: int | None = None, char_end: int | None = None, chunk_id: str | None = None,
        confidence: float | None = None, excluded: bool = False, exclude_reason: str | None = None,
        ref: str = "", section: str = "",
    ) -> int:
        return self.db.execute(
            """INSERT INTO evidence (task_id, clause_id, subject, declared, quote, char_start, char_end, chunk_id,
                                     confidence, excluded, exclude_reason, ref, section)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (task_id, clause_id, subject, 1 if declared else 0, quote, char_start, char_end, chunk_id,
             confidence, 1 if excluded else 0, exclude_reason, ref, section),
        )

    def clear_evidence(self, task_id: str) -> None:
        self.db.execute("DELETE FROM evidence WHERE task_id = ?", (task_id,))

    def save_extraction(
        self, task_id: str, clause_id: str, vote_index: int, raw: dict, *, valid: bool,
        rule_failed: str | None = None, confidence: float | None = None, prompt_version: str | None = None,
        tokens_in: int = 0, tokens_out: int = 0, latency_ms: int | None = None,
    ) -> int:
        return self.db.execute(
            """INSERT INTO clause_extraction (task_id, clause_id, vote_index, raw_json, valid, rule_failed,
                   confidence, model_name, prompt_version, tokens_in, tokens_out, latency_ms, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (task_id, clause_id, vote_index, json.dumps(raw, ensure_ascii=False), 1 if valid else 0,
             rule_failed, confidence, self.model_name or None, prompt_version or self.prompt_version,
             tokens_in, tokens_out, latency_ms, self.clock()),
        )

    def save_report(self, task_id: str, fmt: str, path: str, sha256: str, template_version: str) -> None:
        self.db.execute(
            """INSERT INTO report (task_id, format, path, sha256, template_version, generated_at)
               VALUES (?,?,?,?,?,?)
               ON CONFLICT(task_id, format) DO UPDATE SET path=excluded.path, sha256=excluded.sha256,
                   template_version=excluded.template_version, generated_at=excluded.generated_at""",
            (task_id, fmt, path, sha256, template_version, self.clock()),
        )

    # ------------------------------------------------------------------ views
    def task_view(self, task_id: str) -> dict | None:
        t = self.get_task(task_id)
        if not t:
            return None
        facts = self._facts(t)
        timings = {"parse_ms": facts.get("parse_ms", 0)} if facts else {}
        return {
            "task_id": t["id"],
            "status": t["status"],
            "stage": t["stage"],
            "progress": t["progress"],
            "degraded": bool(t["degraded"]),
            "error_code": t["error_code"],
            "error_message": t["error_message"],
            "timings": timings,
            "model": {
                "name": t["model_name"],
                "prompt_version": t["prompt_version"],
                "rule_version": t["rule_version"],
            },
            "created_at": t["created_at"],
            "finished_at": t["finished_at"],
        }

    def _facts(self, task: dict) -> dict:
        try:
            outer = json.loads(task.get("facts_json") or "{}")
        except json.JSONDecodeError:
            return {}
        # 兼容 set_facts(asdict(ApkFacts)) 与 {"facts": {...}} 两种形态
        if isinstance(outer, dict) and "meta" in outer:
            return outer
        if isinstance(outer, dict) and "facts" in outer:
            return outer["facts"] or {}
        return outer if isinstance(outer, dict) else {}

    def result_view(self, task_id: str) -> dict | None:
        t = self.get_task(task_id)
        if not t:
            return None
        try:
            from ..report.builder import CLAUSE_TITLES as _CLAUSE_TITLES
        except Exception:
            _CLAUSE_TITLES = {}
        rows = self.db.query_all("SELECT * FROM clause_result WHERE task_id = ? ORDER BY clause_id", (task_id,))
        facts = self._facts(t)
        results = []
        for row in rows:
            rf = json.loads(row["rule_factor_json"] or "{}")
            results.append({
                "clause_id": row["clause_id"],
                "title": _CLAUSE_TITLES.get(row["clause_id"], ""),
                "clause_class": row["clause_class"],
                "verdict": row["verdict"],
                "reason_code": row["reason_code"],
                "confidence": row["confidence"],
                "rule_factor": rf.get("rule_factor", rf.get("value", 1.0)),
                "display_text": row["display_text"],
                "missing_subjects": json.loads(row["missing_subjects_json"] or "[]"),
                "missing_categories": json.loads(row["missing_categories_json"] or "[]"),
                "evidence_refs": json.loads(row["evidence_refs_json"] or "[]"),
                "decided_at": row["decided_at"],
            })
        # FR-12 开发者整改清单：违规项附带模板拼装的整改句（不调模型），前端可直接复制。
        try:
            from ..report.builder import ReportBuilder
            _rb = ReportBuilder()
            for _r in results:
                _r["remediation"] = _rb.remediation(_r) if _r["verdict"] == "violation" else ""
        except Exception:
            for _r in results:
                _r.setdefault("remediation", "")
        counts = {
            "total": len(results),
            "judged": sum(1 for r in results if r["clause_class"] == "A"),
            "clue": sum(1 for r in results if r["clause_class"] == "B"),
            "not_covered": sum(1 for r in results if r["clause_class"] == "C"),
            "violation": sum(1 for r in results if r["verdict"] == "violation"),
            "compliant": sum(1 for r in results if r["verdict"] == "compliant"),
            "undetermined": sum(1 for r in results if r["verdict"] == "undetermined"),
            "clue_absent": sum(1 for r in results if r["verdict"] == "clue_absent"),
            "clue_present": sum(1 for r in results if r["verdict"] == "clue_found"),
        }
        policy = facts.get("policy") or {}
        meta = facts.get("meta") or {}
        perms = [(p or {}).get("name", "") for p in facts.get("permissions", []) if (p or {}).get("name")]
        sdk_cats: dict[str, set[str]] = {}
        for hit in facts.get("sdk_candidates", []):
            name = hit.get("category_name") or hit.get("category_id") or ""
            sdk_cats.setdefault(name, set()).update(hit.get("matched_patterns") or [])
        manifest = {
            "permissions_requested": perms,
            "sdk_categories": [{"category": k, "packages": sorted(v)} for k, v in sdk_cats.items()],
        }
        boundary = "本工具不运行 App、不抓包；31 项检查里有 19 项它不检查。"
        if results or perms or sdk_cats or facts:
            k = counts["violation"]
            headline = f"这个 App 声明申请 {len(perms)} 项权限、用了 {len(sdk_cats)} 类第三方 SDK；有 {k} 处隐私政策没写清楚。"
            points = [r["display_text"] for r in results if r["verdict"] == "violation"]
        else:
            headline = "任务尚未生成结论。"
            points = []
        result_meta = {
            "rule_version": t["rule_version"],
            "prompt_version": t["prompt_version"],
            "model_name": t["model_name"],
            "degraded": bool(t["degraded"]),
            "policy_source": t["policy_source"],
            "policy": {
                "found": bool(policy.get("found", False)),
                "url_hints": policy.get("url_hints", []),
                "static_completeness": meta.get("static_completeness", ""),
            },
        }
        # ---- AI 证据抽取审计（FR-03/FR-09）：每次模型调用的模型名、三次投票、token、耗时全部可见
        ai_rows = self.db.query_all(
            "SELECT clause_id, vote_index, valid, rule_failed, confidence, tokens_in, tokens_out, latency_ms, model_name "
            "FROM clause_extraction WHERE task_id = ? ORDER BY clause_id, vote_index",
            (task_id,),
        )
        ai = {
            "model_name": t["model_name"],
            "prompt_version": t["prompt_version"],
            "clause_count": len({r["clause_id"] for r in ai_rows}),
            "calls": len(ai_rows),
            "tokens_in": t["tokens_in"] or 0,
            "tokens_out": t["tokens_out"] or 0,
            "cost_estimate": t["cost_estimate"] or 0.0,
            "latency_ms": t["latency_ms"],
            "votes": [
                {
                    "clause_id": r["clause_id"],
                    "vote_index": r["vote_index"],
                    "valid": bool(r["valid"]),
                    "rule_failed": r["rule_failed"],
                    "confidence": r["confidence"],
                    "tokens_in": r["tokens_in"] or 0,
                    "tokens_out": r["tokens_out"] or 0,
                    "latency_ms": r["latency_ms"],
                }
                for r in ai_rows
            ],
        }
        return {
            "task_id": task_id,
            "status": t["status"],
            "meta": result_meta,
            "ai": ai,
            "manifest": manifest,
            "counts": counts,
            "plain_summary": {"headline": headline, "points": points, "boundary": boundary},
            "results": results,
        }

    def evidence_view(self, task_id: str, clause_id: str | None = None) -> dict | None:
        if not self.get_task(task_id):
            return None
        sql = "SELECT * FROM evidence WHERE task_id = ?"
        params: list[Any] = [task_id]
        if clause_id:
            sql += " AND clause_id = ?"
            params.append(clause_id)
        sql += " ORDER BY id"
        items = []
        for row in self.db.query_all(sql, params):
            items.append({
                "id": row["id"],
                "ref": row["ref"],
                "clause_id": row["clause_id"],
                "subject": row["subject"],
                "declared": bool(row["declared"]),
                "quote": row["quote"],
                "section": row["section"],
                "char_start": row["char_start"],
                "char_end": row["char_end"],
                "chunk_id": row["chunk_id"],
                "confidence": row["confidence"],
                "excluded": bool(row["excluded"]),
                "exclude_reason": row["exclude_reason"],
                "status": "excluded" if row["excluded"] else "active",
            })
        return {"task_id": task_id, "clause_id": clause_id, "items": items}

    def reports(self, task_id: str) -> dict[str, dict]:
        rows = self.db.query_all("SELECT * FROM report WHERE task_id = ?", (task_id,))
        return {r["format"]: r for r in rows}
