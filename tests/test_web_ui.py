"""正式前端（FastAPI 静态托管）与报告下载接口测试。"""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.api.app import create_app
from app.config import Settings
from app.pipeline import PrivacyPipeline

from apk_builder import SIMPLE_POLICY, build_apk
from test_pipeline import ScriptedGateway, _submit, scripted_payloads


def test_static_frontend_served_and_health(workdir):
    settings = Settings(data_dir=workdir / "data", model_api_key="", model_name="fake-model")
    app = create_app(settings, pipeline=PrivacyPipeline(settings, gateway=None))
    with TestClient(app) as c:
        r = c.get("/")
        assert r.status_code == 200
        assert "text/html" in r.headers["content-type"]
        assert "App 隐私合规自查" in r.text
        assert "/static/app.js" in r.text and "/static/style.css" in r.text
        assert c.get("/static/app.js").status_code == 200
        css = c.get("/static/style.css")
        assert css.status_code == 200 and ".clause-card" in css.text
        h = c.get("/healthz").json()
        assert h["model_configured"] is False
        # 无 Key 时提交被拒，前端据此展示提示横幅
        apk = build_apk(workdir / "x.apk")
        r = _submit(c, apk)
        assert r.status_code == 503 and r.json()["error_code"] == "MODEL_NOT_CONFIGURED"


def test_result_titles_remediation_and_report_download(workdir):
    apk = build_apk(workdir / "sample.apk", entries={"assets/privacy_policy.txt": SIMPLE_POLICY.encode("utf-8")})
    settings = Settings(data_dir=workdir / "data", model_api_key="test-key", model_name="fake-model")
    gw = ScriptedGateway(settings, scripted_payloads())
    app = create_app(settings, pipeline=PrivacyPipeline(settings, gateway=gw))
    with TestClient(app) as c:
        r = _submit(c, apk)
        assert r.status_code == 202, r.text
        tid = r.json()["task_id"]
        body = c.get(f"/api/tasks/{tid}/result").json()
        rows = {x["clause_id"]: x for x in body["results"]}
        # 每行都带条款标题（报告与前端共用同一份 CLAUSE_TITLES）
        assert len(body["results"]) == 31
        assert all(x["title"] for x in body["results"])
        assert rows["2-01"]["title"] == "申请权限或信息项未在政策中声明"
        # FR-12：违规项带模板整改句，非违规项为空
        assert rows["2-01"]["verdict"] == "violation"
        assert "建议在隐私政策" in rows["2-01"]["remediation"] and "通讯录" in rows["2-01"]["remediation"]
        assert rows["3-09"]["remediation"].startswith("建议在政策中写明")
        assert rows["1-01"]["remediation"] == ""
        assert rows["1-03"]["remediation"] == ""

        # 报告下载：HTML 内联预览 / 附件下载 / Markdown 下载
        inline = c.get(f"/api/tasks/{tid}/report/html?inline=1")
        assert inline.status_code == 200
        assert "text/html" in inline.headers["content-type"]
        assert "App 隐私合规自查报告" in inline.text
        assert "attachment" not in inline.headers.get("content-disposition", "")
        att = c.get(f"/api/tasks/{tid}/report/html")
        assert att.status_code == 200 and "attachment" in att.headers.get("content-disposition", "")
        md = c.get(f"/api/tasks/{tid}/report/md")
        assert md.status_code == 200 and "markdown" in md.headers["content-type"]
        assert "# App 隐私合规自查报告" in md.text
        # 不支持的格式 / 不存在的任务
        assert c.get(f"/api/tasks/{tid}/report/pdf").status_code == 400
        miss = c.get("/api/tasks/task_does_not_exist/report/html")
        assert miss.status_code == 404 and miss.json()["error_code"] == "TASK_NOT_FOUND"


def test_result_exposes_ai_extraction_audit(workdir):
    """前端"AI 证据抽取明细"面板的数据源：模型名、每次投票的有效性、token 与成本。"""
    apk = build_apk(workdir / "sample.apk", entries={"assets/privacy_policy.txt": SIMPLE_POLICY.encode("utf-8")})
    settings = Settings(data_dir=workdir / "data", model_api_key="test-key", model_name="fake-model")
    gw = ScriptedGateway(settings, scripted_payloads())
    app = create_app(settings, pipeline=PrivacyPipeline(settings, gateway=gw))
    with TestClient(app) as c:
        r = _submit(c, apk)
        assert r.status_code == 202, r.text
        tid = r.json()["task_id"]
        ai = c.get(f"/api/tasks/{tid}/result").json()["ai"]
        assert ai["model_name"] == "fake-model"
        assert ai["prompt_version"]
        assert ai["clause_count"] == 12
        assert ai["calls"] == 36 == len(ai["votes"])
        assert ai["tokens_in"] == 36 * 1200 and ai["tokens_out"] == 36 * 180
        assert 0 < ai["cost_estimate"] < 0.6
        assert ai["latency_ms"] is not None
        by = {}
        for v in ai["votes"]:
            by.setdefault(v["clause_id"], []).append(v)
        assert len(by) == 12
        assert all(len(vs) == 3 and [x["vote_index"] for x in vs] == [0, 1, 2] for vs in by.values())
        assert all(v["valid"] and v["confidence"] is not None for v in ai["votes"])


def test_upload_ui_has_progress_and_dynamic_limit(workdir):
    """大文件上传：前端有进度条元素；上限读自 /healthz，不再写死 100 MB。"""
    settings = Settings(data_dir=workdir / "data", model_api_key="", model_name="fake-model")
    app = create_app(settings, pipeline=PrivacyPipeline(settings, gateway=None))
    with TestClient(app) as c:
        html = c.get("/").text
        assert 'id="uploadProgress"' in html and 'id="uploadBar"' in html and 'id="uploadText"' in html
        assert "最大 500 MB" in html
        js = c.get("/static/app.js").text
        assert "xhr.upload.onprogress" in js and "XMLHttpRequest" in js
        assert "max_apk_bytes" in js and "100 * 1024 * 1024" not in js
        css = c.get("/static/style.css").text
        assert ".upload-progress" in css
        h = c.get("/healthz").json()
        assert h["max_apk_mb"] == 500 and h["max_apk_bytes"] == 500 * 1024 * 1024


def test_frontend_assets_are_revalidated_not_heuristic_cached(workdir):
    """首页与静态资源必须带 Cache-Control: no-cache，升级后浏览器不能盲用旧版 JS 的过期上限提示。"""
    settings = Settings(data_dir=workdir / "data", model_api_key="", model_name="fake-model")
    app = create_app(settings, pipeline=PrivacyPipeline(settings, gateway=None))
    with TestClient(app) as c:
        for path in ("/", "/static/app.js", "/static/style.css"):
            r = c.get(path)
            assert r.status_code == 200
            assert r.headers.get("cache-control") == "no-cache", path
        # 带 ETag 条件请求可拿到 304，未变更时不重复传输正文
        etag = c.get("/static/app.js").headers["etag"]
        r = c.get("/static/app.js", headers={"If-None-Match": etag})
        assert r.status_code == 304
