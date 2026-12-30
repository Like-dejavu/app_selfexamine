from __future__ import annotations

import hashlib
import io
import os
import zipfile

import pytest
from fastapi.testclient import TestClient

from app.api.app import create_app
from app.config import Settings
from app.domain.result import ClauseResult
from app.services.task_service import utcnow


def make_apk(names=("AndroidManifest.xml",)):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for n in names:
            zf.writestr(n, b"binary-xml-placeholder")
    return buf.getvalue()


def make_apk_entries(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for n, data in entries.items():
            zf.writestr(n, data)
    return buf.getvalue()


APK = make_apk()


class GoodPipeline:
    """模拟完整流水线：写结论、证据、报告并置 done。"""

    def __init__(self):
        self.calls = []

    def run(self, service, task_id):
        self.calls.append(task_id)
        service.mark_stage(task_id, "judging", 82)
        service.clear_evidence(task_id)
        e1 = service.add_evidence(task_id, "2-01", subject="contacts", declared=False, quote="不会收集通讯录",
                                  char_start=0, char_end=7, chunk_id="c1", confidence=0.4, ref="e1")
        service.add_evidence(task_id, "2-01", subject="contacts", declared=True, quote="我们收集通讯录",
                             char_start=10, char_end=18, chunk_id="c2", confidence=0.3, excluded=True,
                             exclude_reason="NEGATION", ref="e2")
        service.save_results(task_id, [
            ClauseResult(task_id, "1-01", "A", "compliant", "OK", "政策文本存在", evidence_ids=["e-101"],
                         confidence=0.9, decided_at=utcnow()),
            ClauseResult(task_id, "2-01", "A", "violation", "UNDECLARED_SUBJECT", "清单收集通讯录，政策未声明。",
                         missing_subjects=["contacts"], evidence_ids=["rule:2-01:UNDECLARED_SUBJECT", "e1"],
                         confidence=1.0, decided_at=utcnow()),
            ClauseResult(task_id, "3-06", "B", "clue_found", "MISSING_ELEMENT", "发现线索（待人工确认）：未说明账号注销",
                         confidence=0.8, evidence_ids=["e-306"], decided_at=utcnow()),
            ClauseResult(task_id, "4-02", "C", "not_covered", "REQUIRES_DYNAMIC_TEST", "需动态测试/人工核查，本工具不覆盖",
                         confidence=None, decided_at=utcnow()),
        ])
        rd = service.reports_dir
        (rd / f"{task_id}.html").write_text("<html>report</html>", encoding="utf-8")
        (rd / f"{task_id}.md").write_text("# report", encoding="utf-8")
        service.save_report(task_id, "html", str(rd / f"{task_id}.html"),
                            hashlib.sha256(b"<html>report</html>").hexdigest(), "report-1.0")
        service.save_report(task_id, "md", str(rd / f"{task_id}.md"),
                            hashlib.sha256(b"# report").hexdigest(), "report-1.0")
        service.finish(task_id)


def build(workdir, pipeline=None, api_key="test-key"):
    settings = Settings(data_dir=workdir / "data", model_api_key=api_key, model_name="fake-model")
    app = create_app(settings=settings, pipeline=pipeline)
    return app


@pytest.fixture()
def client(workdir):
    app = build(workdir, GoodPipeline())
    with TestClient(app) as c:
        yield c


def submit(client, *, apk=APK, name="demo.apk", data=None, files=None, **form):
    files = dict(files or {})
    files.setdefault("apk", (name, apk, "application/vnd.android.package-archive"))
    return client.post("/api/tasks", files=files, data=form)


def test_healthz(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["model_configured"] is True and body["rule_version"]


def test_missing_model_key_returns_503(workdir):
    app = build(workdir, GoodPipeline(), api_key="")
    with TestClient(app) as c:
        r = submit(c)
        assert r.status_code == 503 and r.json()["error_code"] == "MODEL_NOT_CONFIGURED"
        assert c.get("/healthz").json()["model_configured"] is False


def test_submit_runs_pipeline_and_status_done(client):
    r = submit(client, features="通讯录同步\n短信")
    assert r.status_code == 202
    body = r.json()
    assert body["reused"] is False and body["status"] == "pending" and body["task_id"]
    tid = body["task_id"]
    st = client.get(f"/api/tasks/{tid}").json()
    assert st["task_id"] == tid and st["status"] == "done" and st["stage"] == "done" and st["progress"] == 100
    assert st["error_code"] is None and st["model"]["name"] == "fake-model"
    assert st["created_at"] and st["finished_at"]


def test_submit_invalid_inputs(client):
    r = submit(client, apk=b"not a zip")
    assert r.status_code == 400 and r.json()["error_code"] == "APK_INVALID"
    r = submit(client, apk=make_apk(names=("classes.dex",)))
    assert r.status_code == 400 and r.json()["error_code"] == "APK_INVALID"
    r = submit(client, name="demo.txt")
    assert r.status_code == 400 and r.json()["error_code"] == "APK_INVALID"
    r = client.post("/api/tasks", data={"policy_text": "x"})
    assert r.status_code == 400 and r.json()["error_code"] == "APK_INVALID"
    r = submit(client, policy_text="字" * 50001)
    assert r.status_code == 400 and r.json()["error_code"] == "POLICY_TOO_LARGE"
    r = submit(client, files={"policy_file": ("p.exe", b"abc", "application/octet-stream")})
    assert r.status_code == 400 and r.json()["error_code"] == "POLICY_INVALID"
    # 以上失败都不应留下任务
    assert client.get("/api/tasks").json()["items"] == []


def test_paste_and_file_policy_stored(workdir):
    app = build(workdir, GoodPipeline())
    with TestClient(app) as c:
        r = submit(c, policy_text="  隐私政策全文  ", features="账号登录\n\n  ")
        tid = r.json()["task_id"]
        svc = app.state.service
        row = svc.get_task(tid)
        assert row["policy_source"] == "pasted" and row["policy_text"] == "隐私政策全文"
        assert row["features_text"] == "账号登录"
        assert row["policy_sha256"] and row["fingerprint"]

        html = "<html><head><style>.a{color:red}</style></head><body><h1>隐私政策</h1><p>我们收集通讯录。</p><script>alert(1)</script></body></html>"
        r = submit(c, files={"policy_file": ("p.html", html.encode("utf-8"), "text/html")},
                   policy_text="被忽略的粘贴文本", features="A\nB")
        tid2 = r.json()["task_id"]
        row2 = svc.get_task(tid2)
        assert row2["policy_source"] == "file"
        text = row2["policy_text"]
        assert "隐私政策" in text and "我们收集通讯录。" in text
        assert "<" not in text and "alert" not in text and "color:red" not in text
        assert row2["features_text"] == "A\nB"
        assert row2["policy_sha256"] != row["policy_sha256"]


def test_reuse_returns_200(client):
    r1 = submit(client, features="通讯录同步")
    tid = r1.json()["task_id"]
    r2 = submit(client, features="通讯录同步")
    assert r2.status_code == 200
    body = r2.json()
    assert body["reused"] is True and body["status"] == "done" and body["task_id"] == tid
    items = client.get("/api/tasks").json()["items"]
    assert [i["id"] for i in items] == [tid]
    assert items[0]["degraded"] is False


def test_list_tasks_pagination(client):
    ids = [submit(client, apk=make_apk(("AndroidManifest.xml", f"res/{i}.txt"))).json()["task_id"] for i in range(3)]
    page = client.get("/api/tasks?limit=2&offset=0").json()["items"]
    assert len(page) == 2
    rest = client.get("/api/tasks?limit=2&offset=2").json()["items"]
    assert len(rest) == 1
    assert {i["id"] for i in page + rest} == set(ids)


def test_result_and_evidence_endpoints(client):
    tid = submit(client).json()["task_id"]
    r = client.get(f"/api/tasks/{tid}/result")
    assert r.status_code == 200
    view = r.json()
    assert view["task_id"] == tid and view["counts"]["total"] == 4 and view["counts"]["violation"] == 1
    assert view["plain_summary"]["headline"] == "这个 App 声明申请 0 项权限、用了 0 类第三方 SDK；有 1 处隐私政策没写清楚。"
    assert any(x["clause_id"] == "2-01" and x["missing_subjects"] == ["contacts"] for x in view["results"])

    ev = client.get(f"/api/tasks/{tid}/evidence").json()
    assert len(ev["items"]) == 2
    only = client.get(f"/api/tasks/{tid}/evidence", params={"clause_id": "2-01"}).json()
    assert len(only["items"]) == 2
    assert only["clause_id"] == "2-01"
    assert client.get(f"/api/tasks/{tid}/evidence", params={"clause_id": "9-99"}).json()["items"] == []


def test_report_endpoint(client):
    tid = submit(client).json()["task_id"]
    r = client.post(f"/api/tasks/{tid}/report", json={"formats": ["html", "md"]})
    assert r.status_code == 200
    body = r.json()
    assert set(body["files"]) == {"html", "md"} and body["template_version"] == "report-1.0"
    assert all(len(v) == 64 for v in body["sha256"].values())
    assert body["files"]["md"].endswith(f"{tid}.md")
    r1 = client.post(f"/api/tasks/{tid}/report", json={"formats": ["html"]})
    assert r1.status_code == 200 and set(r1.json()["files"]) == {"html"}
    r2 = client.post(f"/api/tasks/{tid}/report")
    assert r2.status_code == 200 and set(r2.json()["files"]) == {"html", "md"}
    bad = client.post(f"/api/tasks/{tid}/report", json={"formats": ["pdf"]})
    assert bad.status_code == 400 and bad.json()["error_code"] == "FORMAT_INVALID"


def test_report_requires_done_task(workdir):
    app = build(workdir, None)
    with TestClient(app) as c:
        tid = submit(c).json()["task_id"]
        assert c.get(f"/api/tasks/{tid}").json()["status"] == "failed"
        r = c.post(f"/api/tasks/{tid}/report", json={"formats": ["html"]})
        assert r.status_code == 409 and r.json()["error_code"] == "TASK_NOT_DONE"


def test_not_found_errors(client):
    for method, url in [("get", "/api/tasks/nope"), ("get", "/api/tasks/nope/result"), ("get", "/api/tasks/nope/evidence"),
                        ("post", "/api/tasks/nope/report")]:
        r = getattr(client, method)(url)
        assert r.status_code == 404
        body = r.json()
        assert body["error_code"] == "TASK_NOT_FOUND" and body["task_id"] == "nope" and body["message"]


# ── APK 上传上限（MAX_APK_MB，默认 500）与流式落盘 ────────────────────────────

def test_healthz_exposes_apk_limit(client):
    body = client.get("/healthz").json()
    assert body["max_apk_mb"] == 500 and body["max_apk_bytes"] == 500 * 1024 * 1024


def test_settings_apk_caps_from_env(monkeypatch):
    monkeypatch.setenv("MAX_APK_MB", "1024")
    monkeypatch.setenv("MAX_DEX_MB", "32")
    s = Settings.from_env()
    assert s.max_apk_mb == 1024 and s.max_dex_mb == 32
    # 非正整数回退默认值，服务仍能启动
    for bad in ("abc", "0", "-5", "1.5", ""):
        monkeypatch.setenv("MAX_APK_MB", bad)
        monkeypatch.setenv("MAX_DEX_MB", bad)
        s = Settings.from_env()
        assert s.max_apk_mb == 500 and s.max_dex_mb == 64


def test_apk_over_configured_limit_is_rejected_without_residue(workdir):
    settings = Settings(data_dir=workdir / "data", model_api_key="test-key", model_name="fake-model", max_apk_mb=1)
    app = create_app(settings=settings, pipeline=GoodPipeline())
    with TestClient(app) as c:
        assert c.get("/healthz").json()["max_apk_bytes"] == 1024 * 1024
        big = make_apk_entries({
            "AndroidManifest.xml": b"binary-xml-placeholder",
            "assets/blob.bin": os.urandom(1024 * 1024 + 2048),  # 不可压缩，确保 zip 本身超过 1 MB
        })
        assert len(big) > 1024 * 1024
        r = submit(c, apk=big)
        assert r.status_code == 400
        body = r.json()
        assert body["error_code"] == "APK_INVALID" and "超过 1 MB 上限" in body["message"]
        assert c.get("/api/tasks").json()["items"] == []
        uploads = app.state.service.uploads_dir
        assert list(uploads.iterdir()) == []  # 无残留暂存文件 / 最终文件


def test_apk_limit_is_configurable_and_streaming_save_is_byte_exact(workdir):
    settings = Settings(data_dir=workdir / "data", model_api_key="test-key", model_name="fake-model", max_apk_mb=2)
    app = create_app(settings=settings, pipeline=GoodPipeline())
    with TestClient(app) as c:
        big = make_apk_entries({
            "AndroidManifest.xml": b"binary-xml-placeholder",
            "assets/blob.bin": os.urandom(1024 * 1024 + 2048),
        })
        assert 1024 * 1024 < len(big) < 2 * 1024 * 1024
        r = submit(c, apk=big)
        assert r.status_code == 202, r.text
        assert r.json()["reused"] is False
        sha = hashlib.sha256(big).hexdigest()
        uploads = app.state.service.uploads_dir
        saved = uploads / f"{sha}.apk"
        assert saved.is_file() and saved.stat().st_size == len(big)
        assert saved.read_bytes() == big
        row = app.state.service.get_task(r.json()["task_id"])
        assert row["apk_sha256"] == sha and row["apk_size"] == len(big)
        assert [p.name for p in uploads.iterdir()] == [f"{sha}.apk"]  # 没有 .part 残留
        # 同内容再次提交：命中复用，不产生重复文件
        r2 = submit(c, apk=big)
        assert r2.status_code == 200 and r2.json()["reused"] is True
        assert [p.name for p in uploads.iterdir()] == [f"{sha}.apk"]
