"""M2–M6 + Pipeline 端到端测试（离线：模型网关脚本化回放）。"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api.app import create_app
from app.config import Settings
from app.model_gateway import GatewayResult, ModelGateway, ModelUnavailable
from app.parser import ApkParser
from app.pipeline import PrivacyPipeline
from app.mapping import load_mappings

from apk_builder import SIMPLE_POLICY, build_apk

Q_INTRO = "本隐私政策说明我们如何收集、使用、存储和保护您的个人信息。"
Q_COLLECT = "当您使用本服务时，我们会收集您的设备型号、操作系统版本和日志信息，用于保障服务的安全稳定运行。"
Q_SHARE = "未经您的同意，我们不会向第三方共享您的个人信息，法律法规另有规定的除外。"

A_CLAUSES = ("1-01", "2-01", "2-04", "3-09", "5-01")
B_CLAUSES = ("1-03", "1-04", "3-04", "3-06", "3-08", "4-01", "6-01")


def _ev(quote, **extra):
    d = {"quote": quote, "chunk_id": "c001", "section": "隐私政策", "declared": True}
    d.update(extra)
    return d


def scripted_payloads() -> dict[str, dict]:
    base = {
        "1-01": {"verdict": "compliant", "confidence": 0.92, "reason_code": "OK", "evidence": [_ev(Q_INTRO)]},
        "2-01": {"verdict": "violation", "confidence": 0.88, "reason_code": "UNDECLARED_SUBJECT",
                 "evidence": [_ev(Q_COLLECT, subject="device_id")],
                 "missing_subjects": ["contacts", "location_precise"]},
        "2-04": {"verdict": "compliant", "confidence": 0.86, "reason_code": "OK", "evidence": [_ev(Q_INTRO)]},
        "3-09": {"verdict": "violation", "confidence": 0.84, "reason_code": "NO_CONSENT_STATEMENT",
                 "evidence": [_ev(Q_SHARE, declared=False)]},
        "5-01": {"verdict": "compliant", "confidence": 0.8, "reason_code": "OK", "evidence": [_ev(Q_SHARE)]},
    }
    for cid in B_CLAUSES:
        base[cid] = {"verdict": "clue_absent", "confidence": 0.78, "reason_code": "OK", "evidence": [], "notes": ""}
    for cid, p in base.items():
        p.setdefault("clause_id", cid)
        p.setdefault("notes", "")
        p.setdefault("declared_subjects", [])
        p.setdefault("missing_subjects", p.get("missing_subjects", []))
        p.setdefault("evidence", [])
    return base


class ScriptedGateway(ModelGateway):
    """按 call.clause_id 回放同一 payload（三次投票返回相同抽取）。"""

    def __init__(self, settings, payloads):
        super().__init__(settings)
        self.payloads = payloads
        self.calls: list[tuple[str, int]] = []

    async def extract(self, call, *, vote_index: int = 0) -> GatewayResult:
        cid = call.clause_id
        self.calls.append((cid, vote_index))
        payload = dict(self.payloads[cid])
        if payload.get("evidence"):
            payload["evidence"] = [dict(e, chunk_id=call.chunk_ids[0]) for e in payload["evidence"]]
        ex = self._to_extraction(call, payload)
        return GatewayResult(extraction=ex, raw=payload, tokens_in=1200, tokens_out=180,
                             latency_ms=1, attempts=1, raw_text=json.dumps(payload, ensure_ascii=False))


def _make_app(workdir, tmp_path, gateway):
    settings = Settings(data_dir=workdir / "data", model_api_key="test-key", model_name="fake-model")
    pipe = PrivacyPipeline(settings, gateway=gateway)
    return create_app(settings, pipeline=pipe), settings, pipe


def _submit(client, apk: Path, **form):
    data = apk.read_bytes()
    return client.post("/api/tasks", files={"apk": ("demo.apk", data, "application/vnd.android.package-archive")}, data=form)


def test_full_pipeline_real_mock_model_done_and_reports(workdir):
    apk = build_apk(workdir / "sample.apk", entries={"assets/privacy_policy.txt": SIMPLE_POLICY.encode("utf-8")})
    settings = Settings(data_dir=workdir / "data", model_api_key="test-key", model_name="fake-model")
    gw = ScriptedGateway(settings, scripted_payloads())
    pipe = PrivacyPipeline(settings, gateway=gw)
    app = create_app(settings, pipeline=pipe)
    with TestClient(app) as c:
        r = _submit(c, apk)
        assert r.status_code == 202, r.text
        tid = r.json()["task_id"]
        st = c.get(f"/api/tasks/{tid}").json()
        assert st["status"] == "done", st
        assert st["degraded"] is False
        # 12 条款 × 3 票
        assert len(gw.calls) == 36
        assert Counter(cid for cid, _ in gw.calls) == Counter({cid: 3 for cid in A_CLAUSES + B_CLAUSES})
        res = c.get(f"/api/tasks/{tid}/result")
        assert res.status_code == 200
        body = res.json()
        rows = body["results"]
        assert len(rows) == 31
        by = {x["clause_id"]: x for x in rows}
        # 1-01 在政策正文存在时由 M2 抽取确认
        assert by["1-01"]["verdict"] == "compliant"
        assert by["1-01"]["reason_code"] == "OK"
        # 2-01 权限清单含通讯录/位置，但政策未声明 → 违规且 missing_subjects 非空
        assert by["2-01"]["verdict"] == "violation"
        assert by["2-01"]["reason_code"] == "UNDECLARED_SUBJECT"
        assert {"contacts", "location_precise"} <= set(by["2-01"]["missing_subjects"])
        # B 类 clue_absent 不得升级为 compliant/violation
        for cid in B_CLAUSES:
            assert by[cid]["verdict"] in ("clue_absent", "clue_found", "undetermined")
        counts = body["counts"]
        assert counts["total"] == 31
        assert counts["not_covered"] == 19
        assert counts["violation"] >= 1
        assert body["plain_summary"]["headline"]
        # 清单事实来自 M1（result_view 的 manifest 只暴露权限名与 SDK 类别）
        assert "READ_CONTACTS" in body["manifest"]["permissions_requested"]
        assert body["meta"]["model_name"] == "fake-model"
        # 未传 policy_text 时来源标记为 auto（由 M1/M2 从包内定位）
        assert body["meta"]["policy_source"] == "auto"
        # 证据落库：有效引用可解析
        ev = c.get(f"/api/tasks/{tid}/evidence").json()
        assert ev["items"], "应至少落库 2-01 的规则证据"
        refs = {e.get("ref") or str(e.get("id")) for e in ev["items"]}
        # 报告生成
        rep = c.post(f"/api/tasks/{tid}/report", json={"formats": ["html", "md"]})
        assert rep.status_code == 200, rep.text
        files = rep.json()["files"]
        html = Path(files["html"]).read_text(encoding="utf-8")
        md = Path(files["md"]).read_text(encoding="utf-8")
        assert "<!DOCTYPE html>" in html and "com.demo.app" in html
        assert "隐私合规自查报告" in md and "2-01" in md
        assert "监管部门的认定为准" in html and "静态对照" in html
        assert "违法" not in html and "窃取" not in html
        # token 与成本估算已落库（task_view 不暴露，直接查库）
        from app.storage.db import Database
        db = Database(settings.data_dir / "app.db")
        try:
            usage = db.query_one("SELECT tokens_in, tokens_out, cost_estimate FROM task WHERE id = ?", (tid,))
        finally:
            db.close()
        assert usage["tokens_in"] == 36 * 1200 and usage["tokens_out"] == 36 * 180
        assert 0 < usage["cost_estimate"] < 0.6
        # 仅 12 条进模型；C 类 19 条固定 not_covered
        assert sum(1 for x in rows if x["clause_class"] == "C") == 19


def test_no_policy_apk_marks_no_policy_and_skips_model(workdir):
    apk = build_apk(workdir / "nopolicy.apk")
    settings = Settings(data_dir=workdir / "data", model_api_key="test-key", model_name="fake-model")
    gw = ScriptedGateway(settings, scripted_payloads())
    pipe = PrivacyPipeline(settings, gateway=gw)
    app = create_app(settings, pipeline=pipe)
    with TestClient(app) as c:
        r = _submit(c, apk)
        assert r.status_code == 202
        tid = r.json()["task_id"]
        st = c.get(f"/api/tasks/{tid}").json()
        assert st["status"] == "done"
        assert gw.calls == []
        rows = c.get(f"/api/tasks/{tid}/result").json()["results"]
        by = {x["clause_id"]: x for x in rows}
        assert by["1-01"]["verdict"] == "violation" and by["1-01"]["reason_code"] == "NO_POLICY_IN_PACKAGE"
        for cid in ("2-01", "2-04", "3-09", "5-01") + B_CLAUSES:
            assert by[cid]["verdict"] == "undetermined"
            assert by[cid]["reason_code"] == "TEXT_ABSENT"
        ev = c.get(f"/api/tasks/{tid}/evidence").json()
        assert any(e.get("ref") == "rule:1-01:NO_POLICY_IN_PACKAGE" for e in ev["items"])
        rep = c.post(f"/api/tasks/{tid}/report", json={"formats": ["html", "md"]})
        assert rep.status_code == 200


def test_user_pasted_policy_overrides_apk_text(workdir):
    """用户粘贴/上传政策优先：APK 内无政策，但粘贴文本应被分块并进入模型。"""
    apk = build_apk(workdir / "nopolicy2.apk")
    settings = Settings(data_dir=workdir / "data", model_api_key="test-key", model_name="fake-model")
    gw = ScriptedGateway(settings, scripted_payloads())
    pipe = PrivacyPipeline(settings, gateway=gw)
    app = create_app(settings, pipeline=pipe)
    with TestClient(app) as c:
        r = _submit(c, apk, policy_text=SIMPLE_POLICY)
        assert r.status_code == 202
        tid = r.json()["task_id"]
        st = c.get(f"/api/tasks/{tid}").json()
        assert st["status"] == "done", st
        assert len(gw.calls) == 36
        rows = c.get(f"/api/tasks/{tid}/result").json()["results"]
        by = {x["clause_id"]: x for x in rows}
        assert by["1-01"]["verdict"] == "compliant"


def test_model_unavailable_degrades_gracefully(workdir):
    apk = build_apk(workdir / "degrade.apk", entries={"assets/privacy_policy.txt": SIMPLE_POLICY.encode("utf-8")})
    settings = Settings(data_dir=workdir / "data", model_api_key="test-key", model_name="fake-model")
    gw = ModelGateway(settings)
    gw.set_mock_responses([ModelUnavailable("simulated outage")] * 48)
    pipe = PrivacyPipeline(settings, gateway=gw)
    app = create_app(settings, pipeline=pipe)
    with TestClient(app) as c:
        tid = _submit(c, apk).json()["task_id"]
        st = c.get(f"/api/tasks/{tid}").json()
        assert st["status"] == "done", st
        assert st["degraded"] is True
        assert st["error_code"] is None
        rows = c.get(f"/api/tasks/{tid}/result").json()["results"]
        by = {x["clause_id"]: x for x in rows}
        for cid in A_CLAUSES + B_CLAUSES:
            assert by[cid]["verdict"] == "undetermined", cid
            assert by[cid]["reason_code"] == "MODEL_UNAVAILABLE", cid
        assert sum(1 for x in rows if x["clause_class"] == "C") == 19
        # 每次降级都留下 clause_extraction 审计记录
        from app.storage.db import Database
        db = Database(settings.data_dir / "app.db")
        try:
            rows_db = db.query_all("SELECT clause_id, vote_index, valid, rule_failed FROM clause_extraction WHERE task_id = ?", (tid,))
        finally:
            db.close()
        assert len(rows_db) == 12
        assert all(r["valid"] == 0 and r["rule_failed"] == "MODEL_UNAVAILABLE" for r in rows_db)
        rep = c.post(f"/api/tasks/{tid}/report", json={"formats": ["html"]})
        assert rep.status_code == 200
        html = Path(rep.json()["files"]["html"]).read_text(encoding="utf-8")
        assert "降级" in html or "无法判定" in html


def test_two_sequential_tasks_on_separate_background_threads(workdir):
    """第二任务会落在新的线程/事件循环：网关与流水线必须可复用。"""
    apk = build_apk(workdir / "twice.apk", entries={"assets/privacy_policy.txt": SIMPLE_POLICY.encode("utf-8")})
    settings = Settings(data_dir=workdir / "data", model_api_key="test-key", model_name="fake-model")
    gw = ScriptedGateway(settings, scripted_payloads())
    pipe = PrivacyPipeline(settings, gateway=gw)
    app = create_app(settings, pipeline=pipe)
    with TestClient(app) as c:
        tid1 = _submit(c, apk).json()["task_id"]
        assert c.get(f"/api/tasks/{tid1}").json()["status"] == "done"
        # 不同特征文本 → 新指纹 → 新任务
        r2 = _submit(c, apk, features="通讯录同步")
        assert r2.status_code == 202
        tid2 = r2.json()["task_id"]
        assert c.get(f"/api/tasks/{tid2}").json()["status"] == "done"
        assert len(gw.calls) == 72
