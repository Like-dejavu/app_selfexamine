from __future__ import annotations

import json

import pytest

from app.domain.facts import ApkFacts, ApkMeta, PermissionHit, SdkHit
from app.domain.result import CategoryItem, ClauseResult
from app.services.task_service import PipelineNotReady, TaskService, utcnow
from app.storage import Database, TABLES


@pytest.fixture()
def db():
    d = Database(":memory:")
    yield d
    d.close()


def make_service(db, workdir, pipeline=None, **kw):
    return TaskService(db, workdir, pipeline, model_name="fake-model", **kw)


def new_task(svc, data=b"PK\x03\x04demo", name="demo.apk", **kw):
    import hashlib

    sha = hashlib.sha256(data).hexdigest()
    return svc.create_task(filename=name, sha256=sha, size=len(data), data=data, **kw)


def sample_results(task_id):
    return [
        ClauseResult(task_id, "1-01", "A", "compliant", "OK", "政策文本存在", confidence=0.9, evidence_ids=["e-101"], decided_at=utcnow()),
        ClauseResult(
            task_id, "2-01", "A", "violation", "UNDECLARED_SUBJECT", "清单收集通讯录，政策未声明。",
            missing_subjects=["contacts"], evidence_ids=["rule:2-01:UNDECLARED_SUBJECT", "e-201"], confidence=1.0, decided_at=utcnow(),
        ),
        ClauseResult(task_id, "5-01", "A", "violation", "DECLARATION_MISSING", "未声明第三方共享。", missing_subjects=["device_id"],
                     missing_categories=[CategoryItem("analytics", "统计分析", ["com.umeng.analytics"], ["device_id"], "no_sharing_section")],
                     evidence_ids=["rule:5-01:DECLARATION_MISSING"], confidence=1.0, rule_factor=0.9, decided_at=utcnow()),
        ClauseResult(task_id, "3-06", "B", "clue_found", "MISSING_ELEMENT", "发现线索（待人工确认）：未说明账号注销", confidence=0.8, evidence_ids=["e-306"], decided_at=utcnow()),
        ClauseResult(task_id, "4-02", "C", "not_covered", "REQUIRES_DYNAMIC_TEST", "需动态测试/人工核查，本工具不覆盖", confidence=None, decided_at=""),
    ]


def test_schema_creates_five_tables(db):
    assert db.table_names() == sorted(TABLES) == ["clause_extraction", "clause_result", "evidence", "report", "task"]


def test_create_task_persists_and_saves_upload(db, workdir):
    svc = make_service(db, workdir)
    data = b"PK\x03\x04demo-bytes"
    task_id, reused = new_task(svc, data)
    assert reused is False
    row = svc.get_task(task_id)
    assert row["status"] == "pending" and row["stage"] == "queued" and row["progress"] == 0
    assert row["apk_size"] == len(data) and row["model_name"] == "fake-model"
    saved = workdir / "uploads" / f"{row['apk_sha256']}.apk"
    assert saved.read_bytes() == data
    view = svc.task_view(task_id)
    assert view["status"] == "pending" and view["model"]["rule_version"] == row["rule_version"]


def test_default_pipeline_marks_failed_pipeline_not_ready(db, workdir):
    svc = make_service(db, workdir)
    task_id, _ = new_task(svc)
    svc.run_task(task_id)
    row = svc.get_task(task_id)
    assert row["status"] == "failed" and row["stage"] == "failed"
    assert row["error_code"] == "PIPELINE_NOT_READY" and row["error_message"]
    assert row["finished_at"]


def test_pipeline_exception_becomes_internal_error(db, workdir):
    class Boom:
        def run(self, service, task_id):
            raise RuntimeError("boom")

    svc = make_service(db, workdir, Boom())
    task_id, _ = new_task(svc)
    svc.run_task(task_id)
    row = svc.get_task(task_id)
    assert row["status"] == "failed" and row["error_code"] == "INTERNAL_ERROR" and "boom" in row["error_message"]


def test_pipeline_not_ready_exception_becomes_failed(db, workdir):
    class NotReady:
        def run(self, service, task_id):
            raise PipelineNotReady("模型网关未就绪")

    svc = make_service(db, workdir, NotReady())
    task_id, _ = new_task(svc)
    svc.run_task(task_id)
    row = svc.get_task(task_id)
    assert row["error_code"] == "PIPELINE_NOT_READY" and "模型网关未就绪" in row["error_message"]


def test_results_view_and_counts(db, workdir):
    svc = make_service(db, workdir)
    task_id, _ = new_task(svc)
    svc.save_results(task_id, sample_results(task_id))
    view = svc.result_view(task_id)
    c = view["counts"]
    assert (c["total"], c["judged"], c["clue"], c["not_covered"]) == (5, 3, 1, 1)
    assert (c["violation"], c["compliant"], c["undetermined"], c["clue_present"], c["clue_absent"]) == (2, 1, 0, 1, 0)
    by = {r["clause_id"]: r for r in view["results"]}
    assert by["5-01"]["rule_factor"] == 0.9
    assert by["5-01"]["missing_categories"][0]["category_id"] == "analytics"
    assert by["2-01"]["missing_subjects"] == ["contacts"]
    assert by["4-02"]["confidence"] is None and by["4-02"]["clause_class"] == "C"
    assert by["2-01"]["evidence_refs"] == ["rule:2-01:UNDECLARED_SUBJECT", "e-201"]
    ps = view["plain_summary"]
    assert "2 处" in ps["headline"] and len(ps["points"]) == 2 and "19" in ps["boundary"]
    assert view["meta"]["degraded"] is False and view["meta"]["rule_version"] == svc.rule_version


def test_result_view_reads_facts_for_manifest(db, workdir):
    svc = make_service(db, workdir)
    task_id, _ = new_task(svc)
    facts = ApkFacts(
        meta=ApkMeta(package_name="com.demo", static_completeness="complete"),
        permissions=[PermissionHit(name="android.permission.READ_CONTACTS", subject="contacts")],
        sdk_candidates=[SdkHit(category_id="analytics", category_name="统计分析", matched_patterns=["com.umeng.analytics"])],
    )
    svc.set_facts(task_id, facts)
    svc.finish(task_id, degraded=False)
    view = svc.result_view(task_id)
    assert view["manifest"]["permissions_requested"] == ["android.permission.READ_CONTACTS"]
    assert view["manifest"]["sdk_categories"] == [{"category": "统计分析", "packages": ["com.umeng.analytics"]}]
    assert view["plain_summary"]["headline"].startswith("这个 App 声明申请 1 项权限、用了 1 类第三方 SDK")
    t = svc.task_view(task_id)
    assert t["status"] == "done" and t["progress"] == 100 and t["timings"] == {"parse_ms": 0}


def test_evidence_view_and_filters(db, workdir):
    svc = make_service(db, workdir)
    task_id, _ = new_task(svc)
    e1 = svc.add_evidence(task_id, "2-01", subject="contacts", declared=False, quote="不会收集通讯录", char_start=0, char_end=7,
                          chunk_id="c1", confidence=0.4, ref="e1")
    e2 = svc.add_evidence(task_id, "2-01", subject="contacts", declared=True, quote="我们收集通讯录", char_start=10, char_end=18,
                          chunk_id="c2", confidence=0.3, excluded=True, exclude_reason="NEGATION", ref="e2")
    svc.add_evidence(task_id, "5-01", subject="device_id", declared=True, quote="与第三方共享设备标识", confidence=0.9, ref="e3")
    all_view = svc.evidence_view(task_id)
    assert len(all_view["items"]) == 3
    only = svc.evidence_view(task_id, "2-01")
    assert [i["id"] for i in only["items"]] == [e1, e2]
    assert only["items"][0]["status"] == "active" and only["items"][0]["excluded"] is False
    assert only["items"][1]["status"] == "excluded" and only["items"][1]["exclude_reason"] == "NEGATION"
    assert only["items"][0]["declared"] is False and only["items"][1]["declared"] is True
    assert svc.evidence_view(task_id, "9-99")["items"] == []
    assert svc.evidence_view("nope") is None


def test_save_results_replaces_old_rows(db, workdir):
    svc = make_service(db, workdir)
    task_id, _ = new_task(svc)
    svc.save_results(task_id, sample_results(task_id))
    svc.save_results(task_id, sample_results(task_id)[:2])
    rows = db.query_all("SELECT clause_id FROM clause_result WHERE task_id = ?", (task_id,))
    assert sorted(r["clause_id"] for r in rows) == ["1-01", "2-01"]


def test_reuse_only_when_done_and_same_fingerprint(db, workdir):
    svc = make_service(db, workdir)
    data = b"PK\x03\x04same"
    t1, reused = new_task(svc, data, features_text="通讯录同步")
    assert reused is False
    # 未完成 → 不复用
    t2, reused2 = new_task(svc, data, features_text="通讯录同步")
    assert reused2 is False and t2 != t1
    svc.finish(t1)
    t3, reused3 = new_task(svc, data, features_text="通讯录同步")
    assert reused3 is True and t3 == t1
    # 功能清单不同 → 不复用
    t4, reused4 = new_task(svc, data, features_text="通讯录同步\n短信")
    assert reused4 is False and t4 != t1
    # 粘贴政策文本不同 → 不复用
    t5, _ = new_task(svc, data, policy_source="pasted", policy_text="政策甲" * 10)
    svc.finish(t5)
    t6, reused6 = new_task(svc, data, policy_source="pasted", policy_text="政策甲" * 10)
    assert reused6 is True and t6 == t5
    t7, reused7 = new_task(svc, data, policy_source="pasted", policy_text="政策乙" * 10)
    assert reused7 is False
    assert svc.list_tasks()[0]["id"] == t7


def test_extraction_and_report_upsert(db, workdir):
    svc = make_service(db, workdir)
    task_id, _ = new_task(svc)
    eid = svc.save_extraction(task_id, "2-01", 0, {"verdict": "compliant"}, valid=True, confidence=0.9)
    assert eid > 0
    row = db.query_one("SELECT * FROM clause_extraction WHERE id = ?", (eid,))
    assert row["valid"] == 1 and json.loads(row["raw_json"])["verdict"] == "compliant"
    svc.save_report(task_id, "md", "/tmp/a.md", "sha1", "report-1.0")
    svc.save_report(task_id, "md", "/tmp/b.md", "sha2", "report-1.0")
    reps = svc.reports(task_id)
    assert list(reps) == ["md"] and reps["md"]["path"] == "/tmp/b.md" and reps["md"]["sha256"] == "sha2"


def test_foreign_key_and_cascade(db, workdir):
    svc = make_service(db, workdir)
    task_id, _ = new_task(svc)
    svc.save_results(task_id, sample_results(task_id))
    svc.clear_evidence(task_id)
    svc.add_evidence(task_id, "2-01", subject="contacts", quote="x")
    db.execute("DELETE FROM task WHERE id = ?", (task_id,))
    assert db.query_all("SELECT * FROM clause_result WHERE task_id = ?", (task_id,)) == []
    assert db.query_all("SELECT * FROM evidence WHERE task_id = ?", (task_id,)) == []
