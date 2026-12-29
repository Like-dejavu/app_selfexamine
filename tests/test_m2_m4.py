"""M2 Chunker / PromptBuilder 与 M4 Validator 单元测试。"""

from __future__ import annotations

import json

import pytest

from app.chunking import EXTRACT_CLAUSES as CHUNK_CLAUSES, Chunk, PolicyChunker
from app.domain.extraction import ClauseExtraction, EvidenceItem
from app.domain.facts import ApkFacts, PermissionHit, SdkHit
from app.prompts.prompt_builder import PromptBuilder, load_prompts
from app.validation.validator import Validator

# --------------------------------------------------------------------------- M2 chunker
def test_chunker_empty_and_single_section_without_headings():
    ch = PolicyChunker()
    assert ch.chunk("") == [] and ch.chunk("   \n ") == []
    plan = ch.plan("")
    assert plan.chunks == [] and plan.chunks_by_clause == {c: 0 for c in CHUNK_CLAUSES}
    text = "  本隐私政策说明我们如何处理您的个人信息。我们会收集设备型号用于安全运行。  "
    chunks = ch.chunk(text)
    assert len(chunks) == 1
    c = chunks[0]
    assert c.chunk_id == "c001" and c.section == "隐私政策"
    assert c.text == c.text.strip() and c.text in text
    assert text[c.char_offset:c.char_end] == c.text


def test_chunker_splits_long_text_with_overlap_and_exact_offsets():
    ch = PolicyChunker(min_chars=80, max_chars=120)
    text = "".join(f"第{i}条我们遵循合法正当必要原则处理您的个人信息并保障安全稳定运行。" for i in range(1, 40))
    chunks = ch.chunk(text)
    assert len(chunks) >= 3
    for i, c in enumerate(chunks):
        assert c.chunk_id == f"c{i + 1:03d}"
        assert len(c.text) <= 120
        assert text[c.char_offset:c.char_end] == c.text
        assert c.char_offset >= 0 and c.char_end > c.char_offset
        if i:
            prev = chunks[i - 1]
            # 块间最多重叠 1 句，且顺序推进
            assert c.char_offset > prev.char_offset
            assert c.char_offset >= prev.char_end - 120
    # 至少存在一处相邻块重叠（重叠 1 句）
    assert any(chunks[i].char_offset < chunks[i - 1].char_end for i in range(1, len(chunks)))


def test_chunker_headings_become_sections_and_small_sections_merge():
    text = (
        "本政策导语。\n"
        "一、我们如何收集和使用您的个人信息\n"
        "我们收集设备型号用于安全运行。" + "说明。" * 40 + "\n"
        "二、我们如何共享您的个人信息\n"
        "我们不会向第三方共享短信内容。\n"
        "三、您如何注销账号\n"
        "您可以通过客服申请注销。\n"
    )
    # 不合并时：导语「隐私政策」+ 三个标题各自成段
    segs = PolicyChunker(min_chars=0, max_chars=2000).chunk(text)
    assert [c.section for c in segs] == ["隐私政策", "一、我们如何收集和使用您的个人信息", "二、我们如何共享您的个人信息", "三、您如何注销账号"]
    assert segs[0].text == "本政策导语。" and text[segs[2].char_offset:segs[2].char_end].startswith("二、")
    # 小段合并：导语 (<60 字) 吞并后续小标题，块数减少且保留首段标题
    chunks = PolicyChunker(min_chars=60, max_chars=2000).chunk(text)
    assert len(chunks) < len(segs) and chunks[0].section == "隐私政策" and chunks[0].text.startswith("本政策导语。")
    assert any(c.section.startswith("二、") for c in chunks)
    full = "".join(c.text for c in chunks)
    for piece in ("一、我们如何收集", "二、我们如何共享", "三、您如何注销"):
        assert piece in full
    for c in chunks:
        assert text[c.char_offset:c.char_end] == c.text


def test_chunker_retrieve_ranks_by_clause_keywords_and_keeps_source_order():
    ch = PolicyChunker()
    c_share = Chunk("c001", "五、共享", "我们不会向第三方共享或转让您的个人信息，也不公开披露。", 0)
    c_close = Chunk("c002", "三、权利", "您可以通过客服申请注销账号，注销后我们删除您的账号。", 50)
    c_report = Chunk("c003", "九、联系我们", "您可通过投诉举报邮箱反馈，我们将在十五个工作日内受理。", 100)
    chunks = [c_share, c_close, c_report]
    got = ch.retrieve(chunks, "5-01", top_k=2)
    assert c_share in got and len(got) == 2
    # 结果按原文顺序返回
    assert [c.chunk_id for c in got] == sorted([c.chunk_id for c in got])
    got2 = ch.retrieve(chunks, "3-06", top_k=1)
    assert [c.chunk_id for c in got2] == ["c002"]
    assert ch.retrieve([], "5-01") == []


def test_chunk_plan_covers_all_twelve_clauses():
    ch = PolicyChunker()
    text = "一、隐私政策\n本政策说明我们如何收集使用您的个人信息。\n二、第三方共享\n我们不会向第三方共享您的个人信息，法律法规另有规定的除外。\n三、注销账号\n您可以申请注销账号并删除个人信息。"
    plan = ch.plan(text)
    assert set(plan.by_clause) == set(CHUNK_CLAUSES) and len(CHUNK_CLAUSES) == 12
    assert plan.chunks_by_clause == {c: len(plan.by_clause[c]) for c in CHUNK_CLAUSES}
    assert all(1 <= n <= 3 for n in plan.chunks_by_clause.values())
    assert len(plan.chunks) >= 1


# --------------------------------------------------------------------------- M2 prompt builder
def test_prompt_templates_load_all_twelve_tasks():
    t = load_prompts()
    assert t.version == "prompt-v1.0" and len(t.system) > 50
    assert set(t.tasks) == set(CHUNK_CLAUSES) and len(t.tasks) == 12
    assert "JSON" in t.system


def test_prompt_render_fills_slots_and_only_4_01_gets_feature_list():
    facts = ApkFacts(
        permissions=[PermissionHit(name="android.permission.READ_CONTACTS", subject="contacts")],
        sdk_candidates=[SdkHit(category_id="push", category_name="推送", matched_patterns=["com.igexin.sdk"],
                              channels=["sdk"], subjects=["device_id"], hit_count=2, declares_obligation=True)],
    )
    chunk = Chunk("c001", "隐私政策", "我们会收集您的设备型号。", 0)
    pb = PromptBuilder()
    call = pb.render("4-01", facts, [chunk], feature_list=["通讯录同步", "  "])
    assert call.clause_id == "4-01" and call.chunk_ids == ["c001"] and call.prompt_version == "prompt-v1.0"
    assert "<policy_text>\n我们会收集您的设备型号。\n</policy_text>" in call.user
    assert "chunk_id: c001" in call.user and "READ_CONTACTS" in call.user and "com.igexin.sdk" in call.user
    assert '"通讯录同步"' in call.user and pb.taxonomy()[0] in call.user
    msgs = call.messages()
    assert msgs[0]["role"] == "system" and msgs[0]["content"] == pb.templates.system
    assert msgs[1]["role"] == "user" and msgs[1]["content"] == call.user
    other = pb.render("2-01", facts, [chunk], feature_list=["通讯录同步"])
    assert "feature_list" not in other.user
    # 12 条都能渲染，task 文本进入 user 尾部
    for cid in CHUNK_CLAUSES:
        c = pb.render(cid, facts, [chunk])
        assert c.user.rstrip().endswith(pb.templates.tasks[cid].rstrip())
    with pytest.raises(KeyError):
        pb.render("9-99", facts, [chunk])


def test_prompt_render_policy_text_fallback_when_no_chunks():
    pb = PromptBuilder()
    call = pb.render("1-01", ApkFacts(), [], policy_text="仅一段政策原文。")
    assert call.chunk_ids == ["full"] and "<policy_text>\n仅一段政策原文。\n</policy_text>" in call.user
    assert "manifest_permissions: []" in call.user


# --------------------------------------------------------------------------- M4 validator
POLICY = (
    "本隐私政策说明我们如何收集和使用您的个人信息。我们会收集您的设备型号与操作系统版本用于保障服务安全稳定运行。"
    "未经您的同意，我们不会向第三方共享您的个人信息。我们会将您的个人信息共享给第三方，法律法规另有规定的除外。"
    "您可以申请注销账号，注销后我们将在十五个工作日内删除您的个人信息。"
)


def _chunks():
    # 切成两块，验证跨块全局偏移
    cut = POLICY.index("我们会将您的个人信息共享给第三方")
    return [Chunk("c001", "隐私政策", POLICY[:cut], 0), Chunk("c002", "隐私政策", POLICY[cut:], cut)]


def _raw(cid="2-01", verdict="violation", confidence=0.9, reason="UNDECLARED_SUBJECT", evidence=None, **kw):
    return ClauseExtraction(clause_id=cid, verdict=verdict, confidence=confidence, reason_code=reason,
                            evidence=evidence or [], **kw)


def _ev(quote, chunk_id="c001", **kw):
    return EvidenceItem(quote=quote, chunk_id=chunk_id, declared=True, **kw)


def test_locate_returns_global_offsets_and_rejects_unknown():
    v = Validator()
    chunks = _chunks()
    cm = {c.chunk_id: c for c in chunks}
    q = "您可以申请注销账号"
    span = v.locate(EvidenceItem(quote=q, chunk_id="c002"), POLICY, cm)
    assert span is not None and POLICY[span[0]:span[1]] == q and span[0] > 100
    assert v.locate(EvidenceItem(quote=q, chunk_id="c001"), POLICY, cm) is None
    assert v.locate(EvidenceItem(quote="政策里没有这句话", chunk_id="c002"), POLICY, cm) is None
    assert v.locate(EvidenceItem(quote="注销", chunk_id="c002"), POLICY, cm) is None  # 太短


def test_check_schema_rules():
    v = Validator()
    assert v.check_schema(_raw(cid="2-01", evidence=[_ev("我们会收集您的设备型号")]), "2-01") == (True, None)
    assert v.check_schema(None, "2-01") == (False, "SCHEMA_INVALID")
    assert v.check_schema(_raw(cid="2-04", evidence=[_ev("我们会收集您的设备型号")]), "2-01")[0] is False
    assert v.check_schema(_raw(cid="3-06", verdict="compliant"), "3-06")[0] is False  # B 类不得 compliant
    assert v.check_schema(_raw(cid="2-04", verdict="clue_found"), "2-04")[0] is False  # A 类不得 clue
    assert v.check_schema(_raw(cid="2-01", evidence=[_ev("我们会收集您的设备型号")] * 9), "2-01")[0] is False
    assert v.check_schema(_raw(cid="2-01", evidence=[_ev("短")]), "2-01")[0] is False
    assert v.check_schema(_raw(cid="2-01", evidence=[_ev("我们会收集您的设备型号", subject="nonexistent")]), "2-01")[0] is False
    assert v.check_schema(_raw(cid="2-01", evidence=[_ev("我们会收集您的设备型号", chunk_id="")]), "2-01")[0] is False
    assert v.check_schema(_raw(cid="2-01", evidence=[]), "2-01")[0] is False  # violation 必须有证据
    assert v.check_schema(_raw(cid="2-01", confidence=1.5, evidence=[_ev("我们会收集您的设备型号")]), "2-01")[0] is False
    assert v.check_schema(_raw(cid="9-99"), "9-99")[0] is False


def test_negation_excludes_quote_and_violation_without_active_becomes_undetermined():
    v = Validator()
    chunks = _chunks()
    quote = "我们不会向第三方共享您的个人信息"
    raw = _raw(cid="3-09", verdict="violation", evidence=[EvidenceItem(quote=quote, chunk_id="c001", subject="contacts")])
    out = v.validate_vote(raw, "3-09", POLICY, chunks, vote_index=1)
    assert out.valid is True and out.extraction is not None
    assert out.extraction.evidence == []
    assert out.extraction.verdict == "undetermined" and out.extraction.reason_code == "CHUNK_INSUFFICIENT"
    assert out.extraction.declared_subjects == [] and out.extraction.missing_subjects == []
    assert len(out.excluded) == 1 and out.excluded[0].reason == "NEGATED" and out.excluded[0].vote_index == 1
    # 模型自己标 declared=False 也算否证
    raw2 = _raw(cid="2-01", evidence=[EvidenceItem(quote="我们会收集您的设备型号", chunk_id="c001", declared=False)])
    out2 = v.validate_vote(raw2, "2-01", POLICY, chunks)
    assert out2.extraction.evidence == [] and out2.excluded[0].reason == "NEGATED"


def test_not_found_quote_is_excluded_and_active_gets_offsets_and_subjects():
    v = Validator()
    chunks = _chunks()
    quote = "您可以申请注销账号"
    raw = _raw(cid="2-01", declared_subjects=["device_id", "not_in_taxonomy"],
               missing_subjects=["contacts", "device_id", "bogus"],
               evidence=[EvidenceItem(quote=quote, chunk_id="c002", subject="contacts", declared=True),
                         EvidenceItem(quote="政策中不存在的一句话", chunk_id="c002", subject="contacts")])
    out = v.validate_vote(raw, "2-01", POLICY, chunks)
    ex = out.extraction
    assert ex is not None and ex.verdict == "violation" and ex.reason_code == "UNDECLARED_SUBJECT"
    assert len(ex.evidence) == 1
    ev = ex.evidence[0]
    assert ev.quote == quote and ev.section == "隐私政策" and ev.confidence == 0.9
    assert POLICY[ev.char_start:ev.char_end] == quote and ev.char_start >= 100
    assert ex.declared_subjects == ["contacts", "device_id"]
    assert ex.missing_subjects == ["device_id"]
    assert [e.reason for e in out.excluded] == ["NOT_FOUND"]


def test_qualifier_detected_after_quote_keeps_verdict_but_changes_reason():
    v = Validator()
    chunks = _chunks()
    quote = "我们会将您的个人信息共享给第三方"
    raw = _raw(cid="2-04", verdict="compliant", reason="OK",
               evidence=[EvidenceItem(quote=quote, chunk_id="c002", declared=True)])
    out = v.validate_vote(raw, "2-04", POLICY, chunks)
    assert out.qualified is True and out.extraction.verdict == "compliant"
    assert out.extraction.reason_code == "QUALIFIER_DETECTED"
    assert out.extraction.evidence[0].char_start == POLICY.index(quote)


def test_low_confidence_downgrades_to_ambiguous():
    v = Validator()
    chunks = _chunks()
    raw = _raw(cid="2-04", verdict="compliant", confidence=0.55, reason="OK",
               evidence=[EvidenceItem(quote="您可以申请注销账号", chunk_id="c002", declared=True)])
    out = v.validate_vote(raw, "2-04", POLICY, chunks)
    assert out.extraction.verdict == "undetermined" and out.extraction.reason_code == "AMBIGUOUS"


def test_undetermined_reason_ok_normalised_to_ambiguous():
    v = Validator()
    raw = _raw(cid="3-06", verdict="undetermined", confidence=0.7, reason="OK")
    out = v.validate_vote(raw, "3-06", POLICY, _chunks())
    assert out.extraction.verdict == "undetermined" and out.extraction.reason_code == "AMBIGUOUS"


def test_vote_majority_and_inconsistency():
    v = Validator()
    chunks = _chunks()
    good = _raw(cid="2-04", verdict="compliant", confidence=0.9, reason="OK",
                evidence=[EvidenceItem(quote="您可以申请注销账号", chunk_id="c002", declared=True)])
    bad = _raw(cid="2-04", verdict="violation", confidence=0.9, reason="UNDECLARED_SUBJECT",
               evidence=[EvidenceItem(quote="您可以申请注销账号", chunk_id="c002", subject="contacts", declared=True)])
    final = v.validate([good, bad, good], "2-04", POLICY, chunks)
    assert final.extraction is not None and final.extraction.verdict == "compliant"
    assert final.agreement is True and final.selected_index == 0 and final.degraded is False
    assert [o.vote_index for o in final.votes] == [0, 1, 2]
    # 2:1 选多数
    final2 = v.validate([bad, bad, good], "2-04", POLICY, chunks)
    assert final2.extraction.verdict == "violation" and final2.selected_index == 0
    # 三方各异 → 不一致降级
    third = _raw(cid="2-04", verdict="undetermined", confidence=0.5, reason="OK")
    final3 = v.validate([good, bad, third], "2-04", POLICY, chunks)
    assert final3.extraction is None and final3.rule_failed == "INCONSISTENT" and final3.degraded is True


def test_combine_with_invalid_schema_vote():
    v = Validator()
    chunks = _chunks()
    good = _raw(cid="3-06", verdict="clue_absent", confidence=0.8, reason="OK")
    wrong_clause = _raw(cid="3-04", verdict="clue_absent", confidence=0.8, reason="OK")
    o1 = v.validate_vote(good, "3-06", POLICY, chunks, vote_index=0)
    o2 = v.validate_vote(wrong_clause, "3-06", POLICY, chunks, vote_index=1)
    o3 = v.validate_vote(good, "3-06", POLICY, chunks, vote_index=2)
    assert o2.valid is False and o2.rule_failed == "SCHEMA_INVALID"
    final = v.combine("3-06", [o1, o2, o3])
    assert final.extraction is not None and final.extraction.verdict == "clue_absent" and final.agreement is True
    # 全部无效
    all_bad = v.combine("3-06", [o2, o2, o2])
    assert all_bad.extraction is None and all_bad.rule_failed == "SCHEMA_INVALID" and all_bad.degraded is True
