"""M5 ClauseEngine 单测：判定表 §9 自测样本（S01—S08 中可静态构造的部分）+ 门禁 + 不变量 I1—I11。"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.domain.extraction import ClauseExtraction, EvidenceItem
from app.domain.facts import ApkFacts, ApkMeta, PermissionHit, PolicyText, SdkHit
from app.engine import A_CLAUSES, ALL_CLAUSES, B_CLAUSES, C_CLAUSES, ClauseEngine, EngineContext

FIXED_NOW = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)

BASE_SENTENCES = [
    "我们重视您的个人信息保护",
    "本政策说明我们如何收集和使用相关信息",
    "您使用本服务即表示了解本政策内容",
    "我们会在您使用功能时收集必要的信息",
    "我们仅在实现功能所必需的范围内使用相关信息",
    "我们采用加密等技术手段保护您的信息安全",
    "您可以查阅并更正您的个人信息",
    "您可以通过客服渠道联系我们",
    "我们会在十五个工作日内回复您的请求",
    "本政策自发布之日起生效",
    "我们会向您说明信息收集的目的与方式",
    "您可以随时关闭相关功能授权",
]
SHARE_SENTENCE = "我们仅在法律允许的范围内与第三方共享必要信息。"
CONSENT_EV = EvidenceItem(id="ev-consent", declared=True, confidence=0.9, quote="我们会征得您的同意")

REASON_CODES = {
    "OK", "TEXT_ABSENT", "POLICY_URL_ONLY", "NO_POLICY_IN_PACKAGE", "APK_UNPARSEABLE",
    "MODEL_UNAVAILABLE", "CHUNK_INSUFFICIENT", "PARTIAL_MANIFEST", "SLOGAN_OR_TOC_ONLY",
    "AMBIGUOUS", "UNDECLARED_SUBJECT", "NO_EVIDENCE", "LOW_CONFIDENCE", "COERCIVE_CONSENT",
    "LONG_SENTENCE", "BURIED_CLAUSE", "TEXT_TRUNCATED", "NO_CONSENT_STATEMENT",
    "NO_THIRDPARTY_EVIDENCE", "ONLY_NEGATION", "CHECKLIST_EXTERNAL_ONLY", "DECLARATION_MISSING",
    "CATEGORY_NOT_COVERED", "MISSING_ELEMENT", "C_CLASS_NOT_SUPPORTED",
}


# ───────────────────────────── 构造器 ─────────────────────────────

def base_text(with_share: bool = False) -> str:
    body = "。".join(BASE_SENTENCES * 2) + "。"
    if with_share:
        body += SHARE_SENTENCE
    return body


def policy(text: str, **kw) -> PolicyText:
    if not text:
        return PolicyText(**kw)
    return PolicyText(found=True, source="assets", raw_path="assets/privacy.html", text=text,
                      char_count=len(text), chunkable=len(text) >= 200, **kw)


def facts(permissions=(), sdks=(), *, text=None, found=True, url_hints=(), image_only=False,
          completeness="complete", truncated=False, char_count=None) -> ApkFacts:
    if text is None and found:
        text = base_text()
    pol = PolicyText(found=found, source="assets" if found else "absent", text=text or "",
                     char_count=(len(text) if char_count is None and text is not None else (char_count or 0)),
                     chunkable=bool(text and len(text) >= 200), image_only=image_only,
                     url_hints=list(url_hints), truncated=truncated)
    return ApkFacts(meta=ApkMeta(static_completeness=completeness), permissions=list(permissions),
                    sdk_candidates=list(sdks), policy=pol)


def ext(clause_id: str, verdict: str, *, conf: float = 0.9, evidence=(), notes: str = "",
        reason: str = "OK") -> ClauseExtraction:
    return ClauseExtraction(clause_id=clause_id, verdict=verdict, confidence=conf, reason_code=reason,
                            notes=notes, evidence=list(evidence))


def ev(eid: str, *, subject: str = "", declared: bool = False, conf: float | None = None,
       quote: str = "原文引用") -> EvidenceItem:
    return EvidenceItem(id=eid, quote=quote, chunk_id="c1", section="", char_start=0, char_end=4,
                        subject=subject, declared=declared, confidence=conf)


def full_extractions(**overrides) -> list[ClauseExtraction]:
    """S01 基线：12 条全部有效且形态自洽。"""
    e = {
        "1-01": ext("1-01", "compliant", evidence=[ev("e-101", conf=0.9)]),
        "2-01": ext("2-01", "compliant", evidence=[ev("e-201", subject="contacts", declared=True, conf=0.9)]),
        "2-04": ext("2-04", "compliant", evidence=[ev("e-204", conf=0.9)]),
        "3-09": ext("3-09", "compliant", evidence=[CONSENT_EV]),
        "5-01": ext("5-01", "compliant", evidence=[ev("e-501", conf=0.9)]),
    }
    for cid in B_CLAUSES:
        e[cid] = ext(cid, "clue_absent")
    e.update(overrides)
    return list(e.values())


def engine() -> ClauseEngine:
    return ClauseEngine(clock=lambda: FIXED_NOW)


def by_id(results) -> dict[str, object]:
    return {r.clause_id: r for r in results}


CONTACTS = PermissionHit(name="READ_CONTACTS", subject="contacts", group="CONTACTS", sensitivity="high")
PHONE_STATE = PermissionHit(name="READ_PHONE_STATE", subject="device_id", group="PHONE", sensitivity="high")
SDK_ANALYTICS = SdkHit(category_id="analytics", category_name="统计/分析", matched_patterns=["com.umeng.analytics"],
                       channels=["dex_strings"], hit_count=1, confidence="medium",
                       subjects=["device_id", "usage_behavior"], declares_obligation=True)
SDK_PUSH = SdkHit(category_id="push_thirdparty", category_name="推送（第三方推送）",
                  matched_patterns=["com.igexin.sdk"], channels=["manifest_components", "dex_strings"],
                  hit_count=2, confidence="high", subjects=["device_id", "app_list"], declares_obligation=True)


# ───────────────────────────── §9 自测样本 ─────────────────────────────

def test_S01_all_five_compliant():
    f = facts(permissions=[CONTACTS], text=base_text(with_share=True))
    r = by_id(engine().evaluate("t-s01", f, full_extractions(), EngineContext(feature_list=["通讯录同步"])))
    assert len(r) == 31
    for cid in ("1-01", "2-01", "2-04", "3-09", "5-01"):
        assert (r[cid].verdict, r[cid].reason_code) == ("compliant", "OK"), cid
    for cid in B_CLAUSES:
        assert (r[cid].verdict, r[cid].reason_code) == ("clue_absent", "OK")
    for cid in C_CLAUSES:
        assert (r[cid].verdict, r[cid].reason_code) == ("not_covered", "C_CLASS_NOT_SUPPORTED")


def test_S02_undeclared_permission_and_no_consent():
    f = facts(permissions=[CONTACTS], text=base_text(with_share=True))
    ex = full_extractions(**{
        "2-01": ext("2-01", "compliant", evidence=[]),
        "3-09": ext("3-09", "compliant", evidence=[]),
    })
    r = by_id(engine().evaluate("t-s02", f, ex))
    assert (r["2-01"].verdict, r["2-01"].reason_code) == ("violation", "UNDECLARED_SUBJECT")
    assert r["2-01"].missing_subjects == ["contacts"]
    assert "通讯录" in r["2-01"].display_text
    assert (r["3-09"].verdict, r["3-09"].reason_code) == ("violation", "NO_CONSENT_STATEMENT")
    assert r["3-09"].missing_subjects == ["contacts"]
    assert r["3-09"].verdict != "compliant"
    # 5-01 只看共享声明，不代替 2-01
    assert r["5-01"].verdict == "compliant"


def test_S03_statistics_sdk_declaration_missing_with_categories():
    f = facts(sdks=[SDK_ANALYTICS])
    ex = full_extractions(**{
        "2-01": ext("2-01", "compliant", evidence=[ev("e-201", subject="device_id", declared=True, conf=0.9)]),
        "3-09": ext("3-09", "compliant", evidence=[CONSENT_EV]),
    })
    r = by_id(engine().evaluate("t-s03", f, ex))
    five = r["5-01"]
    assert (five.verdict, five.reason_code) == ("violation", "DECLARATION_MISSING")
    assert five.missing_subjects == ["device_id", "usage_behavior"]
    assert len(five.missing_categories) == 1
    item = five.missing_categories[0]
    assert (item.category_id, item.category_label) == ("analytics", "统计/分析")
    assert item.packages == ["com.umeng.analytics"]
    assert item.required_subjects == ["device_id", "usage_behavior"]
    assert item.gap_kind == "no_sharing_section"
    # 2-01：usage_behavior 未声明 → 未逐项声明（S03 取决于是否声明，此处未声明）
    assert (r["2-01"].verdict, r["2-01"].reason_code) == ("violation", "UNDECLARED_SUBJECT")
    assert r["2-01"].missing_subjects == ["usage_behavior"]


def test_S04_ambiguous_sentence_undetermined_and_no_consent():
    f = facts(permissions=[PHONE_STATE])
    ex = full_extractions(**{
        "2-01": ext("2-01", "undetermined", evidence=[ev("e-201", subject="device_id", declared=True, conf=0.7)]),
        "3-09": ext("3-09", "undetermined", evidence=[]),
    })
    r = by_id(engine().evaluate("t-s04", f, ex))
    assert (r["2-01"].verdict, r["2-01"].reason_code) == ("undetermined", "AMBIGUOUS")
    assert (r["3-09"].verdict, r["3-09"].reason_code) == ("violation", "NO_CONSENT_STATEMENT")


def test_S05_no_sharing_section_declaration_missing():
    f = facts(sdks=[SDK_PUSH])
    ex = full_extractions(**{
        "2-01": ext("2-01", "compliant", evidence=[
            ev("e-201a", subject="device_id", declared=True, conf=0.9),
            ev("e-201b", subject="app_list", declared=True, conf=0.9),
        ]),
        "3-09": ext("3-09", "compliant", evidence=[CONSENT_EV]),
    })
    r = by_id(engine().evaluate("t-s05", f, ex))
    five = r["5-01"]
    assert (five.verdict, five.reason_code) == ("violation", "DECLARATION_MISSING")
    assert five.missing_categories[0].category_id == "push_thirdparty"
    assert five.missing_categories[0].category_label == "推送（第三方推送）"
    assert five.missing_categories[0].gap_kind == "no_sharing_section"
    assert five.missing_subjects == ["app_list", "device_id"]
    assert "不代表已向第三方提供数据" in five.display_text
    assert r["2-01"].verdict == "compliant"


def _long_sentence_65() -> str:
    s = "我们收集您的个人信息用于提供基础服务保障账号安全改进产品体验并履行法定义务"
    while len(s) < 65:
        s += "等"
    assert len(s) == 65
    return s


def test_S06_long_sentence():
    long_sentence = _long_sentence_65()
    text = base_text() + long_sentence + "。"
    # 补足到 3.6 万字：重复正文，保持每句短句
    filler = "。".join(BASE_SENTENCES * 2) + "。"
    while len(text) < 36000:
        text += filler
    f = facts(text=text, char_count=len(text))
    ex = full_extractions()
    r = by_id(engine().evaluate("t-s06", f, ex))
    assert (r["2-04"].verdict, r["2-04"].reason_code) == ("violation", "LONG_SENTENCE")
    assert "句长 65 字" in r["2-04"].display_text
    assert len(r["2-04"].evidence_ids) >= 1


def test_S07_no_policy_text_no_links():
    f = facts(found=False, text="", url_hints=())
    r = by_id(engine().evaluate("t-s07", f, []))
    assert (r["1-01"].verdict, r["1-01"].reason_code) == ("violation", "NO_POLICY_IN_PACKAGE")
    assert r["1-01"].display_text == "安装包内未提供可获取的隐私政策文本"
    assert r["1-01"].missing_subjects == []
    for cid in ("2-01", "2-04", "3-09", "5-01") + B_CLAUSES:
        assert (r[cid].verdict, r[cid].reason_code) == ("undetermined", "TEXT_ABSENT"), cid
    assert not any(x.verdict == "compliant" for x in r.values())


def test_S07_variant_url_hint_only_is_undetermined():
    f = facts(found=False, text="", url_hints=["https://example.com/privacy"])
    r = by_id(engine().evaluate("t-s07b", f, []))
    assert (r["1-01"].verdict, r["1-01"].reason_code) == ("undetermined", "POLICY_URL_ONLY")
    assert r["1-01"].display_text == "包内仅有政策链接，未提供文本内容"


def test_hardening_partial_cannot_be_compliant_and_blocks_no_policy_hit():
    # ① partial + 文本正常 → 全部 A 类（含 1-01）不得 compliant
    f = facts(permissions=[CONTACTS], text=base_text(with_share=True), completeness="partial")
    r = by_id(engine().evaluate("t-hard", f, full_extractions()))
    for cid in A_CLAUSES:
        assert r[cid].verdict != "compliant", cid
        assert (r[cid].verdict, r[cid].reason_code) == ("undetermined", "PARTIAL_MANIFEST"), cid
    # ② partial + 读不到政策 → 不得判 NO_POLICY_IN_PACKAGE
    f2 = facts(found=False, text="", completeness="partial")
    r2 = by_id(engine().evaluate("t-hard2", f2, []))
    assert (r2["1-01"].verdict, r2["1-01"].reason_code) == ("undetermined", "PARTIAL_MANIFEST")
    # ③ partial + 明确形态缺陷（仅口号）→ 仍可 HIT，不被加固降级吃掉
    f3 = facts(text=base_text(), completeness="partial")
    ex = full_extractions(**{"1-01": ext("1-01", "violation", evidence=[ev("e-101", conf=0.9)], notes="仅口号")})
    r3 = by_id(engine().evaluate("t-hard3", f3, ex))
    assert (r3["1-01"].verdict, r3["1-01"].reason_code) == ("violation", "SLOGAN_OR_TOC_ONLY")
    assert "仅口号" in r3["1-01"].display_text


# ───────────────────────────── 门禁 G2/G3/G4 与 A 类其它分支 ─────────────────────────────

def test_unparseable_gate_marks_all_judgeable_undetermined():
    f = facts(permissions=[CONTACTS], completeness="unparseable", text=base_text(with_share=True))
    r = by_id(engine().evaluate("t-g2", f, full_extractions()))
    for cid in A_CLAUSES + B_CLAUSES:
        assert (r[cid].verdict, r[cid].reason_code) == ("undetermined", "APK_UNPARSEABLE"), cid


def test_model_unavailable_gate_without_valid_extractions():
    f = facts(permissions=[CONTACTS], text=base_text(with_share=True))
    r = by_id(engine().evaluate("t-g3", f, []))
    for cid in A_CLAUSES + B_CLAUSES:
        assert (r[cid].verdict, r[cid].reason_code) == ("undetermined", "MODEL_UNAVAILABLE"), cid
    # valid=False 的抽取同样视为无有效抽取
    bad = ClauseExtraction(clause_id="2-01", verdict="compliant", confidence=0.9, valid=False)
    r2 = by_id(engine().evaluate("t-g3b", f, [bad]))
    assert r2["2-01"].reason_code == "MODEL_UNAVAILABLE"


def test_chunk_insufficient_gate_via_context():
    f = facts(permissions=[CONTACTS], text=base_text(with_share=True))
    ctx = EngineContext(chunks_by_clause={"2-01": 0, "1-03": 2})
    r = by_id(engine().evaluate("t-g4", f, full_extractions(), ctx))
    assert (r["2-01"].verdict, r["2-01"].reason_code) == ("undetermined", "CHUNK_INSUFFICIENT")
    assert r["2-04"].verdict == "compliant"  # 未在字典中出现的条款不受影响
    assert r["1-01"].verdict == "compliant"


def test_1_01_short_policy_or_image_only_or_low_conf():
    short = facts(text="我们重视个人信息保护。", char_count=12)
    r = by_id(engine().evaluate("t-101a", short, full_extractions()))
    assert (r["1-01"].verdict, r["1-01"].reason_code) == ("undetermined", "CHUNK_INSUFFICIENT")

    img = facts(image_only=True)
    r = by_id(engine().evaluate("t-101b", img, full_extractions()))
    assert (r["1-01"].verdict, r["1-01"].reason_code) == ("undetermined", "TEXT_ABSENT")

    f = facts(text=base_text(with_share=True))
    ex = full_extractions(**{"1-01": ext("1-01", "compliant", conf=0.5, evidence=[ev("e-101", conf=0.5)])})
    r = by_id(engine().evaluate("t-101c", f, ex))
    assert (r["1-01"].verdict, r["1-01"].reason_code) == ("undetermined", "AMBIGUOUS")
    # compliant 但无 evidence → 同样 AMBIGUOUS
    ex2 = full_extractions(**{"1-01": ext("1-01", "compliant", conf=0.95, evidence=[])})
    r2 = by_id(engine().evaluate("t-101d", f, ex2))
    assert (r2["1-01"].verdict, r2["1-01"].reason_code) == ("undetermined", "AMBIGUOUS")


def test_2_01_low_confidence_and_partial_and_no_evidence():
    f = facts(permissions=[CONTACTS], text=base_text(with_share=True))
    ex = full_extractions(**{
        "2-01": ext("2-01", "compliant", evidence=[ev("e-201", subject="contacts", declared=True, conf=0.5)]),
    })
    r = by_id(engine().evaluate("t-201a", f, ex))
    assert (r["2-01"].verdict, r["2-01"].reason_code) == ("undetermined", "LOW_CONFIDENCE")
    # 否证型 evidence（declared=False）不计入 S_d
    ex2 = full_extractions(**{
        "2-01": ext("2-01", "compliant", evidence=[ev("e-201", subject="contacts", declared=False, conf=0.95)]),
    })
    r2 = by_id(engine().evaluate("t-201b", f, ex2))
    assert (r2["2-01"].verdict, r2["2-01"].reason_code) == ("violation", "UNDECLARED_SUBJECT")
    # 空清单
    f3 = facts(text=base_text(with_share=True))
    r3 = by_id(engine().evaluate("t-201c", f3, full_extractions()))
    assert (r3["2-01"].verdict, r3["2-01"].reason_code) == ("undetermined", "NO_EVIDENCE")


def test_2_04_coercive_triggers_3_09_cross_linkage():
    text = base_text(with_share=True) + "您继续使用即表示同意本政策。"
    f = facts(permissions=[CONTACTS], text=text)
    r = by_id(engine().evaluate("t-coerce", f, full_extractions()))
    assert (r["2-04"].verdict, r["2-04"].reason_code) == ("violation", "COERCIVE_CONSENT")
    assert (r["3-09"].verdict, r["3-09"].reason_code) == ("violation", "COERCIVE_CONSENT")
    assert "继续使用即表示同意" in r["2-04"].display_text
    assert r["3-09"].missing_subjects  # I7


def test_2_04_buried_clause():
    body = base_text(with_share=False)
    text = "个人信息保护政策\n" + body + "\n其他\n我们与第三方共享相关信息。"
    f = facts(permissions=[CONTACTS], text=text)
    r = by_id(engine().evaluate("t-buried", f, full_extractions()))
    assert (r["2-04"].verdict, r["2-04"].reason_code) == ("violation", "BURIED_CLAUSE")
    assert "其他" in r["2-04"].display_text


def test_2_04_truncated_only_keyword_branch():
    f = facts(permissions=[CONTACTS], text=base_text(with_share=True), truncated=True)
    r = by_id(engine().evaluate("t-trunc", f, full_extractions()))
    assert (r["2-04"].verdict, r["2-04"].reason_code) == ("undetermined", "TEXT_TRUNCATED")
    # 截断但命中胁迫短语 → 仍 HIT
    f2 = facts(permissions=[CONTACTS], text=base_text(with_share=True) + "不同意则无法使用本服务。", truncated=True)
    r2 = by_id(engine().evaluate("t-trunc2", f2, full_extractions()))
    assert (r2["2-04"].verdict, r2["2-04"].reason_code) == ("violation", "COERCIVE_CONSENT")


def test_3_09_low_confidence_consent():
    f = facts(permissions=[CONTACTS], text=base_text(with_share=True))
    ex = full_extractions(**{
        "3-09": ext("3-09", "compliant", evidence=[ev("ev-c", declared=True, conf=0.4)]),
    })
    r = by_id(engine().evaluate("t-309", f, ex))
    assert (r["3-09"].verdict, r["3-09"].reason_code) == ("undetermined", "LOW_CONFIDENCE")
    # 无任何信息项 → NO_EVIDENCE（不是合规）
    f2 = facts(text=base_text(with_share=True))
    r2 = by_id(engine().evaluate("t-309b", f2, full_extractions()))
    assert (r2["3-09"].verdict, r2["3-09"].reason_code) == ("undetermined", "NO_EVIDENCE")


# ───────────────────────────── 5-01 各分支 ─────────────────────────────

def test_5_01_only_negation():
    text = base_text(with_share=False) + "我们不会向第三方共享您的个人信息。"
    r = by_id(engine().evaluate("t-501-neg", facts(sdks=[SDK_PUSH], text=text), full_extractions()))
    five = r["5-01"]
    assert (five.verdict, five.reason_code) == ("violation", "ONLY_NEGATION")
    assert five.missing_categories[0].gap_kind == "only_denial"
    assert five.missing_subjects == ["app_list", "device_id"]


def test_5_01_checklist_external_only():
    text = base_text(with_share=False) + "第三方共享信息详见《第三方共享清单》。"
    r = by_id(engine().evaluate("t-501-ext", facts(sdks=[SDK_ANALYTICS], text=text), full_extractions()))
    five = r["5-01"]
    assert (five.verdict, five.reason_code) == ("violation", "CHECKLIST_EXTERNAL_ONLY")
    assert five.missing_categories and five.missing_categories[0].gap_kind == "category_not_listed"


def test_5_01_no_sdk_section_category_not_covered():
    text = base_text(with_share=True)  # 有"共享"，但没有"第三方 SDK"专章
    r = by_id(engine().evaluate("t-501-nosdk", facts(sdks=[SDK_ANALYTICS], text=text), full_extractions()))
    five = r["5-01"]
    assert (five.verdict, five.reason_code) == ("violation", "CATEGORY_NOT_COVERED")
    assert five.missing_categories[0].gap_kind == "no_sdk_section"


def test_5_01_sdk_section_but_category_not_listed():
    text = base_text(with_share=True) + "我们接入第三方 SDK 前会进行评估。"
    r = by_id(engine().evaluate("t-501-cat", facts(sdks=[SDK_ANALYTICS], text=text), full_extractions()))
    five = r["5-01"]
    assert (five.verdict, five.reason_code) == ("violation", "CATEGORY_NOT_COVERED")
    assert five.missing_categories[0].gap_kind == "category_not_listed"
    assert five.missing_categories[0].category_id == "analytics"
    assert "统计/分析" in five.display_text


def test_5_01_compliant_when_categories_listed():
    text = base_text(with_share=True) + "我们接入第三方 SDK 提供统计分析和消息推送服务。"
    r = by_id(engine().evaluate("t-501-ok", facts(sdks=[SDK_ANALYTICS], text=text), full_extractions()))
    assert (r["5-01"].verdict, r["5-01"].reason_code) == ("compliant", "OK")


def test_5_01_no_thirdparty_evidence_is_not_compliant():
    r = by_id(engine().evaluate("t-501-none", facts(permissions=[CONTACTS], text=base_text(with_share=False)),
                                full_extractions()))
    assert (r["5-01"].verdict, r["5-01"].reason_code) == ("undetermined", "NO_THIRDPARTY_EVIDENCE")
    assert not any(x.verdict == "compliant" for x in r.values() if x.clause_id == "5-01")


# ───────────────────────────── B 类模板 ─────────────────────────────

def test_b_class_template_branches():
    f = facts(permissions=[CONTACTS], text=base_text(with_share=True))
    ex = full_extractions(**{
        "3-04": ext("3-04", "clue_found", notes="仅写您有权删除，未给出删除路径"),
        "3-06": ext("3-06", "clue_absent"),
        "6-01": ext("6-01", "clue_found", notes="只写有权查阅，未说明答复时限"),
        "1-04": ext("1-04", "undetermined", notes="语言判定证据不足"),
    })
    r = by_id(engine().evaluate("t-b", f, ex))
    assert (r["3-04"].verdict, r["3-04"].reason_code) == ("clue_found", "MISSING_ELEMENT")
    assert "待人工确认" in r["3-04"].display_text and "删除路径" in r["3-04"].display_text
    assert (r["3-06"].verdict, r["3-06"].reason_code) == ("clue_absent", "OK")
    assert "待人工确认" in r["3-06"].display_text
    assert (r["6-01"].verdict, r["6-01"].reason_code) == ("clue_found", "MISSING_ELEMENT")
    assert (r["1-04"].verdict, r["1-04"].reason_code) == ("undetermined", "AMBIGUOUS")
    assert r["1-03"].verdict == "clue_absent"
    for cid in B_CLAUSES:
        assert r[cid].verdict not in ("violation", "compliant")
        assert "待人工确认" in r[cid].display_text


def test_b_class_4_01_needs_feature_list_and_3_06_no_account():
    f = facts(permissions=[CONTACTS], text=base_text(with_share=True))
    r = by_id(engine().evaluate("t-b2", f, full_extractions()))
    assert (r["4-01"].verdict, r["4-01"].reason_code) == ("undetermined", "CHUNK_INSUFFICIENT")
    assert "缺功能清单" in r["4-01"].display_text
    # 提供功能清单后走模板
    r2 = by_id(engine().evaluate("t-b3", f, full_extractions(), EngineContext(feature_list=["通讯录同步"])))
    assert (r2["4-01"].verdict, r2["4-01"].reason_code) == ("clue_absent", "OK")
    # 无账号体系 → 3-06 NO_CLUE 并注明
    r3 = by_id(engine().evaluate("t-b4", f, full_extractions(), EngineContext(has_account=False)))
    assert (r3["3-06"].verdict, r3["3-06"].reason_code) == ("clue_absent", "OK")
    assert "无账号体系" in r3["3-06"].display_text


def test_b_class_an_invalid_verdict_is_treated_as_unavailable():
    f = facts(permissions=[CONTACTS], text=base_text(with_share=True))
    ex = full_extractions(**{"3-08": ext("3-08", "violation")})
    r = by_id(engine().evaluate("t-b5", f, ex))
    assert (r["3-08"].verdict, r["3-08"].reason_code) == ("undetermined", "MODEL_UNAVAILABLE")


# ───────────────────────────── 不变量 I1—I11 与结构 ─────────────────────────────

def _all_scenarios():
    out = {}
    out["S01"] = (facts(permissions=[CONTACTS], text=base_text(with_share=True)), full_extractions(), EngineContext())
    out["S02"] = (facts(permissions=[CONTACTS], text=base_text(with_share=True)), full_extractions(**{
        "2-01": ext("2-01", "compliant", evidence=[]), "3-09": ext("3-09", "compliant", evidence=[])}), EngineContext())
    out["S03"] = (facts(sdks=[SDK_ANALYTICS]), full_extractions(**{"2-01": ext("2-01", "compliant", evidence=[
        ev("e-201", subject="device_id", declared=True, conf=0.9)]), "3-09": ext("3-09", "compliant", evidence=[CONSENT_EV])}), EngineContext())
    out["S05"] = (facts(sdks=[SDK_PUSH]), full_extractions(**{"2-01": ext("2-01", "compliant", evidence=[
        ev("e-1", subject="device_id", declared=True, conf=0.9), ev("e-2", subject="app_list", declared=True, conf=0.9)]),
        "3-09": ext("3-09", "compliant", evidence=[CONSENT_EV])}), EngineContext())
    out["S07"] = (facts(found=False, text="", url_hints=()), [], EngineContext())
    out["S07b"] = (facts(found=False, text="", url_hints=["https://e.example/p"]), [], EngineContext())
    out["coerce"] = (facts(permissions=[CONTACTS], text=base_text(with_share=True) + "不同意则无法使用本应用。"), full_extractions(), EngineContext())
    out["partial"] = (facts(permissions=[CONTACTS], text=base_text(with_share=True), completeness="partial"), full_extractions(), EngineContext())
    out["onlyneg"] = (facts(sdks=[SDK_PUSH], text=base_text() + "我们不会向第三方共享您的个人信息。"), full_extractions(), EngineContext())
    return out


@pytest.mark.parametrize("name", list(_all_scenarios().keys()))
def test_invariants_I1_to_I11(name):
    f, ex, ctx = _all_scenarios()[name]
    results = engine().evaluate(f"t-{name}", f, ex, ctx)
    r = by_id(results)
    declared_by_clause = {
        x.clause_id: {e.subject for e in x.evidence if e.declared and e.subject}
        for x in ex if x.valid
    }
    # 结构
    assert [x.clause_id for x in results] == list(ALL_CLAUSES)
    assert len(results) == 31 and len(A_CLAUSES) == 5 and len(B_CLAUSES) == 7 and len(C_CLAUSES) == 19
    assert all(x.task_id == f"t-{name}" for x in results)
    for x in results:
        cid, cls = x.clause_id, x.clause_class
        assert cls == ("A" if cid in A_CLAUSES else "B" if cid in B_CLAUSES else "C")
        # I8
        assert x.reason_code in REASON_CODES, (cid, x.reason_code)
        # I1 / I7
        if x.verdict == "violation":
            assert len(x.evidence_ids) >= 1, cid
            if cid in ("2-01", "3-09", "5-01"):
                assert x.missing_subjects, cid
        # I2
        if x.verdict == "compliant":
            assert f.meta.static_completeness == "complete", cid
        # I3 / I4
        if cls == "A":
            assert x.verdict not in ("clue_found", "clue_absent"), cid
        if cls == "B":
            assert x.verdict not in ("violation", "compliant"), cid
            assert "待人工确认" in x.display_text or x.reason_code == "TEXT_ABSENT", cid
        # I5
        if cls == "C":
            assert x.evidence_ids == [] and x.confidence is None, cid
            assert x.verdict == "not_covered"
        # I6
        assert not (set(x.missing_subjects) & declared_by_clause.get(cid, set())), cid
        # I9
        if x.reason_code == "NO_POLICY_IN_PACKAGE":
            assert f.policy.found is False and f.policy.url_hints == [] and f.meta.static_completeness == "complete"
        # I10 / I11
        if x.missing_categories:
            assert cid == "5-01"
        if cid == "5-01" and x.reason_code in ("ONLY_NEGATION", "CHECKLIST_EXTERNAL_ONLY", "DECLARATION_MISSING", "CATEGORY_NOT_COVERED"):
            assert x.missing_categories, name
        for item in x.missing_categories:
            assert item.required_subjects, cid
            assert item.gap_kind in ("no_sharing_section", "no_sdk_section", "category_not_listed", "only_denial")
            assert item.category_id in engine().mappings.sdk_categories
        if cid != "5-01":
            assert x.missing_categories == []
    # 只有 1-01 可出现 NO_POLICY_IN_PACKAGE / POLICY_URL_ONLY；C 类永不被模型/门禁改写
    for x in results:
        if x.reason_code in ("NO_POLICY_IN_PACKAGE", "POLICY_URL_ONLY"):
            assert x.clause_id == "1-01"
        if x.clause_class == "C":
            assert x.prompt_version == "" and x.rule_factor == 1.0
        assert x.decided_at == "2026-12-23T12:00:00+00:00"


def test_S08_and_remaining_clue_shape_not_applicable_statically():
    """S08（自绘弹窗 + 无注销）的 B 类线索形态：3-04/3-06 CLUE，全 A 类不出 HIT 是运行时样本的前提；
    静态可验证的是 B 类永不输出 violation/compliant（见上文），此处用 CLUE 形态再确认一次。"""
    f = facts(permissions=[CONTACTS], text=base_text(with_share=True))
    ex = full_extractions(**{
        "3-04": ext("3-04", "clue_found", notes="未说明删除/更正路径"),
        "3-06": ext("3-06", "clue_found", notes="未见注销入口与后果说明"),
    })
    r = by_id(engine().evaluate("t-s08", f, ex))
    assert (r["3-04"].verdict, r["3-04"].reason_code) == ("clue_found", "MISSING_ELEMENT")
    assert (r["3-06"].verdict, r["3-06"].reason_code) == ("clue_found", "MISSING_ELEMENT")
    for cid in B_CLAUSES:
        assert r[cid].verdict not in ("violation", "compliant")
