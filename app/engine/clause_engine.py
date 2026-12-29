"""M5 规则引擎 `ClauseEngine`（判定表 v1.1，rule_version = re-v1.1）。

实现约定（与判定表一一对应，代码里不出现表外分支）：

* 每棵树 = 一个按判定表顺序排列的 if/elif 链，命中即 return。
* 内部四态 HIT / MISS / INSUFFICIENT / CLUE / NO_CLUE 在落库前映射为对外三态
  （violation / compliant / undetermined / clue_found / clue_absent / not_covered）。
* 门禁 G1→G2→G3→G4 先于 A 类（1-01 例外，走 §2.1 自身分档）与 B 类模板；C 类固定输出。
* 规则侧直接成立的违规（如 NO_POLICY_IN_PACKAGE、UNDECLARED_SUBJECT）没有模型证据条目，
  evidence_ids 记一条确定性的规则轨迹 `rule:<clause>:<reason>`，由 TaskService 落为
  规则证据行（quote 取 ApkFacts 中的观测事实），以满足不变量 I1。
* 置信度（§6）：conf_final = min(model_conf, rule_factor)。显式降级只发生在判定表写明的地方
  （1-01 compliant 置信度 < 0.6、2-01 声明证据置信度 < 0.6、3-09 同意表述置信度 < 0.6）；
  规则侧确定成立的违约（如阈值类 LONG_SENTENCE，rule_factor=0.55）不被 §6 二次降级——
  否则与 §9 的 S06 期望（HIT LONG_SENTENCE）冲突。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from app.domain.extraction import ClauseExtraction, EvidenceItem
from app.domain.facts import ApkFacts, SdkHit
from app.domain.result import CategoryItem, ClauseResult
from app.engine import texts
from app.mapping import Mappings, SdkCategory, load_mappings

RULE_VERSION = "re-v1.1"

A_CLAUSES = ("1-01", "2-01", "2-04", "3-09", "5-01")
B_CLAUSES = ("1-03", "1-04", "3-04", "3-06", "3-08", "4-01", "6-01")
C_CLAUSES = (
    "1-02",
    "2-02",
    "2-03",
    "3-01",
    "3-02",
    "3-03",
    "3-05",
    "3-07",
    "4-02",
    "4-03",
    "4-04",
    "4-05",
    "4-06",
    "5-02",
    "5-03",
    "6-02",
    "6-03",
    "6-04",
    "6-05",
)
ALL_CLAUSES = tuple(sorted(A_CLAUSES + B_CLAUSES + C_CLAUSES, key=lambda c: tuple(int(x) for x in c.split("-"))))

CLASS_OF = {**{c: "A" for c in A_CLAUSES}, **{c: "B" for c in B_CLAUSES}, **{c: "C" for c in C_CLAUSES}}

# §6 置信度规则因子
RF_DIRECT = 1.00  # 直接命中（权限名精确 + 文本明确表述）
RF_MAPPED = 0.90  # 经 mapping 派生（subject 归一、类别映射）
RF_CROSS = 0.70  # 需跨段/跨块合并才能成立
RF_THRESHOLD = 0.55  # 依赖阈值判断（60 字、5%、关键词命中）

DISPLAY_COMPLIANT = "该观测面未发现不一致"
DISPLAY_NO_POLICY = "安装包内未提供可获取的隐私政策文本"
DISPLAY_URL_ONLY = "包内仅有政策链接，未提供文本内容"
DISPLAY_PARTIAL = "安装包解析不完整（可能加固），无法给出确定结论"
DISPLAY_C_CLASS = "需动态测试/人工核查，本工具不覆盖"
DISPLAY_MAYBE = "无法判定"

_MAX_RULE_EVIDENCE = 12


@dataclass(frozen=True)
class EngineContext:
    """规则引擎的上下文输入（不属于 ApkFacts / ClauseExtraction 的部分）。"""

    feature_list: list[str] | None = None  # 人工输入的业务功能清单；None/空 时 4-01 记 CHUNK_INSUFFICIENT
    has_account: bool = True  # 是否存在账号体系（3-06）
    chunks_by_clause: dict[str, int] | None = None  # 剪枝后各条款可用片段数；None 表示不启用 G4 检查


@dataclass
class _Ctx:
    """一次 evaluate() 的只读运行上下文。"""

    task_id: str
    facts: ApkFacts
    ext: ClauseExtraction | None
    options: EngineContext
    decided_at: str
    prompt_version: str
    mappings: Mappings

    @property
    def sc(self) -> str:
        return self.facts.meta.static_completeness

    @property
    def policy(self):
        return self.facts.policy


def _eids(ext: ClauseExtraction | None) -> list[str]:
    if ext is None:
        return []
    seen: list[str] = []
    for e in ext.evidence:
        if e.id and e.id not in seen:
            seen.append(e.id)
    return seen


def _rule_eid(clause_id: str, reason: str) -> str:
    return f"rule:{clause_id}:{reason}"


def _ev_conf(e: EvidenceItem, ext: ClauseExtraction) -> float:
    return e.confidence if e.confidence is not None else ext.confidence


def _model_conf(ext: ClauseExtraction | None, default: float = 0.0) -> float:
    return ext.confidence if ext is not None else default


def _round(x: float) -> float:
    return round(float(x), 4)


class ClauseEngine:
    """规则引擎：输入 ApkFacts + 有效抽取列表，输出 31 条 ClauseResult。"""

    def __init__(
        self,
        mappings: Mappings | None = None,
        *,
        prompt_version: str = "prompt-v1.0",
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.mappings = mappings or load_mappings()
        self.prompt_version = prompt_version
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    # ───────────────────────────── 公开入口 ─────────────────────────────

    def evaluate(
        self,
        task_id: str,
        facts: ApkFacts,
        extractions: list[ClauseExtraction] | None = None,
        context: EngineContext | None = None,
    ) -> list[ClauseResult]:
        options = context or EngineContext()
        decided_at = self._clock().astimezone(timezone.utc).isoformat(timespec="seconds")
        by_clause: dict[str, ClauseExtraction] = {}
        for ext in extractions or []:
            if ext.valid and ext.clause_id in CLASS_OF and ext.clause_id not in by_clause:
                by_clause[ext.clause_id] = ext

        results: list[ClauseResult] = []
        for clause_id in ALL_CLAUSES:
            cls = CLASS_OF[clause_id]
            ext = by_clause.get(clause_id)
            ctx = _Ctx(task_id, facts, ext, options, decided_at, self.prompt_version, self.mappings)
            if cls == "C":
                results.append(self._c_fixed(clause_id, ctx))
            elif cls == "B":
                results.append(self._b_template(clause_id, ctx))
            elif clause_id == "1-01":
                results.append(self._tree_1_01(ctx))
            else:
                gated = self._gate(clause_id, ctx)
                if gated is not None:
                    results.append(gated)
                elif clause_id == "2-01":
                    results.append(self._tree_2_01(ctx))
                elif clause_id == "2-04":
                    results.append(self._tree_2_04(ctx))
                elif clause_id == "3-09":
                    results.append(self._tree_3_09(ctx))
                elif clause_id == "5-01":
                    results.append(self._tree_5_01(ctx))
                else:  # pragma: no cover - ALL_CLAUSES 已穷举
                    raise AssertionError(f"未知 A 类条款 {clause_id}")
        return results

    # ───────────────────────────── 结果构造 ─────────────────────────────

    def _mk(
        self,
        c: _Ctx,
        clause_id: str,
        verdict: str,
        reason: str,
        display: str,
        *,
        rule_factor: float,
        missing_subjects: list[str] | None = None,
        missing_categories: list[CategoryItem] | None = None,
        evidence_ids: list[str] | None = None,
        confidence: float | None = None,
    ) -> ClauseResult:
        """构造一条 ClauseResult；clause_id 显式给出（门禁分支下 ext 可能为 None）。"""
        ext = c.ext if (c.ext is not None and c.ext.clause_id == clause_id) else None
        return ClauseResult(
            task_id=c.task_id,
            clause_id=clause_id,
            clause_class=CLASS_OF[clause_id],
            verdict=verdict,
            reason_code=reason,
            display_text=display,
            missing_subjects=list(missing_subjects or []),
            missing_categories=list(missing_categories or []),
            evidence_ids=list(evidence_ids or []),
            confidence=confidence,
            rule_factor=rule_factor,
            prompt_version=c.prompt_version if ext is not None else "",
            decided_at=c.decided_at,
        )

    def _conf(self, ext: ClauseExtraction | None, rule_factor: float) -> float:
        return _round(min(_model_conf(ext, 0.0), rule_factor))

    # ───────────────────────────── 门禁 ─────────────────────────────

    def _gate(self, clause_id: str, c: _Ctx) -> ClauseResult | None:
        p = c.policy
        # G1 政策缺失（1-01 已在 evaluate 中绕开；其余 A 类与全部 B 类）
        if not p.found or p.image_only:
            return self._mk(
                c, clause_id, "undetermined", "TEXT_ABSENT",
                "未取得可解析的隐私政策文本，无法判定",
                rule_factor=RF_DIRECT, evidence_ids=[], confidence=0.0,
            )
        # G2 清单不可信
        if c.sc == "unparseable":
            return self._mk(
                c, clause_id, "undetermined", "APK_UNPARSEABLE",
                "安装包清单无法解析，本工具不给出结论",
                rule_factor=RF_DIRECT, evidence_ids=[], confidence=0.0,
            )
        # G3 模型不可用（该条款无任何有效抽取）
        if c.ext is None:
            return self._mk(
                c, clause_id, "undetermined", "MODEL_UNAVAILABLE",
                "模型服务不可用或该条款无有效抽取结果，无法判定",
                rule_factor=RF_DIRECT, evidence_ids=[], confidence=0.0,
            )
        # G4 片段不足
        chunks = c.options.chunks_by_clause
        if chunks is not None and clause_id in chunks and chunks[clause_id] <= 0:
            return self._mk(
                c, clause_id, "undetermined", "CHUNK_INSUFFICIENT",
                "该条款没有可用的政策片段，无法判定",
                rule_factor=RF_DIRECT, evidence_ids=_eids(c.ext),
                confidence=self._conf(c.ext, RF_DIRECT),
            )
        return None

    # ───────────────────────────── §2.1 条款 1-01 ─────────────────────────────

    def _tree_1_01(self, c: _Ctx) -> ClauseResult:
        cid = "1-01"
        p = c.policy
        sc = c.sc
        ext = c.ext
        if sc == "unparseable":
            return self._mk(c, cid, "undetermined", "APK_UNPARSEABLE", "安装包清单无法解析，本工具不给出结论",
                            rule_factor=RF_DIRECT, confidence=0.0)
        # ── 阶段 A：政策存在性（口径 A3）──
        if not p.found and sc == "partial":
            return self._mk(c, cid, "undetermined", "PARTIAL_MANIFEST",
                            "安装包解析不完整（可能加固，assets 可能被加密），不能确认包内是否提供隐私政策",
                            rule_factor=RF_DIRECT, confidence=0.0)
        if not p.found and len(p.url_hints) == 0:
            return self._mk(c, cid, "violation", "NO_POLICY_IN_PACKAGE", DISPLAY_NO_POLICY,
                            rule_factor=RF_DIRECT, evidence_ids=[_rule_eid(cid, "NO_POLICY_IN_PACKAGE")],
                            confidence=1.0)
        if not p.found and len(p.url_hints) > 0:
            return self._mk(c, cid, "undetermined", "POLICY_URL_ONLY", DISPLAY_URL_ONLY,
                            rule_factor=RF_DIRECT, confidence=0.0)
        if p.image_only:
            return self._mk(c, cid, "undetermined", "TEXT_ABSENT", "隐私政策为图片，无文字层可解析",
                            rule_factor=RF_DIRECT, confidence=0.0)
        if p.char_count < 200:
            return self._mk(c, cid, "undetermined", "CHUNK_INSUFFICIENT",
                            f"隐私政策文本仅 {p.char_count} 字（<200），不足以判断是否载明收集使用规则",
                            rule_factor=RF_DIRECT, confidence=0.0)
        # ── 阶段 B：文本可用时的形态判定 ──
        if ext is None:
            return self._mk(c, cid, "undetermined", "MODEL_UNAVAILABLE",
                            "模型服务不可用或该条款无有效抽取结果，无法判定",
                            rule_factor=RF_DIRECT, confidence=0.0)
        if ext.verdict == "violation":
            form = ext.notes or "仅有口号/目录/标题"
            return self._mk(c, cid, "violation", "SLOGAN_OR_TOC_ONLY",
                            f"隐私政策未载明收集使用规则（{form}）", rule_factor=RF_DIRECT,
                            evidence_ids=_eids(ext) or [_rule_eid(cid, "SLOGAN_OR_TOC_ONLY")],
                            confidence=self._conf(ext, RF_DIRECT))
        if sc == "partial":
            return self._mk(c, cid, "undetermined", "PARTIAL_MANIFEST", DISPLAY_PARTIAL,
                            rule_factor=RF_DIRECT, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_DIRECT))
        if ext.verdict == "compliant" and len(ext.evidence) >= 1 and ext.confidence >= 0.6:
            return self._mk(c, cid, "compliant", "OK", "隐私政策文本载明收集使用规则（该观测面未发现不一致）",
                            rule_factor=RF_DIRECT, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_DIRECT))
        # compliant 但置信度 < 0.6，或任何其它形态
        return self._mk(c, cid, "undetermined", "AMBIGUOUS", "政策形态在口号/目录/正文之间不明确，无法判定",
                        rule_factor=RF_DIRECT, evidence_ids=_eids(ext),
                        confidence=self._conf(ext, RF_DIRECT))

    # ───────────────────────────── 公共装配 ─────────────────────────────

    @staticmethod
    def _permission_subjects(facts: ApkFacts) -> set[str]:
        return {p.subject for p in facts.permissions if p.subject}

    def _subject_map(self, facts: ApkFacts) -> set[str]:
        """S_m = 权限清单的 subject ∪ 有声明义务 SDK 的 subjects（判定表 §2.2）。"""
        sm = self._permission_subjects(facts)
        for sdk in facts.sdk_candidates:
            if sdk.declares_obligation:
                sm.update(s for s in sdk.subjects if s)
        return sm

    # ───────────────────────────── §2.2 条款 2-01 ─────────────────────────────

    def _tree_2_01(self, c: _Ctx) -> ClauseResult:
        cid = "2-01"
        ext = c.ext
        assert ext is not None  # 门禁 G3 已保证
        sm = self._subject_map(c.facts)
        sd = {e.subject for e in ext.evidence if e.declared and e.subject}
        missing = sorted(sm - sd)

        if c.sc == "unparseable":
            return self._mk(c, cid, "undetermined", "APK_UNPARSEABLE", "安装包清单无法解析，本工具不给出结论",
                            rule_factor=RF_DIRECT, confidence=0.0)
        if not sm:
            return self._mk(c, cid, "undetermined", "NO_EVIDENCE",
                            "未识别到需要核对的权限或第三方 SDK 信息项，无法判定",
                            rule_factor=RF_MAPPED, confidence=self._conf(ext, RF_MAPPED))
        if missing:
            return self._mk(c, cid, "violation", "UNDECLARED_SUBJECT",
                            f"静态近似：{len(missing)} 项信息项在政策中未见声明（{self.mappings.labels_text(missing)}）",
                            rule_factor=RF_MAPPED, missing_subjects=missing,
                            evidence_ids=[_rule_eid(cid, "UNDECLARED_SUBJECT")],
                            confidence=self._conf(ext, RF_MAPPED))
        if ext.verdict == "undetermined":
            return self._mk(c, cid, "undetermined", "AMBIGUOUS", "抽取结果不确定（如信息项未能映射），无法判定",
                            rule_factor=RF_MAPPED, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_MAPPED))
        low = [e for e in ext.evidence if e.declared and e.subject in sd and _ev_conf(e, ext) < 0.6]
        if low:
            return self._mk(c, cid, "undetermined", "LOW_CONFIDENCE",
                            "部分声明证据置信度不足（<0.6），无法确认已完整声明",
                            rule_factor=RF_MAPPED, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_MAPPED))
        if c.sc == "partial":
            return self._mk(c, cid, "undetermined", "PARTIAL_MANIFEST", DISPLAY_PARTIAL,
                            rule_factor=RF_MAPPED, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_MAPPED))
        return self._mk(c, cid, "compliant", "OK", f"政策已逐项声明清单中的信息项（{DISPLAY_COMPLIANT}）",
                        rule_factor=RF_MAPPED, evidence_ids=_eids(ext),
                        confidence=self._conf(ext, RF_MAPPED))

    # ───────────────────────────── §2.3 条款 2-04 ─────────────────────────────

    def _tree_2_04(self, c: _Ctx) -> ClauseResult:
        cid = "2-04"
        p = c.policy
        ext = c.ext
        if not p.found or p.image_only:
            return self._mk(c, cid, "undetermined", "TEXT_ABSENT", "未取得可解析的隐私政策文本，无法判定",
                            rule_factor=RF_DIRECT, confidence=0.0)
        text = p.text
        # 分支 1：胁迫式同意（最强信号，先判）
        phrase = texts.find_coercive(text)
        if phrase is not None:
            quote = texts.sentence_containing(text, phrase)
            return self._mk(c, cid, "violation", "COERCIVE_CONSENT",
                            f"以胁迫方式征得同意：「{quote}」", rule_factor=RF_THRESHOLD,
                            evidence_ids=_eids(ext) or [_rule_eid(cid, "COERCIVE_CONSENT")],
                            confidence=self._conf(ext, RF_THRESHOLD))
        # 截断：只判关键词分支，句长分支记 TEXT_TRUNCATED
        if p.truncated:
            return self._mk(c, cid, "undetermined", "TEXT_TRUNCATED",
                            "政策文本被截断，仅完成关键词检查，句长与章节结构无法判定",
                            rule_factor=RF_THRESHOLD, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_THRESHOLD))
        # 分支 2：超长句
        long_ones = texts.long_pi_sentences(text, c.mappings)
        if long_ones:
            s = long_ones[0]
            return self._mk(c, cid, "violation", "LONG_SENTENCE",
                            f"疑似误导：个人信息相关句子过长（句长 {len(s)} 字，阈值 {texts.LONG_SENTENCE_THRESHOLD} 字）「{s[:30]}…」",
                            rule_factor=RF_THRESHOLD, evidence_ids=_eids(ext) or [_rule_eid(cid, "LONG_SENTENCE")],
                            confidence=self._conf(ext, RF_THRESHOLD))
        # 分支 3：关键条款藏在"其他/附则/补充说明"
        buried, title, kw = texts.find_buried_clause(text)
        if buried:
            return self._mk(c, cid, "violation", "BURIED_CLAUSE",
                            f"疑似误导：关键条款（{kw}）仅出现在「{title}」章节，且该节不足全文 {int(texts.BURIED_RATIO * 100)}%",
                            rule_factor=RF_THRESHOLD, evidence_ids=_eids(ext) or [_rule_eid(cid, "BURIED_CLAUSE")],
                            confidence=self._conf(ext, RF_THRESHOLD))
        # 分支 4：兜底
        if c.sc == "partial":
            return self._mk(c, cid, "undetermined", "PARTIAL_MANIFEST", DISPLAY_PARTIAL,
                            rule_factor=RF_CROSS, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_CROSS))
        return self._mk(c, cid, "compliant", "OK",
                        f"未命中胁迫式表述、超长句（≥{texts.LONG_SENTENCE_THRESHOLD} 字）与关键条款藏匿（{DISPLAY_COMPLIANT}）",
                        rule_factor=RF_CROSS, evidence_ids=_eids(ext),
                        confidence=self._conf(ext, RF_CROSS))

    # ───────────────────────────── §2.4 条款 3-09 ─────────────────────────────

    def _tree_3_09(self, c: _Ctx) -> ClauseResult:
        cid = "3-09"
        ext = c.ext
        assert ext is not None
        coercive_phrase = texts.find_coercive(c.policy.text)
        sm = self._subject_map(c.facts)
        if c.sc == "unparseable":
            return self._mk(c, cid, "undetermined", "APK_UNPARSEABLE", "安装包清单无法解析，本工具不给出结论",
                            rule_factor=RF_DIRECT, confidence=0.0)
        if coercive_phrase is not None:
            # 与 2-04 同一事实：两处都落库留痕，报告层合并展示（§5 交叉联动）
            declared_consent_subjects = {e.subject for e in ext.evidence if e.declared and e.subject}
            return self._mk(c, cid, "violation", "COERCIVE_CONSENT",
                            f"政策以「{coercive_phrase}」胁迫同意，静态近似：收集前未取得有效同意",
                            rule_factor=RF_THRESHOLD, missing_subjects=sorted(sm - declared_consent_subjects),
                            evidence_ids=[_rule_eid(cid, "COERCIVE_CONSENT")],
                            confidence=self._conf(ext, RF_THRESHOLD))
        if not sm:
            return self._mk(c, cid, "undetermined", "NO_EVIDENCE",
                            "未识别到需要核对同意的权限或第三方 SDK 信息项，无法判定",
                            rule_factor=RF_MAPPED, confidence=self._conf(ext, RF_MAPPED))
        consent = [e for e in ext.evidence if e.declared]
        if not consent:
            return self._mk(c, cid, "violation", "NO_CONSENT_STATEMENT",
                            f"静态近似：政策未见征得同意的表述，涉及 {len(sm)} 项信息项（{self.mappings.labels_text(sorted(sm))}）",
                            rule_factor=RF_MAPPED, missing_subjects=sorted(sm),
                            evidence_ids=[_rule_eid(cid, "NO_CONSENT_STATEMENT")],
                            confidence=self._conf(ext, RF_MAPPED))
        if c.sc == "partial":
            return self._mk(c, cid, "undetermined", "PARTIAL_MANIFEST", DISPLAY_PARTIAL,
                            rule_factor=RF_MAPPED, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_MAPPED))
        if min(_ev_conf(e, ext) for e in consent) < 0.6:
            return self._mk(c, cid, "undetermined", "LOW_CONFIDENCE",
                            "同意表述的证据置信度不足（<0.6），无法确认",
                            rule_factor=RF_MAPPED, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_MAPPED))
        return self._mk(c, cid, "compliant", "OK", f"政策包含征得同意的表述（{DISPLAY_COMPLIANT}）",
                        rule_factor=RF_MAPPED, evidence_ids=_eids(ext),
                        confidence=self._conf(ext, RF_MAPPED))

    # ───────────────────────────── §2.5 条款 5-01 ─────────────────────────────

    def _sdk_categories_in_facts(self, facts: ApkFacts) -> dict[str, list[SdkHit]]:
        out: dict[str, list[SdkHit]] = {}
        for sdk in facts.sdk_candidates:
            if not sdk.declares_obligation:
                continue
            if not (sdk.subjects or sdk.category_id):
                continue
            out.setdefault(sdk.category_id, []).append(sdk)
        return out

    def _listed_category_ids(self, text: str) -> set[str]:
        """文本中被明确列举的 SDK 类别（启发式：类别中文名的词元或 id 出现在政策正文中）。"""
        listed: set[str] = set()
        for cat in self.mappings.sdk_categories.values():
            if cat.id in text:
                listed.add(cat.id)
                continue
            bare = re.sub(r"[（(].*?[)）]", "", cat.label)
            tokens = [t for t in re.split(r"[/、，,\s]+", bare) if len(t) >= 2]
            if any(t in text for t in tokens):
                listed.add(cat.id)
        return listed

    def _category_items(
        self, facts: ApkFacts, gap_kind: str, *, only: set[str] | None = None
    ) -> list[CategoryItem]:
        items: list[CategoryItem] = []
        for cat_id in sorted(self._sdk_categories_in_facts(facts)):
            if only is not None and cat_id not in only:
                continue
            sdks = self._sdk_categories_in_facts(facts)[cat_id]
            cat: SdkCategory | None = self.mappings.sdk_categories.get(cat_id)
            label = cat.label if cat else (sdks[0].category_name or cat_id)
            packages = sorted({
                pat.strip() for s in sdks for pat in s.matched_patterns
                if pat and "." in pat and " " not in pat
            })
            required = list(cat.subjects) if cat else sorted({s for sdk in sdks for s in sdk.subjects})
            gap = gap_kind
            if not packages:
                # 口径 B3 硬约束 3：类别由权限推出、无 SDK 包名时 gap_kind 记 category_not_listed
                gap = "category_not_listed"
            items.append(CategoryItem(
                category_id=cat_id, category_label=label, packages=packages,
                required_subjects=required, gap_kind=gap,
            ))
        return items

    def _tree_5_01(self, c: _Ctx) -> ClauseResult:
        cid = "5-01"
        ext = c.ext
        assert ext is not None
        p = c.policy
        sc = c.sc
        if not p.found or p.image_only:
            return self._mk(c, cid, "undetermined", "TEXT_ABSENT", "未取得可解析的隐私政策文本，无法判定",
                            rule_factor=RF_DIRECT, confidence=0.0)
        text = p.text
        sdk_by_cat = self._sdk_categories_in_facts(c.facts)
        s_sdk: set[str] = set()
        for sdks in sdk_by_cat.values():
            for s in sdks:
                s_sdk.update(x for x in s.subjects if x)
        s_sdk_sorted = sorted(s_sdk)
        match = texts.match_sharing_requirements(text, c.mappings.sharing_requirements)
        req = set(match.hit_ids)
        has_sdk_section = "third_party_sdk_section" in req
        only_negation = match.denial_present and len(req) == 0
        external_only = any(phrase in text for phrase in texts.CHECKLIST_PHRASES)

        def hit(reason: str, display: str, gap_kind: str, *, only: set[str] | None = None) -> ClauseResult:
            cats = self._category_items(c.facts, gap_kind, only=only)
            rule_factor = RF_CROSS if gap_kind in ("no_sdk_section", "category_not_listed") else RF_MAPPED
            return self._mk(c, cid, "violation", reason, display, rule_factor=rule_factor,
                            missing_subjects=s_sdk_sorted, missing_categories=cats,
                            evidence_ids=[_rule_eid(cid, reason)],
                            confidence=self._conf(ext, rule_factor))

        if not s_sdk and not req:
            return self._mk(c, cid, "undetermined", "NO_THIRDPARTY_EVIDENCE",
                            "未识别到有声明义务的第三方 SDK，政策也未见共享/委托处理条款，缺少判定依据",
                            rule_factor=RF_MAPPED, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_MAPPED))
        if only_negation and s_sdk:
            return hit("ONLY_NEGATION", "政策仅否认向第三方共享，未覆盖第三方 SDK 的委托处理/共享情形", "only_denial")
        if external_only:
            return hit("CHECKLIST_EXTERNAL_ONLY", "政策仅写明「详见《第三方共享清单》」，清单内容不在本政策正文内，未逐类列明", "category_not_listed")
        if not req and s_sdk:
            return hit("DECLARATION_MISSING", "声明侧缺失：政策无共享/委托处理章节，未覆盖第三方 SDK 类别（不代表已向第三方提供数据）", "no_sharing_section")
        if not has_sdk_section and s_sdk:
            return hit("CATEGORY_NOT_COVERED", "政策有共享相关条款，但无第三方 SDK 专章/清单，SDK 类别未覆盖", "no_sdk_section")
        if has_sdk_section and s_sdk:
            listed = self._listed_category_ids(text)
            uncovered = {cat_id for cat_id in sdk_by_cat if cat_id not in listed}
            if uncovered:
                names = "、".join(
                    (self.mappings.sdk_categories[cat].label if cat in self.mappings.sdk_categories else cat)
                    for cat in sorted(uncovered)
                )
                return hit("CATEGORY_NOT_COVERED", f"政策列举了第三方 SDK 类别，但未覆盖：{names}", "category_not_listed", only=uncovered)
        if sc == "partial":
            return self._mk(c, cid, "undetermined", "PARTIAL_MANIFEST", DISPLAY_PARTIAL,
                            rule_factor=RF_MAPPED, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_MAPPED))
        return self._mk(c, cid, "compliant", "OK",
                        f"政策声明了第三方共享/SDK 类别，未发现声明侧不一致（{DISPLAY_COMPLIANT}）",
                        rule_factor=RF_MAPPED, evidence_ids=_eids(ext),
                        confidence=self._conf(ext, RF_MAPPED))

    # ───────────────────────────── §3 B 类统一模板 ─────────────────────────────

    def _b_template(self, clause_id: str, c: _Ctx) -> ClauseResult:
        gated = self._gate(clause_id, c)
        if gated is not None:
            return gated
        ext = c.ext
        assert ext is not None
        # 4-01：feature_list 为空 → CHUNK_INSUFFICIENT + note="缺功能清单"（判定表 §3 表）
        if clause_id == "4-01" and not c.options.feature_list:
            return self._mk(c, clause_id, "undetermined", "CHUNK_INSUFFICIENT",
                            "缺功能清单：未提供业务功能清单，无法判断信息项与功能的绑定（待人工确认）",
                            rule_factor=RF_DIRECT, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_DIRECT))
        # 3-06：无账号体系 → NO_CLUE
        if clause_id == "3-06" and not c.options.has_account:
            return self._mk(c, clause_id, "clue_absent", "OK", "未发现线索（待人工确认）：无账号体系",
                            rule_factor=RF_DIRECT, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_DIRECT))
        if ext.verdict == "clue_found":
            detail = ext.notes or "必需要素不完整"
            return self._mk(c, clause_id, "clue_found", "MISSING_ELEMENT", f"发现线索（待人工确认）：{detail}",
                            rule_factor=RF_CROSS, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_CROSS))
        if ext.verdict == "clue_absent":
            detail = f"：{ext.notes}" if ext.notes else ""
            return self._mk(c, clause_id, "clue_absent", "OK", f"未发现线索（待人工确认）{detail}",
                            rule_factor=RF_CROSS, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_CROSS))
        if ext.verdict == "undetermined":
            reason = "CHUNK_INSUFFICIENT" if ext.reason_code == "CHUNK_INSUFFICIENT" else "AMBIGUOUS"
            detail = f"：{ext.notes}" if ext.notes else ""
            return self._mk(c, clause_id, "undetermined", reason, f"无法判定（待人工确认）{detail}",
                            rule_factor=RF_CROSS, evidence_ids=_eids(ext),
                            confidence=self._conf(ext, RF_CROSS))
        # B 类只允许 clue_found / clue_absent / undetermined；其余形态按无效抽取处理
        return self._mk(c, clause_id, "undetermined", "MODEL_UNAVAILABLE",
                        "该条款抽取结果不符合 B 类形态，按无有效抽取处理",
                        rule_factor=RF_DIRECT, evidence_ids=_eids(ext),
                        confidence=self._conf(ext, RF_DIRECT))

    # ───────────────────────────── §4 C 类固定输出 ─────────────────────────────

    def _c_fixed(self, clause_id: str, c: _Ctx) -> ClauseResult:
        return ClauseResult(
            task_id=c.task_id,
            clause_id=clause_id,
            clause_class="C",
            verdict="not_covered",
            reason_code="C_CLASS_NOT_SUPPORTED",
            display_text=DISPLAY_C_CLASS,
            missing_subjects=[],
            missing_categories=[],
            evidence_ids=[],
            confidence=None,
            rule_factor=RF_DIRECT,
            prompt_version="",
            decided_at=c.decided_at,
        )
