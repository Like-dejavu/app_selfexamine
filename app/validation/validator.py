"""M4 Validator：Schema、证据原文对齐、否定句过滤、限定语降级、三次投票一致性。

输入模型原始 ClauseExtraction（Validator 自己不信模型给的 char_start/char_end），
输出带有全局偏移证据的 FinalOutcome，供 Pipeline 落库和 ClauseEngine 判定。
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from ..chunking import Chunk
from ..domain.extraction import ClauseExtraction, EvidenceItem
from ..mapping import Mappings, load_mappings

EXTRACT_CLAUSES = (
    "1-01", "2-01", "2-04", "3-09", "5-01",
    "1-03", "1-04", "3-04", "3-06", "3-08", "4-01", "6-01",
)
A_CLAUSES = ("1-01", "2-01", "2-04", "3-09", "5-01")
B_CLAUSES = ("1-03", "1-04", "3-04", "3-06", "3-08", "4-01", "6-01")
VALID_VERDICTS = {"violation", "compliant", "undetermined", "clue_found", "clue_absent"}
B_VERDICTS = {"clue_found", "clue_absent", "undetermined"}
REASON_CODES = {
    "OK", "TEXT_ABSENT", "SDK_UNRECOGNIZED", "NEGATION_DETECTED", "QUALIFIER_DETECTED",
    "CHUNK_INSUFFICIENT", "SUBJECT_UNMAPPED", "AMBIGUOUS", "INCONSISTENT", "LOW_CONFIDENCE",
}

MAX_EVIDENCE = 8
MIN_QUOTE = 4
MAX_QUOTE = 300
MIN_CONFIDENCE = 0.6
NEGATION_WINDOW = 12
QUALIFIER_WINDOW = 20
NEGATION_TOKENS = ("不会", "无需", "不得", "不含", "不涉及", "不", "未", "非")
QUALIFIER_TOKENS = ("不含", "除外", "仅限", "不涉及")


@dataclass
class ExcludedQuote:
    quote: str
    chunk_id: str
    subject: str
    declared: bool
    reason: str
    char_start: int = 0
    char_end: int = 0
    confidence: float = 0.0
    vote_index: int = 0


@dataclass
class VoteOutcome:
    vote_index: int
    raw: ClauseExtraction
    extraction: ClauseExtraction | None
    valid: bool = False
    rule_failed: str | None = None
    excluded: list[ExcludedQuote] = field(default_factory=list)
    qualified: bool = False


@dataclass
class FinalOutcome:
    clause_id: str
    extraction: ClauseExtraction | None
    votes: list[VoteOutcome]
    agreement: bool = False
    rule_failed: str | None = None
    excluded: list[ExcludedQuote] = field(default_factory=list)
    qualified: bool = False
    selected_index: int | None = None
    degraded: bool = False


class Validator:
    def __init__(self, mappings: Mappings | None = None):
        self.mappings = mappings or load_mappings()
        self.taxonomy = set(self.mappings.subject_labels.keys())

    # ----------------------------------------------------------- schema checks
    def check_schema(self, raw: ClauseExtraction | None, clause_id: str) -> tuple[bool, str | None]:
        if raw is None:
            return False, "SCHEMA_INVALID"
        if clause_id not in EXTRACT_CLAUSES or raw.clause_id != clause_id:
            return False, "SCHEMA_INVALID"
        if raw.verdict not in VALID_VERDICTS:
            return False, "SCHEMA_INVALID"
        if clause_id in B_CLAUSES and raw.verdict not in B_VERDICTS:
            return False, "SCHEMA_INVALID"
        if clause_id in A_CLAUSES and raw.verdict in ("clue_found", "clue_absent"):
            return False, "SCHEMA_INVALID"
        if not (0.0 <= float(raw.confidence) <= 1.0):
            return False, "SCHEMA_INVALID"
        if not isinstance(raw.notes, str):
            return False, "SCHEMA_INVALID"
        if len(raw.evidence) > MAX_EVIDENCE:
            return False, "SCHEMA_INVALID"
        for e in raw.evidence:
            if not (MIN_QUOTE <= len(e.quote) <= MAX_QUOTE):
                return False, "SCHEMA_INVALID"
            # S0 允许无法归一的 subject 留空；非空则必须是 taxonomy 成员。
            if e.subject and e.subject not in self.taxonomy:
                return False, "SCHEMA_INVALID"
            if not e.chunk_id:
                return False, "SCHEMA_INVALID"
        if raw.verdict == "violation":
            if not raw.evidence:
                return False, "SCHEMA_INVALID"
        return True, None

    # ------------------------------------------------------------- locate quote
    @staticmethod
    def _chunk_map(chunks: list[Chunk] | dict[str, Chunk]) -> dict[str, Chunk]:
        if isinstance(chunks, dict):
            return chunks
        return {c.chunk_id: c for c in chunks}

    def locate(self, ev: EvidenceItem, policy_text: str, chunk_map: dict[str, Chunk]) -> tuple[int, int] | None:
        chunk = chunk_map.get(ev.chunk_id)
        if chunk is None:
            return None
        quote = ev.quote.strip()
        if not quote:
            return None
        idx = chunk.text.find(quote)
        if idx < 0:
            # 政策原文中直接找（兼容 chunk_id 标错但文本真实存在的情形按契约不接受）
            return None
        if len(quote) < MIN_QUOTE:
            return None
        start = chunk.char_offset + idx
        return start, start + len(quote)

    def _context_before(self, text: str, start: int) -> str:
        return text[max(0, start - NEGATION_WINDOW):start]

    def _context_after(self, text: str, end: int) -> str:
        return text[end:end + QUALIFIER_WINDOW]

    # ----------------------------------------------------------- single vote
    def validate_vote(
        self,
        raw: ClauseExtraction,
        clause_id: str,
        policy_text: str,
        chunks: list[Chunk] | dict[str, Chunk],
        *,
        vote_index: int = 0,
    ) -> VoteOutcome:
        ok, failed = self.check_schema(raw, clause_id)
        if not ok:
            return VoteOutcome(vote_index=vote_index, raw=raw, extraction=None, valid=False, rule_failed=failed)

        chunk_map = self._chunk_map(chunks)
        active: list[EvidenceItem] = []
        excluded: list[ExcludedQuote] = []
        qualified = False
        for ev in raw.evidence:
            span = self.locate(ev, policy_text, chunk_map)
            if span is None:
                excluded.append(ExcludedQuote(ev.quote[:60], ev.chunk_id, ev.subject, ev.declared, "NOT_FOUND",
                                              confidence=float(raw.confidence), vote_index=vote_index))
                continue
            start, end = span
            quote = ev.quote.strip()
            before = self._context_before(policy_text, start)
            if not ev.declared or any(tok in before for tok in NEGATION_TOKENS):
                excluded.append(ExcludedQuote(quote, ev.chunk_id, ev.subject, ev.declared, "NEGATED",
                                              start, end, float(raw.confidence), vote_index))
                continue
            after = self._context_after(policy_text, end)
            if any(tok in after for tok in QUALIFIER_TOKENS):
                qualified = True
            active.append(replace(
                ev, quote=quote, char_start=start, char_end=end, confidence=float(raw.confidence),
                section=chunk_map[ev.chunk_id].section,
            ))

        verdict = raw.verdict
        reason_code = raw.reason_code
        declared_subjects = [s for s in raw.declared_subjects if s in self.taxonomy]
        missing_subjects = [s for s in raw.missing_subjects if s in self.taxonomy]
        if active:
            declared_subjects = sorted({e.subject for e in active if e.declared} | set(declared_subjects))
        if verdict == "violation" and not active:
            verdict = "undetermined"
            reason_code = "CHUNK_INSUFFICIENT"
            declared_subjects = []
            missing_subjects = []
        elif verdict == "violation":
            missing_subjects = sorted(set(missing_subjects) - {e.subject for e in active if e.declared})
        if qualified and verdict in ("compliant", "violation"):
            reason_code = "QUALIFIER_DETECTED"
        if float(raw.confidence) < MIN_CONFIDENCE and verdict in ("violation", "compliant", "clue_found"):
            verdict = "undetermined"
            reason_code = "AMBIGUOUS"
        if verdict == "undetermined" and reason_code == "OK":
            reason_code = "AMBIGUOUS"

        extraction = replace(
            raw, verdict=verdict, reason_code=reason_code, evidence=active,
            declared_subjects=declared_subjects, missing_subjects=missing_subjects,
            confidence=float(raw.confidence), valid=True,
        )
        return VoteOutcome(vote_index=vote_index, raw=raw, extraction=extraction, valid=True,
                           rule_failed=None, excluded=excluded, qualified=qualified)

    # --------------------------------------------------------------- combine
    def validate(
        self,
        extractions: list[ClauseExtraction] | list[VoteOutcome],
        clause_id: str,
        policy_text: str,
        chunks: list[Chunk] | dict[str, Chunk],
    ) -> FinalOutcome:
        outcomes: list[VoteOutcome] = []
        for i, item in enumerate(extractions):
            if isinstance(item, VoteOutcome):
                outcomes.append(item)
            else:
                outcomes.append(self.validate_vote(item, clause_id, policy_text, chunks, vote_index=i))
        return self.combine(clause_id, outcomes)

    def combine(self, clause_id: str, outcomes: list[VoteOutcome]) -> FinalOutcome:
        valid = [o for o in outcomes if o.valid and o.extraction is not None]
        all_excluded: list[ExcludedQuote] = []
        for o in outcomes:
            all_excluded.extend(o.excluded)
        if not valid:
            failed = outcomes[0].rule_failed if outcomes else "SCHEMA_INVALID"
            return FinalOutcome(
                clause_id=clause_id, extraction=None, votes=outcomes, agreement=False,
                rule_failed=failed or "SCHEMA_INVALID", excluded=all_excluded,
                qualified=False, selected_index=None, degraded=True,
            )
        # 按 (verdict, reason_code 是否 OK) 分组
        groups: dict[tuple[str, bool], list[VoteOutcome]] = {}
        for o in valid:
            ex = o.extraction
            assert ex is not None
            key = (ex.verdict, ex.reason_code == "OK")
            groups.setdefault(key, []).append(o)
        best = max(groups.values(), key=lambda g: (len(g), -g[0].vote_index))
        needed = 2 if len(outcomes) >= 3 else (len(valid) if len(valid) > 0 else 1)
        if len(outcomes) >= 3:
            agreed = len(best) >= 2
        else:
            agreed = len(valid) == len(outcomes)
        if not agreed:
            return FinalOutcome(
                clause_id=clause_id, extraction=None, votes=outcomes, agreement=False,
                rule_failed="INCONSISTENT", excluded=all_excluded, qualified=False,
                selected_index=None, degraded=True,
            )
        chosen = best[0]
        assert chosen.extraction is not None
        ex = chosen.extraction
        if ex.verdict == "undetermined":
            ex = replace(ex, reason_code="INCONSISTENT" if len(groups) > 1 and ex.reason_code in ("OK", "AMBIGUOUS") else ex.reason_code)
        return FinalOutcome(
            clause_id=clause_id, extraction=ex, votes=outcomes, agreement=True,
            rule_failed=None, excluded=all_excluded, qualified=chosen.qualified,
            selected_index=chosen.vote_index, degraded=False,
        )
