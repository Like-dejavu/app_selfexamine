"""M5 输出结构 `ClauseResult` / `CategoryItem`（判定表 §7）。"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class CategoryItem:
    """5-01 的 SDK 类别级缺口（口径 B3）。"""

    category_id: str
    category_label: str
    packages: list[str]
    required_subjects: list[str]
    gap_kind: str  # no_sharing_section | no_sdk_section | category_not_listed | only_denial


@dataclass(frozen=True)
class ClauseResult:
    task_id: str
    clause_id: str
    clause_class: str  # "A" | "B" | "C"
    verdict: str  # violation|compliant|undetermined|clue_found|clue_absent|not_covered
    reason_code: str
    display_text: str
    missing_subjects: list[str] = field(default_factory=list)
    missing_categories: list[CategoryItem] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    confidence: float | None = 0.0
    rule_factor: float = 1.0
    prompt_version: str = ""
    decided_at: str = ""

GAP_KINDS = ("no_sharing_section", "no_sdk_section", "category_not_listed", "only_denial")
