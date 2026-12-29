"""权限 / SDK 类别 / 信息项映射（mapping_a、mapping_b、mapping_c）的只读加载器。"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

DEFAULT_MAPPING_DIR = Path(__file__).resolve().parent.parent / "mapping"


@dataclass(frozen=True)
class SdkCategory:
    id: str
    label: str
    patterns: list[str] = field(default_factory=list)
    subjects: list[str] = field(default_factory=list)
    declares_obligation: bool = True
    purpose_phrase: str = ""


@dataclass(frozen=True)
class SharingRequirement:
    id: str
    name: str
    keywords: list[str]


@dataclass(frozen=True)
class PermissionInfo:
    subject: str
    group: str
    sensitivity: str
    labels: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Mappings:
    subject_labels: dict[str, list[str]]
    sdk_categories: dict[str, SdkCategory]
    sharing_requirements: list[SharingRequirement]
    permissions: dict[str, PermissionInfo] = field(default_factory=dict)
    confidence_by_hits: dict[int, str] = field(
        default_factory=lambda: {1: "medium", 2: "high", 3: "critical"}
    )

    def label_of(self, subject: str) -> str:
        labels = self.subject_labels.get(subject)
        return labels[0] if labels else subject

    def labels_text(self, subjects: list[str]) -> str:
        return "、".join(self.label_of(s) for s in subjects)


def _read(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


@lru_cache(maxsize=4)
def load_mappings(mapping_dir: str | None = None) -> Mappings:
    base = Path(mapping_dir) if mapping_dir else DEFAULT_MAPPING_DIR
    c = _read(base / "mapping_c.json")
    subject_labels = {
        name: list(meta.get("labels", [])) for name, meta in c.get("subjects", {}).items()
    }
    requirements = [
        SharingRequirement(id=r["id"], name=r.get("name", r["id"]), keywords=list(r.get("keywords", [])))
        for r in c.get("sharing_requirements_5_01", [])
    ]
    b = _read(base / "mapping_b.json")
    categories: dict[str, SdkCategory] = {}
    for cat in b.get("categories", []):
        cid = cat["id"]
        categories[cid] = SdkCategory(
            id=cid,
            label=cat.get("name", cid),
            patterns=list(cat.get("patterns", [])),
            subjects=list(cat.get("subjects", [])),
            declares_obligation=bool(cat.get("declares_obligation", True)),
            purpose_phrase=str(cat.get("purpose_phrase", "") or ""),
        )
    a = _read(base / "mapping_a.json")
    permissions: dict[str, PermissionInfo] = {}
    for name, meta in a.get("permissions", {}).items():
        permissions[str(name)] = PermissionInfo(
            subject=str(meta.get("subject", "") or ""),
            group=str(meta.get("group", "UNKNOWN") or "UNKNOWN"),
            sensitivity=str(meta.get("sensitivity", "") or ""),
            labels=list(meta.get("labels", []) or []),
        )
    conf_raw = b.get("identification", {}).get("confidence_by_hits", {})
    confidence_by_hits = {1: "medium", 2: "high", 3: "critical"}
    for k, v in conf_raw.items():
        try:
            confidence_by_hits[int(k)] = str(v)
        except (TypeError, ValueError):
            continue
    return Mappings(
        subject_labels=subject_labels,
        sdk_categories=categories,
        sharing_requirements=requirements,
        permissions=permissions,
        confidence_by_hits=confidence_by_hits,
    )

