"""M1 解析输出契约 `ApkFacts` / `PolicyText`（对应 解析契约-ApkFacts-v1.0.md §1）。

冻结字段名不得改动；为方便测试，字段均带默认值。
`PolicyText.truncated` 为判定表 §2.3 所需、在契约字段基础上追加的可选字段（默认 False）。
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ApkMeta:
    path: str = ""
    sha256: str = ""
    size_bytes: int = 0
    package_name: str = ""
    version_name: str = ""
    version_code: int = 0
    min_sdk: int = -1
    target_sdk: int = -1
    static_completeness: str = "complete"  # complete | partial | unparseable
    hardening_note: str = ""


@dataclass(frozen=True)
class PermissionHit:
    name: str = ""
    subject: str = ""
    group: str = "UNKNOWN"
    sensitivity: str = ""
    source: str = "manifest"


@dataclass(frozen=True)
class ComponentHit:
    kind: str = ""
    name: str = ""
    exported: bool | None = None
    intent_filter_count: int = 0
    meta_data_keys: list[str] = field(default_factory=list)
    permission: str = ""


@dataclass(frozen=True)
class NativeLibHit:
    name: str = ""
    abi: str = ""
    size_bytes: int = 0


@dataclass(frozen=True)
class SdkHit:
    category_id: str = ""
    category_name: str = ""
    matched_patterns: list[str] = field(default_factory=list)
    channels: list[str] = field(default_factory=list)
    hit_count: int = 0
    confidence: str = "medium"
    subjects: list[str] = field(default_factory=list)
    declares_obligation: bool = True


@dataclass(frozen=True)
class PolicyText:
    found: bool = False
    source: str = "absent"
    raw_path: str = ""
    text: str = ""
    char_count: int = 0
    encoding: str = "utf-8"
    is_simple_chinese: bool = True
    chunkable: bool = False
    image_only: bool = False
    url_hints: list[str] = field(default_factory=list)
    truncated: bool = False


@dataclass(frozen=True)
class ApkFacts:
    meta: ApkMeta = field(default_factory=ApkMeta)
    permissions: list[PermissionHit] = field(default_factory=list)
    components: list[ComponentHit] = field(default_factory=list)
    native_libs: list[NativeLibHit] = field(default_factory=list)
    dex_feature_strings: list[str] = field(default_factory=list)
    sdk_candidates: list[SdkHit] = field(default_factory=list)
    policy_candidates: list[dict] = field(default_factory=list)
    policy: PolicyText = field(default_factory=PolicyText)
    dex_count: int = 0
    parse_ms: int = 0
    warnings: list[str] = field(default_factory=list)

