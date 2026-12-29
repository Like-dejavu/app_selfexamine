"""M2 PromptBuilder：加载 12 条断言提示词 v1.0，按词槽组装 OpenAI 消息。

提示词全文随仓库分发（app/prompts/prompts_v1.0.md），本模块只做解析与填槽，
不增删任何提示词措辞；任何措辞变化都应升 prompt_version 并替换文档。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..domain.facts import ApkFacts
from ..mapping import Mappings, load_mappings

DEFAULT_PROMPT_VERSION = "prompt-v1.0"
_PROMPT_FILE = Path(__file__).resolve().parent / "prompts_v1.0.md"

A_CLAUSES = ("1-01", "2-01", "2-04", "3-09", "5-01")
B_CLAUSES = ("1-03", "1-04", "3-04", "3-06", "3-08", "4-01", "6-01")
EXTRACT_CLAUSES = A_CLAUSES + B_CLAUSES

_FENCE_RE = re.compile(r"```[a-zA-Z]*\n(.*?)```", re.DOTALL)
_SECTION_RE = re.compile(r"^## (.+)$", re.MULTILINE)


@dataclass(frozen=True)
class PromptTemplateSet:
    version: str
    system: str
    tasks: dict[str, str]


@dataclass(frozen=True)
class PromptCall:
    clause_id: str
    system: str
    user: str
    chunk_ids: list[str] = field(default_factory=list)
    prompt_version: str = DEFAULT_PROMPT_VERSION

    def messages(self) -> list[dict[str, str]]:
        return [
            {"role": "system", "content": self.system},
            {"role": "user", "content": self.user},
        ]


def load_prompts(path: str | Path | None = None) -> PromptTemplateSet:
    """解析提示词文档：S0 为系统提示，每个「S1 任务块 · x-xx」一个任务块。"""
    text = Path(path or _PROMPT_FILE).read_text(encoding="utf-8")
    sections = list(_SECTION_RE.finditer(text))
    system: str | None = None
    tasks: dict[str, str] = {}
    for idx, m in enumerate(sections):
        title = m.group(1).strip()
        end = sections[idx + 1].start() if idx + 1 < len(sections) else len(text)
        body = text[m.end():end]
        fences = _FENCE_RE.findall(body)
        if not fences:
            continue
        if title.startswith("S0"):
            system = fences[0].strip()
        m1 = re.search(r"S1 任务块\s*·\s*([1-6]-\d\d)", title)
        if m1:
            tasks[m1.group(1)] = fences[0].strip()
    if not system:
        raise ValueError("提示词文档缺少 S0 系统提示")
    missing = [c for c in EXTRACT_CLAUSES if c not in tasks]
    if missing:
        raise ValueError(f"提示词文档缺少任务块：{missing}")
    ver_match = re.search(r"prompt_version\s*=\s*([A-Za-z0-9._-]+)", text)
    version = ver_match.group(1) if ver_match else DEFAULT_PROMPT_VERSION
    # 对外字段沿用配置默认 prompt-v1.0；文档内 pf-v1.0 作为校验名保留在文件里。
    return PromptTemplateSet(version=DEFAULT_PROMPT_VERSION, system=system, tasks=tasks)


@dataclass
class _SimpleChunk:
    chunk_id: str
    text: str


class PromptBuilder:
    """把 ApkFacts / 分块 / 业务功能清单填入 v1.0 提示词槽位。"""

    def __init__(self, templates: PromptTemplateSet | None = None, mappings: Mappings | None = None,
                 prompt_version: str = DEFAULT_PROMPT_VERSION):
        self.templates = templates or load_prompts()
        self.mappings = mappings or load_mappings()
        self.prompt_version = prompt_version

    # ------------------------------------------------------------------ slots
    def manifest_permissions(self, facts: ApkFacts) -> list[str]:
        return [p.name for p in facts.permissions if p.name]

    def sdk_list(self, facts: ApkFacts) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for hit in facts.sdk_candidates:
            packages = [p for p in hit.matched_patterns if p and "." in p and " " not in p]
            names = packages or list(hit.matched_patterns)
            for name in names:
                out.append({
                    "name": name,
                    "category": hit.category_id,
                    "category_name": hit.category_name,
                    "subjects": list(hit.subjects),
                    "hits": hit.hit_count,
                    "confidence": hit.confidence,
                    "declares_obligation": hit.declares_obligation,
                })
        return out

    def taxonomy(self) -> list[str]:
        names = set(self.mappings.subject_labels.keys())
        return sorted(names)

    # ----------------------------------------------------------------- render
    def render(
        self,
        clause_id: str,
        facts: ApkFacts,
        chunks: list[Any],
        *,
        feature_list: list[str] | None = None,
        policy_text: str | None = None,
    ) -> PromptCall:
        if clause_id not in self.templates.tasks:
            raise KeyError(f"条款 {clause_id} 不进入模型抽取")
        chunk_blocks: list[str] = []
        chunk_ids: list[str] = []
        for ch in chunks or []:
            cid = getattr(ch, "chunk_id", None) or ch["chunk_id"]
            ctext = getattr(ch, "text", None) if hasattr(ch, "text") else ch["text"]
            chunk_ids.append(cid)
            chunk_blocks.append(f"chunk_id: {cid}\n<policy_text>\n{ctext}\n</policy_text>")
        if not chunk_blocks and policy_text is not None:
            chunk_blocks.append(f"chunk_id: full\n<policy_text>\n{policy_text}\n</policy_text>")
            chunk_ids.append("full")
        manifest_json = json.dumps(self.manifest_permissions(facts), ensure_ascii=False)
        sdk_json = json.dumps(self.sdk_list(facts), ensure_ascii=False)
        tax_json = json.dumps(self.taxonomy(), ensure_ascii=False)
        parts = [
            "【输入片段】",
            "\n".join(chunk_blocks),
            "",
            "【清单】",
            f"manifest_permissions: {manifest_json}",
            f"sdk_list: {sdk_json}",
        ]
        if clause_id == "4-01":
            feats = [f for f in (feature_list or []) if str(f).strip()]
            parts.append(f"feature_list: {json.dumps(feats, ensure_ascii=False)}")
        parts.extend([
            "",
            "【subject_taxonomy】",
            tax_json,
            "",
            self.templates.tasks[clause_id],
        ])
        return PromptCall(
            clause_id=clause_id,
            system=self.templates.system,
            user="\n".join(parts),
            chunk_ids=chunk_ids,
            prompt_version=self.prompt_version,
        )
