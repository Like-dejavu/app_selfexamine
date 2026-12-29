"""模型抽取结果（M4 校验通过后的有效输出）与证据条目。

`ClauseExtraction` 对应 抽取契约 §三 的 JSON Schema。
`EvidenceItem` 在契约 evidence 字段（quote/chunk_id/section/char_start/char_end）之外，
由校验层补充引擎所需的 `id`、`subject`、`declared`、`confidence`：

  - `id`：evidence 表主键，写入 ClauseResult.evidence_ids；
  - `subject`：该条证据声明的信息项（mapping_c 规范名）；
  - `declared`：True 表示"肯定、非限定、非授权说明"的声明（校验层 7 条规则判定后的结果）。
      2-01：declared=True 且 subject 非空的证据计入声明集合 S_d；
             declared=False 为否证/限定/授权说明，只用于解释缺失项。
    3-09：declared=True 的证据表示一条"征得同意"的表述。
  - `confidence`：该条证据的模型置信度；None 时回退到所属抽取的 confidence。

`valid=False` 表示该校验层已判违约（或三次投票不一致），引擎按"无有效抽取"处理。
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class EvidenceItem:
    id: str = ""
    quote: str = ""
    chunk_id: str = ""
    section: str = ""
    char_start: int = 0
    char_end: int = 0
    subject: str = ""
    declared: bool = False
    confidence: float | None = None


@dataclass(frozen=True)
class ClauseExtraction:
    clause_id: str = ""
    verdict: str = ""
    confidence: float = 0.0
    reason_code: str = "OK"
    notes: str = ""
    evidence: list[EvidenceItem] = field(default_factory=list)
    declared_subjects: list[str] = field(default_factory=list)
    missing_subjects: list[str] = field(default_factory=list)
    valid: bool = True
    prompt_version: str = "prompt-v1.0"

