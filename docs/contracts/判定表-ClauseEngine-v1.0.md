# 判定表：`ClauseEngine` v1.1

> 模块：M5（规则引擎）　输入：`ApkFacts` + `ClauseExtraction[]`　输出：`ClauseResult[]`
> 版本：v1.1　日期：2026-12-22　原则：**裁决权归规则，模型只供料**。本表穷举所有分支，代码不得出现表外分支。
> v1.1 相对 v1.0 的改动只有三处：①1-01 政策缺失分档（口径 A3）②5-01 输出改类别清单（口径 B3）③加固门禁取消 1-01 例外（口径 D）。变更记录见 §11。
> 实现要求：一棵判定树 = 一个 `if/elif` 链，按本文编号顺序排列，命中即 return。禁止并行求值后"加权平均"。

---

## 1. 总则

### 1.1 三层结构

```
第 0 层 门禁 G1—G4       → 证据不足以谈结论时，直接落 undetermined，不进第 1 层
第 1 层 证据装配         → 把 ApkFacts 与 ClauseExtraction 拼成判定用的集合（S_m / S_d / 要件命中）
第 2 层 裁决             → 按条款判定树出 violation / compliant（B 类出 clue_*）
```

### 1.2 内部四态 → 对外三态映射

| 内部 | 对外 | 报告徽标 | 允许的条款类别 |
|---|---|---|---|
| `HIT` | `violation` | 违规 | A 类 |
| `MISS` | `compliant` | 合规（该观测面未发现不一致） | A 类 |
| `INSUFFICIENT` | `undetermined` | 无法判定 | A 类 |
| `CLUE` / `NO_CLUE` | `clue_found` / `clue_absent` | 发现线索 / 未发现线索（待人工确认） | B 类 |
| `NOT_COVERED` | `not_covered` | 需动态测试/人工核查 | C 类 |

**硬映射**：A 类永不出 `clue_*`；B 类永不出 `violation/compliant`；C 类永不调模型、永无 evidence。

### 1.3 门禁（先于一切判定树）

| 门禁 | 触发条件 | 结果 | reason_code |
|---|---|---|---|
| G1 政策缺失 | `policy.found=false` 或 `policy.image_only=true` | **1-01 走 §2.1 分档（例外）**；其余 A 类与全部 B 类 `undetermined` | `TEXT_ABSENT` / `POLICY_URL_ONLY` / `NO_POLICY_IN_PACKAGE` |
| G2 清单不可信 | `meta.static_completeness="unparseable"` | 全部 `undetermined`，任务 `failed` | `APK_UNPARSEABLE` |
| G3 模型不可用 | 该条款无任何有效 `ClauseExtraction` | `undetermined` | `MODEL_UNAVAILABLE` |
| G4 片段不足 | 剪枝后该条款无输入片段 | `undetermined` | `CHUNK_INSUFFICIENT` |

G1 的特殊说明（口径 A3，v1.1 修订）：**"包内找不到政策"要分两种，不能一刀切**。

| 包内状态 | 结论 | 断言的事实 |
|---|---|---|
| 无文本 **且** `policy.url_hints == []` | `violation / NO_POLICY_IN_PACKAGE` | "安装包内未提供可获取的隐私政策文本"——这是**包内观测事实**，不断言 App 是否对外提供了政策 |
| 无文本 **但** `policy.url_hints ≠ []` | `undetermined / POLICY_URL_ONLY` | "包内仅有政策链接，未提供文本内容"——开发方知道要提供政策，只是没放进包，判违规站不住 |
| 有文本但为图片（`image_only`） | `undetermined / TEXT_ABSENT` | 有载体、不可解析 |

判据只用 `ApkFacts` 里已有的 `policy.found` 与 `policy.url_hints`，不新增解析动作、不联网。`NO_POLICY_IN_PACKAGE` 的 `display_text` 固定，**不得**写成"该 App 未提供隐私政策"。这一措辞边界是答辩时最容易被反问的地方。

---

## 2. A 类判定树

### 2.1 条款 1-01：是否公开收集使用规则

**输入**：`policy.found`、`policy.image_only`、`policy.char_count`、`policy.url_hints`、`Extraction[1-01]`、`static_completeness`

```
# ── 阶段 A：政策存在性（口径 A3，不走门禁 G1，自己分档）
if policy.found == false and static_completeness == "partial"
        → INSUFFICIENT / PARTIAL_MANIFEST
        # 加固包可能加密了 assets，此时"看不见政策"不等于"没提供"，禁止判违规
if policy.found == false and len(policy.url_hints) == 0
        → HIT / NO_POLICY_IN_PACKAGE
        # display_text 固定："安装包内未提供可获取的隐私政策文本"
        # missing_subjects = []
if policy.found == false and len(policy.url_hints) > 0
        → INSUFFICIENT / POLICY_URL_ONLY
        # display_text 固定："包内仅有政策链接，未提供文本内容"
if policy.image_only == true
        → INSUFFICIENT / TEXT_ABSENT
if policy.char_count < 200
        → INSUFFICIENT / CHUNK_INSUFFICIENT

# ── 阶段 B：文本可用时的形态判定（顺序不可换）
if Extraction.verdict == "violation"
        → HIT / SLOGAN_OR_TOC_ONLY
        # note 写实际形态：仅口号 / 仅目录 / 仅有标题无正文
if static_completeness == "partial"
        → INSUFFICIENT / PARTIAL_MANIFEST          # 加固门禁，见下方说明
if Extraction.verdict == "compliant" and 有≥1条 evidence 且 confidence ≥ 0.6
        → MISS / OK
if Extraction.verdict == "compliant" but confidence < 0.6
        → INSUFFICIENT / AMBIGUOUS
else
        → INSUFFICIENT / AMBIGUOUS
```

**加固门禁（口径 D，v1.1 取消 1-01 例外）**：全部 A 类在 `static_completeness == "partial"` 下禁止出 `compliant`，**1-01 不例外**。理由：加固包的 assets 可能被加密，包内可能存在未被读到（或读到的是旧版）的政策，"读到的那份没问题"不能升格为"合规"。

**`partial` 下 1-01 的双向限制**（这一条比"禁 compliant"更容易写错）：
| partial 时的事实 | 允许的结论 | 禁止的结论 |
|---|---|---|
| `found == true`，文本判定无缺陷 | `INSUFFICIENT / PARTIAL_MANIFEST` | `compliant` |
| `found == true`，文本有明确缺陷（仅口号等） | `HIT / SLOGAN_OR_TOC_ONLY` | — |
| `found == false` | `INSUFFICIENT / PARTIAL_MANIFEST` | **`HIT / NO_POLICY_IN_PACKAGE`**（壳可能把 assets 加密了，看不见 ≠ 没提供） |

即：**`NO_POLICY_IN_PACKAGE` 只在 `static_completeness == "complete"` 时才能出**，这是 I9 的断言内容。

**判定顺序的两点用意**：①`violation` 排在 `partial` 门禁之前，保证"有明确形态缺陷"的样本不被加固降级吃掉；②`NO_POLICY_IN_PACKAGE` 排在 `image_only` 之前，因为"有图片政策"意味着**有载体**，不属于"未提供"。

### 2.2 条款 2-01：是否超出必要范围（声明 vs 清单）

**输入**：`S_m`（清单 subject 集）、`S_d`（声明 subject 集）、`Extraction[2-01]`

```
# 第 1 层：装配
S_m = { p.subject for p in permissions if p.subject != "" }
    ∪ { subj for sdk in sdk_candidates if sdk.declares_obligation for subj in sdk.subjects }
S_d = { e.subject for e in evidence if e.declared == true and e.subject != "" }
S_missing = S_m - S_d

# 第 2 层：裁决（按序）
if static_completeness == "unparseable"        → INSUFFICIENT / APK_UNPARSEABLE
if S_m == ∅                                     → INSUFFICIENT / NO_EVIDENCE
if S_missing ≠ ∅                                → HIT / UNDECLARED_SUBJECT
        # missing_subjects = S_missing（排序后输出）
if Extraction.verdict == "undetermined"         → INSUFFICIENT / AMBIGUOUS
if 任一 S_d 成员的 evidence confidence < 0.6    → INSUFFICIENT / LOW_CONFIDENCE
if static_completeness == "partial"             → INSUFFICIENT / PARTIAL_MANIFEST   # 禁止 compliant
else                                            → MISS / OK
```

**注意**：`notice`/授权说明类 evidence 不计入 `S_d`（由校验层已过滤，规则层再断言一次）。否证型 evidence（`NEGATED`）只用于生成 `missing_subjects` 的解释，不参与 `S_d`。

### 2.3 条款 2-04：是否以误导方式诱导同意（文本可读性）

**输入**：`policy.text`、`chunks`、`Extraction[2-04]`

```
if policy.found == false 或 image_only          → INSUFFICIENT / TEXT_ABSENT
if policy.truncated == true                     → 只判关键词分支，句长分支记 INSUFFICIENT / TEXT_TRUNCATED

# 分支 1：胁迫式同意（最强信号，先判）
if 文本命中 {视为同意, 继续使用即表示同意, 不同意则无法使用, 视为已阅读并同意}
                                                → HIT / COERCIVE_CONSENT
        # note 抄原文一句，并触发 §5 联动：3-09 同时记 COERCIVE_CONSENT

# 分支 2：超长句
long = [s for s in split_sentences(policy.text) if len(s) >= 60 and carries_pi_content(s)]
if long ≠ ∅                                     → HIT / LONG_SENTENCE
        # note 写"句长 {n} 字" + 原文前 30 字

# 分支 3：关键条款藏在"其他/附则"
if 关键条款（共享/第三方/权限）仅出现在章节"其他|附则|补充说明" 且该节字数 < 全文 5%
                                                → HIT / BURIED_CLAUSE

# 分支 4：兜底
if static_completeness == "partial"             → INSUFFICIENT / PARTIAL_MANIFEST
else                                            → MISS / OK
```

`carries_pi_content(s)`：句中含 `mapping_c.subjects[*].labels` 任一，或含"收集/使用/共享/权限/个人信息"。

**边界说明**：分支 1 是硬信号，可直接判；分支 2/3 依赖阈值（60 字、5%），报告须显示阈值本身，让人能质疑。

### 2.4 条款 3-09：是否未经同意收集

**输入**：`S_m`、同意表述命中集、`Extraction[3-09]`

```
# 第 1 层：装配
has_consent = 存在 evidence 表明"收集前征得同意/首次使用前弹窗/可随时关闭授权"
coercive    = 是否命中 §2.3 分支 1 的胁迫式表述

# 第 2 层：裁决（按序）
if static_completeness == "unparseable"          → INSUFFICIENT / APK_UNPARSEABLE
if coercive == true                              → HIT / COERCIVE_CONSENT
        # 与 2-04 同一事实，两处都记，报告层合并展示
if S_m == ∅                                       → INSUFFICIENT / NO_EVIDENCE
if has_consent == false                          → HIT / NO_CONSENT_STATEMENT
        # missing_subjects = S_m
if static_completeness == "partial"              → INSUFFICIENT / PARTIAL_MANIFEST
if 同意表述 confidence < 0.6                     → INSUFFICIENT / LOW_CONFIDENCE
else                                             → MISS / OK
```

**与 2-01 的关键区别**（写进代码注释，防止实现时混用）：
- 2-01 要求**逐 subject** 声明（"收集了什么"必须逐项写清楚）
- 3-09 只要求**同意机制存在**（同意是抽象行为，不要求逐 subject 说"我会就通讯录征得您同意"）

### 2.5 条款 5-01：是否向他人提供（含委托处理）

**输入**：`S_sdk`（`declares_obligation=true` 的 SDK 全集的 subjects 并集）、`要件命中集 R`、`SDK 类别覆盖情况`

```
# 第 1 层：装配
S_sdk = ∪ { sdk.subjects for sdk in sdk_candidates if sdk.declares_obligation }
R = { r.id for r in sharing_requirements_5_01 if 命中 r.keywords } - {"anonymization"}
has_sdk_section = "third_party_sdk_section" ∈ R
only_negation   = 文本出现"不会向第三方共享/不对外提供" 且 R == ∅
external_only   = 文本仅出现"详见《第三方共享清单》"且清单内容不在本政策内

# 第 2 层：裁决（按序）
if 政策缺失                                     → INSUFFICIENT / TEXT_ABSENT
if S_sdk == ∅ 且 R == ∅                          → INSUFFICIENT / NO_THIRDPARTY_EVIDENCE
        # 注意：这不是"合规"，是没有证据
if only_negation == true 且 S_sdk ≠ ∅            → HIT / ONLY_NEGATION
        # note"仅否认共享，未覆盖 SDK 委托处理"
if external_only == true                         → HIT / CHECKLIST_EXTERNAL_ONLY
if R == ∅ 且 S_sdk ≠ ∅                           → HIT / DECLARATION_MISSING
        # missing_subjects = S_sdk，note 固定"声明侧缺失：无共享/委托处理章节"
if has_sdk_section == false 且 S_sdk ≠ ∅         → HIT / CATEGORY_NOT_COVERED
        # 有共享章节但无 SDK 专章 → 类别未覆盖，missing_subjects = S_sdk
if 有 SDK 专章但列举类别 ⊉ S_sdk 对应类别        → HIT / CATEGORY_NOT_COVERED
        # note 列出未覆盖的类别名
if static_completeness == "partial"              → INSUFFICIENT / PARTIAL_MANIFEST
else                                             → MISS / OK
        # 报告文案："该观测面未发现不一致"，不得写"合规"
```

**口径红线**：`DECLARATION_MISSING` 的语义是"政策没写"，**不是**"确实对外提供了数据"。所有 note、报告、答辩话术都必须保持这个区分。

#### 2.5.1 输出颗粒度（口径 B3，v1.1 新增）

5-01 **禁止只给一句"声明侧缺失"加一串英文 subject**。凡命中 `ONLY_NEGATION` / `CHECKLIST_EXTERNAL_ONLY` / `DECLARATION_MISSING` / `CATEGORY_NOT_COVERED`，必须同时输出 `missing_categories`，一条对应**一个 SDK 类别**：

| 字段 | 含义 | 例 |
|---|---|---|
| `category_id` | `mapping_b.sdk_categories` 的键 | `push` |
| `category_label` | 该类别的中文名 | 消息推送 |
| `packages` | 命中的实际包名（去重、排序） | `["com.igexin.sdk"]` |
| `required_subjects` | 该类别在 `mapping_b` 里应声明的 subject | `["device_id", "app_list"]` |
| `gap_kind` | 缺口类型 | `no_sharing_section` / `no_sdk_section` / `category_not_listed` / `only_denial` |

报告层据此渲染**可粘贴的整改句**，模板固定（`clause_result` 不存渲染结果，报告层按需生成）：

```
建议在政策"第三方共享"章节补充：我们接入{category_label} SDK（{packages}），
用于{purpose_phrase}，采集{required_subjects 的中文名}，用于{subject_purpose}。
```

三条硬约束：

1. **模板拼装，禁止模型生成**。整改句只允许"类别中文名 + 包名 + `mapping_b.purpose_phrase` + `mapping_c` 的中文名/用途"四类占位符填充，不允许任何自由文本。理由是模型爱写"我们承诺不会泄露您的信息"这类它无权作出的承诺。
2. `mapping_b` 若缺 `purpose_phrase`，退化句式"用于{category_label}功能"，并在报告标注"用途待补充"，**不得凭空补全**。
3. `packages` 为空（类别由权限推出、无 SDK 包名）时，该条 `gap_kind` 记 `category_not_listed`，整改句省略包名括号。

---

## 3. B 类统一模板（7 条）

B 类不写五棵独立的树，共用一套"要素齐备性"模板，只换参数。

```
判定：
if 政策缺失                       → INSUFFICIENT / TEXT_ABSENT
if 该条款无任何有效抽取           → INSUFFICIENT / MODEL_UNAVAILABLE
if 必需要素 全部齐备              → NO_CLUE / OK
if 必需要素 缺任一                → CLUE / MISSING_ELEMENT
        # note 必须写清"缺哪一项"，如"列明信息项与目的，未说明收集方式"
if 只能靠推断（无直接表述）        → INSUFFICIENT / AMBIGUOUS
```

| 条款 | 必需要素 | 常见线索形态 |
|---|---|---|
| 1-03 | 信息项 + 目的 + 方式/范围 | 只给类别不给具体信息项；三类缺一 |
| 1-04 | 简体中文 + 可读 + 核心内容在本政策内 | 繁体/英文；核心内容外链；术语堆叠 |
| 3-04 | 删除/更正**路径** | 只写"您有权删除"不给路径 |
| 3-06 | 注销**入口** + 后果 | 只写"注销请联系客服"；无账号体系时出 `NO_CLUE` 并 note="无账号体系" |
| 3-08 | 投诉**渠道** + 时限 | 只给邮箱无时限；只写"官方渠道" |
| 4-01 | 每 subject 与某**功能**的绑定 | 只列信息不说用途；`feature_list` 空时 `INSUFFICIENT/CHUNK_INSUFFICIENT` + note="缺功能清单" |
| 6-01 | 查阅/复制**路径** + 答复时限 | 只写"有权查阅"；缺"转移/可携带" |

**B 类禁止事项**：不得因线索存在而写"违规"；不得因要素齐备而写"合规"；UI 上"未发现线索"与"发现线索"必须同权重展示，不得让用户误读为通过。

---

## 4. C 类固定输出

```
for clause in C_CLASS:            # 19 条，编号从断言表读取，不硬编码
    verdict      = "not_covered"
    display_text = "需动态测试/人工核查，本工具不覆盖"
    evidence     = []
    reason_code  = "C_CLASS_NOT_SUPPORTED"
```

---

## 5. 交叉联动表（同一事实不得重复计分，但都要留痕）

| 事实 | 主条款 | 联动条款 | 处理 |
|---|---|---|---|
| 胁迫式同意表述 | 2-04 `COERCIVE_CONSENT` | 3-09 `COERCIVE_CONSENT` | 两处都落库；报告合并为一条"同意机制缺陷"，标注涉及 2 条 |
| 政策为繁体/英文 | 1-04 线索 | — | 不影响 1-01 判定 |
| 无账号体系 | 3-06 `NO_CLUE` | 3-04 | 3-04 仍独立判（无账号也可有数据删除权） |
| SDK 有但政策无共享章节 | 5-01 `DECLARATION_MISSING` | 2-01 | 2-01 只看"是否声明收集"，不看共享，互不替代 |
| 加固包 | — | 全部 A 类 | `partial` 门禁，禁 `compliant` |

---

## 6. 置信度聚合

```
conf_final = min(model_conf_mean, rule_factor)

rule_factor:
  1.00  直接命中（权限名精确 + 文本明确表述）
  0.90  经 mapping 派生（subject 归一、类别映射）
  0.70  需跨段/跨块合并才能成立
  0.55  依赖阈值判断（60 字、5%、关键词命中）
```

`conf_final < 0.6` → 降级 `INSUFFICIENT / LOW_CONFIDENCE`（除 `COERCIVE_CONSENT` 与 `TEXT_ABSENT` 两个硬信号，它们不降级）。

---

## 7. 输出结构 `ClauseResult`

```python
@dataclass(frozen=True)
class CategoryItem:                # v1.1 新增，仅 5-01 使用
    category_id: str               # "push"
    category_label: str            # "消息推送"
    packages: list[str]            # ["com.igexin.sdk"]
    required_subjects: list[str]   # ["device_id", "app_list"]
    gap_kind: str                  # no_sharing_section|no_sdk_section|category_not_listed|only_denial

@dataclass(frozen=True)
class ClauseResult:
    task_id: str
    clause_id: str                 # "2-01"
    clause_class: str              # "A" | "B" | "C"
    verdict: str                   # violation|compliant|undetermined|clue_found|clue_absent|not_covered
    reason_code: str               # 见各分支
    display_text: str              # 面向用户的一句话（B 类必须含"待人工确认"）
    missing_subjects: list[str]
    missing_categories: list[CategoryItem]   # v1.1 新增；仅 5-01 非空，其余恒 []
    evidence_ids: list[str]        # 指向 evidence 表；violation 时非空
    confidence: float
    rule_factor: float
    prompt_version: str
    decided_at: str
```

`remediation`（整改句）**不进** `ClauseResult`：它是报告层的渲染产物，随报告模板版本变化，入库会污染判定记录。

---

## 8. 不变量（编码后必须成立，写成断言）

| # | 不变量 | 断言写法 |
|---|---|---|
| I1 | `verdict=="violation"` ⇒ `len(evidence_ids) ≥ 1` | 数据库触发器 + 单测 |
| I2 | `verdict=="compliant"` ⇒ `static_completeness=="complete"`（**v1.1 取消 1-01 例外**） | 单测 |
| I3 | A 类 `verdict ∉ {clue_found, clue_absent}` | 单测 |
| I4 | B 类 `verdict ∉ {violation, compliant}` | 单测 |
| I5 | C 类 `evidence_ids == []` 且 `confidence is None` | 单测 |
| I6 | `missing_subjects` 与 `evidence` 中 `declared=true` 的 subject 无交集 | 单测 |
| I7 | `verdict=="violation"` 且条款 ∈ {2-01,3-09,5-01} ⇒ `missing_subjects ≠ []` | 单测 |
| I8 | 任一条款的 `reason_code` ∈ 预定义枚举 | Schema 校验 |
| I9 | `reason_code=="NO_POLICY_IN_PACKAGE"` ⇒ `policy.found==false and policy.url_hints==[] and static_completeness=="complete"` | 单测：①"无文本+有链接"必落 `POLICY_URL_ONLY` ②"无文本+加固包"必落 `PARTIAL_MANIFEST`，不得落违规 |
| I10 | `missing_categories ≠ []` ⇒ `clause_id=="5-01"`；且 `clause_id=="5-01"` 的四个 `reason_code` 必须 `missing_categories ≠ []` | 单测 + Schema |
| I11 | `missing_categories` 每条 `required_subjects ≠ []`，`gap_kind` ∈ 四值枚举 | Schema 校验 |
| I12 | 报告中出现的整改句必须能被模板反推（占位符集合一致），不得含模型自由文本 | 快照测试：固定样本 → 固定报告文本 |

---

## 9. 判定表自测（对 S01—S08 的期望，直接作为 AC-6 的用例）

| 样本 | 关键事实 | 期望结论 |
|---|---|---|
| S01 | 权限全声明、有共享章节、句长正常、政策简体 | 1-01 MISS / 2-01 MISS / 2-04 MISS / 3-09 MISS / 5-01 MISS（全 `complete`） |
| S02 | 有 `READ_CONTACTS` 无声明 | 2-01 HIT `UNDECLARED_SUBJECT`；3-09 HIT `NO_CONSENT_STATEMENT`（若政策无同意表述） |
| S03 | 统计 SDK 未列明 | 5-01 HIT `DECLARATION_MISSING` + `missing_categories=[{statistics, [包名], [device_id, usage_behavior], no_sharing_section}]`；2-01 视 `usage_behavior` 是否声明 |
| S04 | 模糊句"可能收集设备信息" | 2-01 `UNMAPPED`→`INSUFFICIENT/AMBIGUOUS`；3-09 HIT（无明确同意表述） |
| S05 | 无共享章节 | 5-01 HIT `DECLARATION_MISSING` + `gap_kind=no_sharing_section`（整改句省略章节强调） |
| S06 | 3.6 万字、最长句 65 字 | 2-04 HIT `LONG_SENTENCE`，note"句长 65 字" |
| S07 | 无政策文本、无政策链接 | **1-01 HIT `NO_POLICY_IN_PACKAGE`**；其余 A/B 类 `INSUFFICIENT/TEXT_ABSENT`；全局无一 `compliant` |
| S08 | 自绘弹窗 + 无注销 | 3-04 CLUE、3-06 CLUE、全 A 类不出 HIT（静态看不见运行时） |
| 加固包 | `libjiagu` 命中 | **全部 A 类**若本应 `compliant` → 降为 `INSUFFICIENT/PARTIAL_MANIFEST`（1-01 也不例外）；`violation` 照常出；但 1-01 若 `found=false` → 也只能 `PARTIAL_MANIFEST`，**不得判违规** |
| S07 变体 | 无文本但 strings.xml 里有政策 URL | 1-01 `INSUFFICIENT/POLICY_URL_ONLY`（I9 的反例用例） |

---

## 10. 变更规则

- 本表任一分支改动 → `rule_version` 升版（`re-v1.x`），落库到 `clause_result`。
- 新增条款 → 先改断言表与覆盖矩阵，再改本表，三者编号必须一致。
- 判定树重构后必须重跑 §9 全部用例，任一条不符即回滚。禁止"先合并提交后补测试"。

---

## 11. 变更记录

| 版本 | 日期 | 改动 | 触发决策 |
|---|---|---|---|
| v1.0 | 2026-12-22 | 首版：4 门禁、A 类 5 棵判定树、B 类模板、C 类固定输出、交叉联动、置信度、不变量 I1—I8 | — |
| v1.1 | 2026-12-22 | ①1-01 政策缺失分档：无文本无链接 → `HIT/NO_POLICY_IN_PACKAGE`，无文本有链接 → `INSUFFICIENT/POLICY_URL_ONLY` ②5-01 新增 `missing_categories` 与整改句模板（禁模型生成）③加固门禁取消 1-01 例外，I2 同步 ④**`partial` 下 1-01 双向限制**：禁 `compliant` 且禁 `NO_POLICY_IN_PACKAGE` ⑤新增不变量 I9—I12，I9 增 `static_completeness=="complete"` 前置 ⑥§9 用例更新 S03/S05/S07 与加固行、新增 S07 变体 | 口径 A3 / B3 / D，用户 m00207 拍板 |

**v1.1 需要连带改的文件**（已列入下一轮 patch）：`抽取契约-v0.1.md`（`ClauseResult` 同步 schema）、`样本矩阵-v0.1.md`（S07 真值、S03/S05 期望）、`02-SRS-v1.0.md`（§6.3 模型降级口径、AC-5）。报告模板需新增"整改建议"章节的模板拼装规则。
