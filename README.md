# App 隐私合规自查助手（app_selfexamine）

> 软件工程实习项目 · 需求与设计阶段 v1.0 · 2026-12-23

一个面向开发者与普通用户的静态自查工具：上传一个 `.apk` 与（可选的）隐私政策文本，系统静态解析安装包里的权限、第三方 SDK 与政策文本，按 31 条条款给出**可判定结论 / 线索 / 不覆盖**三档结果，并同时产出两份视图——

- **给普通用户**：一句话看懂的通俗摘要卡（模板拼装，不下"违法/窃取/泄露"之类的断言）；
- **给开发者**：逐条结论 + 原文证据（字符区间高亮）+ 可直接粘贴的整改句。

产品边界写在明处：31 条中**5 条可判定、7 条只给线索、19 条不覆盖**（需动态测试/抓包/人工核查），报告首页如实披露，不夸大能力。

## 当前状态

| 阶段 | 内容 | 时间 | 状态 |
|---|---|---|---|
| 需求与设计 | 选题申报表、SRS（含用例图、用例规约）、概要设计说明书、分析模型、高保真原型、报告模板、需求追踪矩阵、条款契约 | 12-21 — 12-25 | ✅ v1.0 完成 |
| 实现与测试 | 工程骨架、M1—M6、任务接口（提交/进度/结论/证据/报告）、正式前端、离线单测 | 12-24 — 12-29 | ✅ 第一版本地完成（`/api/regression` 与 8 样本实测待补） |
| 验收 | 部署包、用户手册、演示视频、实习报告、AI 使用声明 | 1-4 — 1-6 | ⏳ |

## 目录结构

```
app_selfexamine/
├─ README.md
├─ docs/                                  # 需求与设计阶段交付物
│  ├─ 01-选题申报表-初稿.md
│  ├─ 02-SRS-v1.0.md                      # 含 图3-1 用例图、UC-01—UC-06 用例规约、FR-01—FR-12、AC-1—AC-10
│  ├─ 03-概要设计-v1.0.md                 # 架构、M1—M6、SQLite 五表 DDL、六个接口、降级、追踪
│  ├─ 03-分析模型-v1.0.md                 # 用例图、类图、状态图、活动图、时序图（Mermaid）
│  ├─ 04-原型-prototype.html              # 单文件可交互高保真原型（双击用浏览器打开）
│  ├─ 04-需求追踪矩阵-v1.0.md             # FR→条款→模块→接口/表→AC→用例
│  ├─ 05-报告模板-v1.0.md                 # 双读者报告版式、摘要句式、整改句模板、禁用词
│  └─ contracts/                          # 条款口径与契约（开发直接照此实现）
│     ├─ 条款断言表-v1.0.md               # 31 条：A 5 / B 7 / C 19
│     ├─ 判定表-ClauseEngine-v1.0.md      # 规则引擎裁决表、不变量 I1—I12
│     ├─ 解析契约-ApkFacts-v1.0.md        # M1 输出结构
│     ├─ 抽取契约-v0.1.md                 # 模型输出结构与校验规则
│     ├─ 提示词-12条-v1.0.md              # 12 条断言抽取提示词
│     ├─ 权限映射表-v0.1.md
│     ├─ 样本矩阵-v0.1.md                 # 8 样本 + 30 注入
│     ├─ 条款断言表-v0.1.md / 覆盖矩阵-v0.1.md   # 早期版本（留档）
│     └─ …
├─ app/                                   # 源码：api / parser / prompts / validation / engine / report / services / storage / web（正式前端）
├─ tests/                                 # 离线单测与端到端测试（含脚本化模型回放、合成 APK 构造器）
├─ mapping/                               # 权限—类别映射 JSON（mapping_a/b/c）
└─ .gitignore / .gitattributes
```

## 运行（本地）

环境：Python 3.13（3.11+ 均可），Windows / Linux。首次安装：

```bash
python -m pip install -e ".[dev]"      # 或 pip install fastapi uvicorn pydantic python-multipart httpx Jinja2 pytest
```

模型 Key 放在项目根目录的 `.env` 里即可（由 `.env.example` 复制而来，已被 `.gitignore` 忽略），启动时自动读取；也可以用环境变量注入（环境变量优先）：

```powershell
Copy-Item .env.example .env            # 然后用编辑器打开 .env，把 MODEL_API_KEY 改成你的 Key
python -m app.main                     # 等价于 python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

`.env` 里的 `MODEL_NAME`、`MODEL_BASE_URL` 可按所用模型服务修改（任意 OpenAI 兼容 `/chat/completions`）。

打开 <http://127.0.0.1:8000/> 即为正式前端：上传 APK（可选粘贴政策、填功能清单）→ 实时进度 → 31 条结论（A 类三态 / B 类线索 / C 类不覆盖）→ 点条款看证据抽屉与字符定位 → 复制整改句 → 预览/下载 HTML、Markdown 报告。`GET /docs` 是可交互的 OpenAPI 文档，`GET /healthz` 返回服务与模型配置状态。

离线测试（不需要网络与 Key，模型调用走脚本化回放）：

```bash
python -m pytest -q -p no:cacheprovider
```

> 说明：没有 Key 时解析与规则层仍可运行，但提交接口返回 `503 MODEL_NOT_CONFIGURED`，前端会显示提示横幅——证据抽取必须调用模型，v1.0 不切换本地模型。

## 怎么读

1. **先看原型**：[docs/04-原型-prototype.html](docs/04-原型-prototype.html) —— 下载后用浏览器打开。右上角可切换 4 个样例：S01（一致）、S02（权限未声明）、S05（第三方共享整改，最出彩）、S07（无政策文本）；可点开任意 A/B 类条款看证据抽屉，可导出 HTML / Markdown 报告。原型内数据为示意，正式前端落地在后一阶段。
2. **再看需求**：[docs/02-SRS-v1.0.md](docs/02-SRS-v1.0.md) —— §2 角色（含普通用户），§3 功能清单 FR-01—FR-12 与用例规约 UC-01—UC-06，§6 量化非功能指标，§8 验收标准 AC-1—AC-10。
3. **看设计**：[docs/03-概要设计-v1.0.md](docs/03-概要设计-v1.0.md) 与 [docs/03-分析模型-v1.0.md](docs/03-分析模型-v1.0.md) —— 分层架构、M1 ApkParser / M2 PolicyLocator+Chunker / M3 ModelGateway / M4 Validator / M5 ClauseEngine / M6 ReportBuilder、SQLite 五表、六个 REST 接口、模型不可用时的降级。
4. **看口径**：[docs/contracts/](docs/contracts/) —— 条款断言表、判定表、解析/抽取契约、提示词。
5. **看闭环**：[docs/04-需求追踪矩阵-v1.0.md](docs/04-需求追踪矩阵-v1.0.md) —— 每条需求到模块、接口、验收与测试用例。

## 关键设计取舍（一句话版）

- **只做静态分析**：不做动态抓包与运行时行为观察，所以只对 5 条给出可判定结论；其余如实标注"线索/不覆盖"。
- **证据受约束**：模型输出必须能在原文中定位（回填字符区间），越界引用丢弃留档；同条款 3 次独立投票（`temperature=0`），不一致则判 `undetermined/AMBIGUOUS`。
- **模型仅走 HTTP API**：超时 30 s，5xx/超时退避重试 2 次（2s、4s），仍失败则降级为"全条款无法判定"，任务不失败、报告页首标注"降级运行"；v1.0 无本地模型兜底。
- **双读者、不越界**：普通用户摘要与整改句全部由模板拼装（非 LLM 自由生成），可反推、可审计；禁用"违法/窃取/泄露/一定合规"等断言词。
- **成本可控**：单次任务最多 12 条 × 3 次调用，P95 ≤ 60 s，单样本成本 ≤ ¥0.6。

## 文档中的图

Mermaid 图（用例图、类图、状态图、活动图、时序图、ER 图）可在 VS Code（Markdown Preview Mermaid Support）、GitHub 网页、语雀或 <https://mermaid.live> 直接渲染。若转换为 docx 提交，请先渲染成图片插入并保持图号连续。

## 开发约定

- 运行环境：Python 3.13；依赖见 `pyproject.toml`；数据库 SQLite；正式前端为 `app/web/` 下的原生单页，由 FastAPI 静态托管，无构建步骤。
- 密钥与敏感配置只经环境变量注入（`MODEL_API_KEY` 等），`.env` 不入库；日志与报告不输出 Key。
- 提交信息使用中文短句说明"做了什么、为什么"；未经审查的 AI 生成代码不提交，采纳情况登记在 AI 使用台账。
