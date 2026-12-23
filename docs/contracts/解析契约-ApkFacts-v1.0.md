# 解析输出契约：`ApkFacts` / `PolicyText` v1.0

> 模块：M1（`ApkParser`、`PolicyLocator`）　消费方：M3 抽取、M5 规则引擎、报告层
> 版本：v1.0　日期：2026-12-22　实现栈：`androguard`（axml + dex 字符串）+ `zipfile`（assets/native）
> 原则：**解析层只做观测，不做判断**。字段里不出现 verdict、不出现"是否合规"，只出现"看到了什么、从哪看到、可不可信"。

---

## 1. `ApkFacts` 结构（Python 类型即契约）

```python
from dataclasses import dataclass, field

@dataclass(frozen=True)
class ApkMeta:
    path: str                 # 原始路径（报告脱敏后不出现）
    sha256: str               # 幂等键之一
    size_bytes: int
    package_name: str         # manifest@package；解析失败为 ""
    version_name: str
    version_code: int
    min_sdk: int              # 缺失为 -1
    target_sdk: int           # 缺失为 -1
    static_completeness: str  # "complete" | "partial" | "unparseable"
    hardening_note: str       # 命中加固特征时写命中项，否则 ""

@dataclass(frozen=True)
class PermissionHit:
    name: str                 # 原始权限名，大小写归一为 AOSP 写法
    subject: str              # 来自 mapping_a；未收录为 ""
    group: str                # 权限组；未收录为 "UNKNOWN"
    sensitivity: str          # low|medium|high|critical|""
    source: str               # "manifest" | "manifest_max_sdk" | "manifest_dex_fallback"

@dataclass(frozen=True)
class ComponentHit:
    kind: str                 # activity|service|receiver|provider
    name: str                 # 全限定类名
    exported: bool | None     # None=未显式声明（按 Android 默认规则）
    intent_filter_count: int
    meta_data_keys: list[str] # 该组件下的 meta-data key，用于 SDK 特征
    permission: str           # android:permission；空串表示无

@dataclass(frozen=True)
class NativeLibHit:
    name: str                 # 文件名，如 "libjiagu.so"
    abi: str                  # arm64-v8a / armeabi-v7a / x86 ...
    size_bytes: int

@dataclass(frozen=True)
class SdkHit:
    category_id: str          # mapping_b.categories[].id
    category_name: str
    matched_patterns: list[str]   # 实际命中的特征串
    channels: list[str]           # manifest_components|native_libs|dex_strings
    hit_count: int                # 命中路数 1—3
    confidence: str               # medium|high|critical（按 hit_count）
    subjects: list[str]           # 该类别应声明的 subject（来自 mapping_b）
    declares_obligation: bool     # false=加固/热更新，不进 5-01

@dataclass(frozen=True)
class PolicyText:
    found: bool
    source: str               # assets|res_raw|string_resource|inline_html|remote_url_hint|absent
    raw_path: str             # 包内路径或 "inline"；未找到为 ""
    text: str                 # 已规范化：全角空格转半角、去连续空行、保留句读
    char_count: int
    encoding: str             # utf-8 | gb18030 | unknown
    is_simple_chinese: bool   # 简体判定结果（供 1-04）
    chunkable: bool           # char_count>=200 且无乱码率高
    image_only: bool          # 仅图片无文字层
    url_hints: list[str]      # 文本中出现的政策外链（不抓取）

@dataclass(frozen=True)
class ApkFacts:
    meta: ApkMeta
    permissions: list[PermissionHit]
    components: list[ComponentHit]
    native_libs: list[NativeLibHit]
    dex_feature_strings: list[str]   # 命中的特征包名前缀（去重，≤500 条）
    sdk_candidates: list[SdkHit]
    policy_candidates: list[dict]    # [{source, raw_path, score, snippet}]，score 0—1
    policy: PolicyText
    dex_count: int
    parse_ms: int
    warnings: list[str]              # 非致命问题，如 "assets 加密，1 个文件跳过"
```

---

## 2. 字段语义与取法

### 2.1 `static_completeness`（决定能否出 compliant，最重要）

| 取值 | 触发条件 | 对判定的影响 |
|---|---|---|
| `complete` | manifest 可解析、dex 可读、未命中加固 | 允许输出 `compliant` |
| `partial` | 命中加固特征 / dex 解包异常 / manifest 使用了非标准加密 / `dex_feature_strings` 为空但 dex 文件存在 | **禁止输出 `compliant`**，最多 `violation` 或 `undetermined` |
| `unparseable` | zip 结构损坏、无 `AndroidManifest.xml`、axml 解析抛异常 | 全部条款 `undetermined` + `APK_UNPARSEABLE` |

> 理由：清单不完整时"没看到违规权限"不等于"没有违规权限"。这条把"加固包"从"合规"里踢出去，是答辩最容易被问到的一环。

### 2.2 `permissions`

- 来源：`<uses-permission>`、`<uses-permission-sdk-23>`、`<uses-permission maxSdkVersion>`；后者记 `source="manifest_max_sdk"`，仍计入（说明曾申请过）。
- 归一：`android.permission.READ_CONTACTS` → `READ_CONTACTS`；自定义前缀权限（`com.xx.permission.YY`）原样保留，进 `unmapped`。
- `subject` / `group` / `sensitivity` 全部来自 `mapping_a.json`；查不到即 `""` + `group="UNKNOWN"`，同时写入 `warnings`。
- **不做**运行时判定：不推断是否真的申请成功、不读 `requestPermissions` 调用点（属动态）。

### 2.3 `components`

- 只取四类；`exported` 保留三态（`true` / `false` / `None`）。
- `meta_data_keys` 是该组件下 `<meta-data android:name>` 的集合，SDK 特征常命中此处（如推送的 `XG_V2_ACCESS_ID`）。
- 组件数量 >500 时只保留：有 intent-filter 的、带 meta-data 的、名字命中 SDK 特征的，并写 `warnings`。

### 2.4 `native_libs`

- 取 `lib/<abi>/*.so` 的文件名、abi、大小；不解析 so 内容、不计算符号。
- 加固特征（`libjiagu`、`libDexHelper`、`libshell`）命中即置 `static_completeness="partial"` 并写 `hardening_note`。

### 2.5 `sdk_candidates`

三路特征：

| 路 | 取法 | 例子 |
|---|---|---|
| `manifest_components` | 组件全名 + meta-data key 对 `mapping_b.patterns` 做小写前缀/子串匹配 | `com.igexin.sdk.PushService` |
| `native_libs` | `.so` 文件名词干匹配 | `libjiagu.so` → 加固 |
| `dex_strings` | dex 字符串池中对 `patterns` 做前缀匹配 | `com.bytedance.sdk.openadsdk` |

- `hit_count` = 命中路数；`confidence` 按 `mapping_b.identification.confidence_by_hits`（1→medium，2→high，3→critical）。
- 同一 category 多模式命中合并为一条 `SdkHit`，`matched_patterns` 全列。
- `declares_obligation=false` 的类别照常输出，但 5-01 跳过。

### 2.6 `policy_candidates` 与 `policy`

定位顺序（命中即停，但**全部候选记分落库**便于人工改判）：

| 序 | source | 判据 | score |
|---|---|---|---|
| 1 | `assets` | `assets/**` 下文件名含 `privacy|policy|隐私|协议`，且文本 ≥200 字 | 0.95 |
| 2 | `res_raw` | `res/raw/**` 同上 | 0.9 |
| 3 | `string_resource` | `strings.xml` 中 key 含 `privacy` 的值（HTML 需去标签） | 0.8 |
| 4 | `inline_html` | assets 内 `.html` 正文含"隐私政策/个人信息保护"标题 + 收集使用段落 | 0.7 |
| 5 | `remote_url_hint` | 仅在文本中找到政策 URL，**不抓取** | 0.4 |

- `policy.text` 规范化：HTML 去标签与实体、全角空格→半角、连续空行压缩为单换行、保留句读与编号。
- `image_only=true`：assets 中匹配到的文件是 png/jpg/webp → 1-01 出 `undetermined`，reason_code=`TEXT_ABSENT`，报告提示"政策为图片，需人工阅读"。
- `is_simple_chinese`：统计汉字占比与繁体常用字表命中率；繁体命中率 >5% 置 `false`，供 1-04 出线索。
- `url_hints` 只记录，不请求：

> 这条是硬边界——**任何情况下不发起网络请求**。`remote_url_hint` 只证明"文本里提了个链接"，不证明链接内容。

---

## 3. 一次解析的判定流（供 M1 自测）

```
1. zip 可读？否 → facts(static_completeness=unparseable) → 结束
2. 有 AndroidManifest.xml？否 → unparseable
3. axml 解析 → package/version/minSdk/targetSdk
4. uses-permission → permissions（mapping_a 富化）
5. 四类组件 + meta-data → components
6. lib/**/*.so → native_libs（含加固判定）
7. classes*.dex 字符串池 → dex_feature_strings
8. 三路交叉 → sdk_candidates
9. assets/res/raw/strings 扫描 → policy_candidates → policy
10. 加固/dex 异常/清单过大 → static_completeness=partial + warnings
```

## 4. 异常与降级

| 情形 | 处理 | 下游影响 |
|---|---|---|
| zip 损坏 / 无 manifest | `unparseable`，任务 `failed`，错误码 `APK_UNPARSEABLE` | 不出结论 |
| 加固（libjiagu 等） | `partial`，权限照常列出但标"可能不完整" | **全部 A 类禁止 `compliant`**；3-09 最多 `undetermined` 或按已见权限出 `violation`；1-01 若 `found=false` 只能 `PARTIAL_MANIFEST`（禁 `NO_POLICY_IN_PACKAGE`） |
| dex 加密/解包失败 | `partial`，`dex_feature_strings=[]` | 2-01/5-01 依赖 SDK 的部分降级为 `undetermined` |
| assets 加密 | 跳过并写 `warnings`，并把 `static_completeness` 置 `partial`（加密本身即"看不全"） | `policy.found=false` + `partial` → 1-01 `undetermined / PARTIAL_MANIFEST`，**不得判"未提供政策"** |
| 权限名不在 mapping_a | 计入 `permissions` 但 `subject=""`，写 `warnings` | 不参与 3-09 判定，报告单列"未收录权限" |
| 政策文件 >200 KB | 截断到 200 KB 并写 `warnings` | 2-04 句长统计标注"文本截断" |

## 5. 性能预算

| 项 | 阈值 | 说明 |
|---|---|---|
| 单包解析总耗时 | ≤10 s（APK ≤20 MB） | 超时即返回 `partial`，带已解析部分 |
| 内存峰值 | ≤800 MB | 不整包读入内存，dex 用流式扫描 |
| dex 数量 | ≤10 个 | 超过只扫 `classes*.dex` 前 10 个并写 `warnings` |
| 特征串缓存 | ≤500 条 | 去重后截断 |
| 大文件跳过 | assets 单文件 >5 MB 不进文本扫描 | 写 `warnings` |

## 6. 与下游的对应关系

| 下游 | 用到的字段 | 不用什么 |
|---|---|---|
| 1-01 | `policy.found`、`policy.image_only`、`policy.char_count`、`policy.url_hints`、`meta.static_completeness` | 不读 SDK |
| 2-01 | `permissions[].subject`、`sdk_candidates[].subjects` + 抽取结果 | 不读组件 |
| 2-04 | `policy.text` 句界 | — |
| 3-09 | `permissions[]`（危险权限）、`static_completeness`、抽取的同意表述 | 不读 SDK |
| 4-01 | `permissions[].subject` + `feature_list` | — |
| 5-01 | `sdk_candidates[declares_obligation=true]` + 抽取的共享要件 | 不看加固/热更新 |
| 报告 | `meta`、`warnings`、`static_completeness` | — |

## 7. 冻结字段约定（实现时不得改名）

`meta.static_completeness`、`permissions[].subject`、`sdk_candidates[].declares_obligation`、`policy.found`、`policy.source`、`parse_ms` —— 这 6 个字段被规则引擎与报告模板直接引用，改名即破坏契约。

## 8. 结构示例（真实尺寸的缩样）

```json
{
  "meta": {
    "sha256": "9f2c…", "size_bytes": 18734521,
    "package_name": "com.demo.app", "version_name": "1.4.2", "version_code": 142,
    "min_sdk": 24, "target_sdk": 34,
    "static_completeness": "partial",
    "hardening_note": "命中 libjiagu.so"
  },
  "permissions": [
    {"name": "READ_CONTACTS", "subject": "contacts", "group": "CONTACTS", "sensitivity": "high", "source": "manifest"},
    {"name": "ACCESS_FINE_LOCATION", "subject": "location_precise", "group": "LOCATION", "sensitivity": "high", "source": "manifest"},
    {"name": "com.demo.app.permission.PUSH", "subject": "", "group": "UNKNOWN", "sensitivity": "", "source": "manifest"}
  ],
  "components": [
    {"kind": "service", "name": "com.igexin.sdk.PushService", "exported": null, "intent_filter_count": 0, "meta_data_keys": ["XG_V2_ACCESS_ID"], "permission": ""}
  ],
  "native_libs": [{"name": "libjiagu.so", "abi": "arm64-v8a", "size_bytes": 214512}],
  "dex_feature_strings": ["com.bytedance.sdk.openadsdk", "com.umeng.analytics"],
  "sdk_candidates": [
    {"category_id": "push_thirdparty", "category_name": "推送（第三方推送）", "matched_patterns": ["com.igexin"], "channels": ["manifest_components"], "hit_count": 1, "confidence": "medium", "subjects": ["device_id", "app_list"], "declares_obligation": true},
    {"category_id": "hardening", "category_name": "加固/壳", "matched_patterns": ["libjiagu"], "channels": ["native_libs"], "hit_count": 1, "confidence": "medium", "subjects": [], "declares_obligation": false}
  ],
  "policy_candidates": [
    {"source": "assets", "raw_path": "assets/privacy_policy.html", "score": 0.95, "snippet": "本政策说明我们如何收集…"}
  ],
  "policy": {
    "found": true, "source": "assets", "raw_path": "assets/privacy_policy.html",
    "char_count": 8342, "encoding": "utf-8", "is_simple_chinese": true,
    "chunkable": true, "image_only": false, "url_hints": []
  },
  "dex_count": 3, "parse_ms": 6120,
  "warnings": ["未收录权限 1 项：com.demo.app.permission.PUSH", "加固特征命中，权限清单可能不完整"]
}
```

## 9. 自测清单（M1 交付前必须过）

| # | 用例 | 期望 |
|---|---|---|
| T1 | S01 基线包 | `complete`，权限 2 条，`policy.found=true` |
| T2 | 加 `libjiagu.so` 的包 | `partial`，`hardening_note` 非空，warnings 含"可能不完整" |
| T3 | 删掉 assets 里的政策 | `policy.found=false`，`policy_candidates` 仍列出低分候选 |
| T4 | 政策换成 png | `image_only=true` |
| T5 | 塞入 `com.bytedance.sdk.openadsdk` 字符串 | `sdk_candidates` 出现 `ads`，1 路命中 → `medium` |
| T6 | 损坏 zip | `unparseable`，任务 `failed` |
| T7 | 20 MB 包 | `parse_ms ≤ 10000` |
| T8 | 繁体政策 | `is_simple_chinese=false`（供 1-04 出线索） |
