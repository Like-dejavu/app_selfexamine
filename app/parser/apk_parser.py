"""M1 `ApkParser` + `PolicyLocator`：只观测、不判断，不执行被分析 APK，不发起任何网络请求。

实现栈说明：解析契约示例使用 androguard；本机 pip 安装受限于临时目录权限，
因此改为纯标准库实现（`axml.py` 解析二进制清单、`dex.py` 流式读字符串池、`zipfile` 读包内文件），
输出结构严格遵循 `解析契约-ApkFacts-v1.0.md` 的冻结字段名。
"""

from __future__ import annotations

import hashlib
import re
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.domain.facts import (
    ApkFacts,
    ApkMeta,
    ComponentHit,
    NativeLibHit,
    PermissionHit,
    PolicyText,
    SdkHit,
)
from app.mapping import Mappings, load_mappings
from app.parser.axml import Element, parse_axml
from app.parser.dex import iter_dex_strings

MAX_ASSET_FILE_BYTES = 5 * 1024 * 1024
MAX_POLICY_CHARS = 200 * 1024
MAX_DEX_SCAN = 10
MAX_FEATURE_STRINGS = 500
MAX_COMPONENTS = 500
POLICY_MIN_CHARS = 200
# ── 解压读取上限（防高压缩比"炸弹"包；超限只降级为 partial，不使任务失败） ──
MAX_DEX_BYTES = 64 * 1024 * 1024                     # 单个 dex 文件上限（环境变量 MAX_DEX_MB 可调）
MAX_MANIFEST_BYTES = 32 * 1024 * 1024                # AndroidManifest.xml 上限
MAX_TEXT_ENTRY_BYTES = 64 * 1024 * 1024              # 文本资源（strings.xml 等）单文件上限
MAX_TOTAL_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024  # 单次解析累计解压读取上限


def _fmt_limit(n: int) -> str:
    """把字节上限格式化为便于阅读的字面量（MB / KB / 字节）。"""
    if n >= 1024 * 1024 and n % (1024 * 1024) == 0:
        return f"{n // (1024 * 1024)} MB"
    if n >= 1024 and n % 1024 == 0:
        return f"{n // 1024} KB"
    return f"{n} 字节"


class _ReadBudget:
    """一次解析内累计解压读取预算。超限后永久停止继续读取，由调用方标记 partial。"""

    def __init__(self, total_bytes: int):
        self.total_bytes = total_bytes
        self.used = 0
        self.exhausted = False
        self._warned = False

    def charge(self, size: int) -> bool:
        """读取前按声明的未压缩大小申请预算；超限则永久置 exhausted 并返回 False。"""
        if self.exhausted or size < 0 or self.used + size > self.total_bytes:
            self.exhausted = True
            return False
        return True

    def consume(self, actual: int) -> None:
        self.used += max(0, actual)

    def warn_once(self, warnings: list[str], name: str) -> None:
        if not self._warned:
            self._warned = True
            warnings.append(
                f"累计解压超过上限（{_fmt_limit(self.total_bytes)}），停止继续读取（从 {name} 起跳过）"
            )

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif"}
POLICY_NAME_RE = re.compile(r"(privacy|policy|隐私|协议)", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s<>\"'，。；）)】\]]+")
POLICY_URL_RE = re.compile(r"(privacy|policy|隐私|协议|agreement)", re.IGNORECASE)

TITLE_WORDS = ("隐私政策", "隐私保护", "个人信息保护", "隐私声明")
COLLECT_WORDS = ("收集", "使用", "共享", "存储", "处理")

# 常见繁体专用字（与简体写法不同；仅用于 1-04 的简体判定，只做观测线索）
_TRADITIONAL = set(
    "隱個資訊護規則聲權帳戶數據網絡聯繫電話處傳輸儲讀設設備識別碼應為與這們來時會發現實開關閉條說書詢刪註銷兒長監"
    "這裡邊際財產義務連線裝檔號"
)


@dataclass
class _TextCandidate:
    source: str
    raw_path: str
    score: float
    text: str
    encoding: str
    truncated: bool


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _as_int(value: Any, default: int = -1) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _decode_bytes(raw: bytes) -> tuple[str, str]:
    try:
        return raw.decode("utf-8-sig"), "utf-8"
    except UnicodeDecodeError:
        pass
    try:
        return raw.decode("gb18030"), "gb18030"
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace"), "unknown"


def _looks_like_html(name: str, text: str) -> bool:
    if name.lower().endswith((".html", ".htm")):
        return True
    head = text[:400].lower()
    return "<html" in head or "<body" in head or "<p>" in head or "<div" in head or "<br" in head


def normalize_text(raw: str, *, is_html: bool = False) -> str:
    """HTML 去标签与实体、全角空格转半角、压缩连续空行，保留句读与编号。"""
    text = raw
    if is_html:
        text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", text)
        text = re.sub(r"(?is)<br\s*/?>", "\n", text)
        text = re.sub(r"(?is)</(p|div|li|h[1-6]|tr|section|article)\s*>", "\n", text)
        text = re.sub(r"(?s)<[^>]+>", "", text)
        text = _unescape(text)
    text = text.replace("\ufeff", "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]", " ", text)
    lines: list[str] = []
    blank = False
    for line in text.split("\n"):
        s = re.sub(r"[ \t\f\v]+", " ", line).strip()
        if not s:
            if lines and not blank:
                lines.append("")
            blank = True
            continue
        lines.append(s)
        blank = False
    while lines and lines[-1] == "":
        lines.pop()
    return "\n".join(lines).strip()


def _unescape(text: str) -> str:
    import html as _html

    return _html.unescape(text)


def is_simple_chinese(text: str) -> bool:
    cjk = [ch for ch in text if "\u4e00" <= ch <= "\u9fff"]
    if not cjk:
        return True
    trad = sum(1 for ch in cjk if ch in _TRADITIONAL)
    return (trad / len(cjk)) <= 0.05


def _garbled_ratio(text: str) -> float:
    if not text:
        return 0.0
    bad = sum(1 for ch in text if ch == "\ufffd" or (ord(ch) < 32 and ch not in "\n\t\r"))
    return bad / len(text)


def _extract_policy_urls(text: str) -> list[str]:
    out: list[str] = []
    for m in URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;:'\"、")
        if POLICY_URL_RE.search(url) and url not in out:
            out.append(url)
    return out


class ApkParser:
    """把 APK 解析为 `ApkFacts`（同步、只读、不联网）。"""

    def __init__(
        self,
        mappings: Mappings | None = None,
        *,
        max_dex_bytes: int | None = None,
        max_manifest_bytes: int = MAX_MANIFEST_BYTES,
        max_text_entry_bytes: int = MAX_TEXT_ENTRY_BYTES,
        max_total_uncompressed_bytes: int = MAX_TOTAL_UNCOMPRESSED_BYTES,
    ):
        self.mappings = mappings or load_mappings()
        self.max_dex_bytes = int(max_dex_bytes) if max_dex_bytes is not None else MAX_DEX_BYTES
        self.max_manifest_bytes = int(max_manifest_bytes)
        self.max_text_entry_bytes = int(max_text_entry_bytes)
        self.max_total_uncompressed_bytes = int(max_total_uncompressed_bytes)

    # ────────────────────────── 入口 ──────────────────────────
    def parse(self, path: str | Path) -> ApkFacts:
        t0 = time.perf_counter()
        p = Path(path)
        warnings: list[str] = []
        try:
            sha = _sha256_file(p)
            size = p.stat().st_size
        except OSError as exc:
            return self._unparseable(str(path), "", 0, t0, [f"APK 读取失败：{exc}"])
        try:
            zf = zipfile.ZipFile(p)
        except (zipfile.BadZipFile, OSError) as exc:
            return self._unparseable(str(path), sha, size, t0, [f"APK 不是有效的 zip：{exc}"])
        with zf:
            try:
                infos = zf.infolist()
                names = set(zf.namelist())
            except Exception as exc:  # noqa: BLE001
                return self._unparseable(str(path), sha, size, t0, [f"APK 目录读取失败：{exc}"])
            if "AndroidManifest.xml" not in names:
                return self._unparseable(str(path), sha, size, t0, ["缺少 AndroidManifest.xml"])
            budget = _ReadBudget(self.max_total_uncompressed_bytes)
            manifest_info = zf.getinfo("AndroidManifest.xml")
            if manifest_info.flag_bits & 0x1:
                return self._unparseable(str(path), sha, size, t0, ["AndroidManifest.xml 已加密，无法解析"])
            if manifest_info.file_size > self.max_manifest_bytes:
                warnings.append(
                    f"AndroidManifest.xml 超过单文件上限 {_fmt_limit(self.max_manifest_bytes)}，跳过解析"
                    f"（{manifest_info.file_size} 字节）"
                )
                return self._partial_without_manifest(str(path), sha, size, t0, warnings)
            try:
                manifest_bytes = self._budgeted_read(zf, manifest_info, budget, warnings)
                if manifest_bytes is None:
                    return self._partial_without_manifest(str(path), sha, size, t0, warnings)
                root = parse_axml(manifest_bytes)
            except Exception as exc:  # noqa: BLE001
                return self._unparseable(str(path), sha, size, t0, [f"AndroidManifest.xml 解析失败：{exc}"])
            if root.name != "manifest":
                return self._unparseable(str(path), sha, size, t0, [f"AndroidManifest.xml 根元素不是 manifest：{root.name}"])

            meta = self._parse_meta(p, sha, size, root)
            partial = False

            permissions = self._parse_permissions(root, warnings)
            components = self._parse_components(root, warnings)
            native_libs, hardening_note, hardening_partial = self._parse_native_libs(infos)
            partial = partial or hardening_partial
            dex_feature_strings, dex_count, dex_partial, dex_matches = self._scan_dex(zf, names, warnings, budget)
            partial = partial or dex_partial

            sdk_candidates, sdk_partial, sdk_note = self._match_sdks(
                components, native_libs, dex_matches
            )
            if sdk_partial:
                partial = True
            if not hardening_note and sdk_note:
                hardening_note = sdk_note

            assets_encrypted = sum(
                1 for info in infos if info.filename.startswith("assets/") and (info.flag_bits & 0x1)
            )
            if assets_encrypted:
                warnings.append(f"assets 加密，{assets_encrypted} 个文件跳过")
                partial = True

            manifest_strings = self._manifest_strings(manifest_bytes)
            policy, policy_candidates, policy_partial = self._locate_policy(
                zf, infos, manifest_strings, warnings, budget
            )
            partial = partial or policy_partial

            if partial:
                if hardening_note and not any("加固" in w for w in warnings):
                    warnings.append("加固特征命中，权限清单可能不完整")
            completeness = "partial" if partial else "complete"
            meta = ApkMeta(
                path=meta.path, sha256=meta.sha256, size_bytes=meta.size_bytes,
                package_name=meta.package_name, version_name=meta.version_name,
                version_code=meta.version_code, min_sdk=meta.min_sdk, target_sdk=meta.target_sdk,
                static_completeness=completeness, hardening_note=hardening_note,
            )
            return ApkFacts(
                meta=meta,
                permissions=permissions,
                components=components,
                native_libs=native_libs,
                dex_feature_strings=dex_feature_strings,
                sdk_candidates=sdk_candidates,
                policy_candidates=policy_candidates,
                policy=policy,
                dex_count=dex_count,
                parse_ms=int(round((time.perf_counter() - t0) * 1000)),
                warnings=warnings,
            )

    # ────────────────────────── 基础 ──────────────────────────
    @staticmethod
    def _unparseable(path: str, sha: str, size: int, t0: float, warnings: list[str]) -> ApkFacts:
        return ApkFacts(
            meta=ApkMeta(
                path=path, sha256=sha, size_bytes=size, static_completeness="unparseable"
            ),
            policy=PolicyText(found=False, source="absent"),
            parse_ms=int(round((time.perf_counter() - t0) * 1000)),
            warnings=warnings,
        )

    @staticmethod
    def _partial_without_manifest(path: str, sha: str, size: int, t0: float, warnings: list[str]) -> ApkFacts:
        """清单超限或超出累计预算：不给出任何清单事实，整体标记 partial（引擎据此输出「不确定」）。"""
        return ApkFacts(
            meta=ApkMeta(path=path, sha256=sha, size_bytes=size, static_completeness="partial"),
            policy=PolicyText(found=False, source="absent"),
            parse_ms=int(round((time.perf_counter() - t0) * 1000)),
            warnings=warnings,
        )

    @staticmethod
    def _budgeted_read(
        zf: zipfile.ZipFile, info: zipfile.ZipInfo, budget: _ReadBudget, warnings: list[str]
    ) -> bytes | None:
        """在累计预算内解压读取一个 entry；超出预算返回 None（已写入一次性 warning）。"""
        if not budget.charge(info.file_size):
            budget.warn_once(warnings, info.filename)
            return None
        data = zf.read(info)
        budget.consume(len(data))
        return data

    @staticmethod
    def _manifest_strings(manifest_bytes: bytes) -> list[str]:
        try:
            from app.parser.axml import parse_string_pool

            return parse_string_pool(manifest_bytes, 8)
        except Exception:  # noqa: BLE001
            return []

    def _parse_meta(self, path: Path, sha: str, size: int, root: Element) -> ApkMeta:
        uses_sdk = root.find("uses-sdk")
        min_sdk = _as_int(uses_sdk.attr("minSdkVersion", -1)) if uses_sdk is not None else -1
        target_sdk = _as_int(uses_sdk.attr("targetSdkVersion", -1)) if uses_sdk is not None else -1
        return ApkMeta(
            path=str(path),
            sha256=sha,
            size_bytes=size,
            package_name=str(root.attr("package", "") or ""),
            version_name=str(root.attr("versionName", "") or ""),
            version_code=_as_int(root.attr("versionCode", 0), 0),
            min_sdk=min_sdk,
            target_sdk=target_sdk,
            static_completeness="complete",
            hardening_note="",
        )

    # ────────────────────────── 权限 ──────────────────────────
    def _parse_permissions(self, root: Element, warnings: list[str]) -> list[PermissionHit]:
        hits: list[PermissionHit] = []
        seen: set[str] = set()
        unknown: list[str] = []
        for child in root.children:
            if child.name not in ("uses-permission", "uses-permission-sdk-23"):
                continue
            raw = child.attr("name")
            if not isinstance(raw, str) or not raw.strip():
                continue
            raw = raw.strip()
            if raw.startswith("android.permission."):
                name = raw[len("android.permission."):]
            else:
                name = raw
            if name in seen:
                continue
            seen.add(name)
            source = "manifest"
            if child.name == "uses-permission" and "maxSdkVersion" in child.attrs:
                source = "manifest_max_sdk"
            info = self.mappings.permissions.get(name)
            if info is None:
                unknown.append(name)
                hits.append(PermissionHit(name=name, subject="", group="UNKNOWN", sensitivity="", source=source))
            else:
                hits.append(
                    PermissionHit(
                        name=name, subject=info.subject, group=info.group,
                        sensitivity=info.sensitivity, source=source,
                    )
                )
        if unknown:
            warnings.append(f"未收录权限 {len(unknown)} 项：{'、'.join(unknown)}")
        return hits

    # ────────────────────────── 组件 ──────────────────────────
    def _parse_components(self, root: Element, warnings: list[str]) -> list[ComponentHit]:
        app = root.find("application")
        if app is None:
            return []
        package = str(root.attr("package", "") or "")
        comps: list[ComponentHit] = []
        for child in app.children:
            if child.name not in ("activity", "service", "receiver", "provider"):
                continue
            raw_name = child.attr("name")
            if not isinstance(raw_name, str) or not raw_name:
                continue
            if raw_name.startswith("."):
                full = package + raw_name
            elif "." not in raw_name:
                full = package + "." + raw_name if package else raw_name
            else:
                full = raw_name
            exported = child.attr("exported")
            if not isinstance(exported, bool):
                exported = None
            intent_count = sum(1 for c in child.children if c.name == "intent-filter")
            meta_keys = [
                str(c.attr("name")) for c in child.children
                if c.name == "meta-data" and c.attr("name") is not None
            ]
            perm = child.attr("permission")
            comps.append(
                ComponentHit(
                    kind=child.name, name=full, exported=exported,
                    intent_filter_count=intent_count, meta_data_keys=meta_keys,
                    permission=str(perm) if isinstance(perm, str) else "",
                )
            )
        if len(comps) > MAX_COMPONENTS:
            patterns = [pat.lower() for c in self.mappings.sdk_categories.values() for pat in c.patterns]

            def keep(c: ComponentHit) -> bool:
                if c.intent_filter_count > 0 or c.meta_data_keys:
                    return True
                low = c.name.lower()
                return any(p in low for p in patterns)

            kept = [c for c in comps if keep(c)]
            warnings.append(f"组件数量 {len(comps)} 超过 {MAX_COMPONENTS}，仅保留含 intent-filter/meta-data/SDK 特征者 {len(kept)} 个")
            comps = kept
        return comps

    # ────────────────────────── native 库 ──────────────────────────
    def _parse_native_libs(self, infos: list[zipfile.ZipInfo]) -> tuple[list[NativeLibHit], str, bool]:
        libs: list[NativeLibHit] = []
        hardening: list[str] = []
        h_patterns = [
            p.lower()
            for p in self.mappings.sdk_categories.get("hardening").patterns
            if p.lower().startswith("lib")
        ] if "hardening" in self.mappings.sdk_categories else ["libjiagu", "libdexhelper", "libshell"]
        for info in infos:
            name = info.filename
            parts = name.split("/")
            if len(parts) != 3 or parts[0] != "lib" or not parts[2].endswith(".so"):
                continue
            abi = parts[1]
            fname = parts[2]
            libs.append(NativeLibHit(name=fname, abi=abi, size_bytes=int(info.file_size)))
            low = fname.lower()
            if any(p in low for p in h_patterns) and fname not in hardening:
                hardening.append(fname)
        if hardening:
            return libs, "命中 " + "、".join(hardening), True
        return libs, "", False

    # ────────────────────────── DEX ──────────────────────────
    def _scan_dex(
        self, zf: zipfile.ZipFile, names: set[str], warnings: list[str], budget: _ReadBudget
    ) -> tuple[list[str], int, bool, dict[str, set[str]]]:
        dex_names = sorted(n for n in names if re.fullmatch(r"classes\d*\.dex", n))
        dex_count = len(dex_names)
        matches: dict[str, set[str]] = {}
        feature_strings: list[str] = []
        seen: set[str] = set()
        partial = False
        if dex_count > MAX_DEX_SCAN:
            warnings.append(f"dex 文件 {dex_count} 个，仅扫描前 {MAX_DEX_SCAN} 个")
        buckets: dict[str, list[tuple[str, str]]] = {}
        for cat in self.mappings.sdk_categories.values():
            for pat in cat.patterns:
                lp = pat.lower()
                if not lp:
                    continue
                buckets.setdefault(lp[0], []).append((cat.id, lp))
        for dex_name in dex_names[:MAX_DEX_SCAN]:
            info = zf.getinfo(dex_name)
            if info.file_size > self.max_dex_bytes:
                warnings.append(
                    f"dex 超过单文件上限 {_fmt_limit(self.max_dex_bytes)}，跳过：{dex_name}（{info.file_size} 字节）"
                )
                partial = True
                continue
            try:
                data = self._budgeted_read(zf, info, budget, warnings)
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"dex 读取异常：{dex_name}（{exc}）")
                partial = True
                continue
            if data is None:
                partial = True
                continue
            try:
                for s in iter_dex_strings(data):
                    if not s:
                        continue
                    bucket = buckets.get(s[0].lower())
                    if not bucket:
                        continue
                    low = s.lower()
                    for cat_id, pat in bucket:
                        if low.startswith(pat):
                            matches.setdefault(cat_id, set()).add(pat)
                            if s not in seen and len(feature_strings) < MAX_FEATURE_STRINGS:
                                seen.add(s)
                                feature_strings.append(s[:200])
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"dex 解析异常：{dex_name}（{exc}）")
                partial = True
        if dex_count > 0 and not feature_strings and not partial:
            warnings.append("dex 未提取到任何 SDK 特征串，SDK 识别可能不完整")
            partial = True
        return feature_strings, dex_count, partial, matches

    # ────────────────────────── SDK 三路交叉 ──────────────────────────
    def _match_sdks(
        self,
        components: list[ComponentHit],
        native_libs: list[NativeLibHit],
        dex_matches: dict[str, set[str]],
    ) -> tuple[list[SdkHit], bool, str]:
        matched: dict[str, dict[str, Any]] = {}

        def add(cat_id: str, pat: str, channel: str) -> None:
            slot = matched.setdefault(cat_id, {"patterns": [], "channels": set()})
            if pat not in slot["patterns"]:
                slot["patterns"].append(pat)
            slot["channels"].add(channel)

        cats = self.mappings.sdk_categories
        # 1) manifest 组件名 + meta-data key
        comp_texts: list[str] = []
        for c in components:
            comp_texts.append(c.name.lower())
            comp_texts.extend(k.lower() for k in c.meta_data_keys)
        for cat in cats.values():
            for pat in cat.patterns:
                lp = pat.lower()
                if any(lp in t for t in comp_texts):
                    add(cat.id, pat, "manifest_components")
        # 2) native 库文件名
        for lib in native_libs:
            low = lib.name.lower()
            for cat in cats.values():
                for pat in cat.patterns:
                    if pat.lower() in low:
                        add(cat.id, pat, "native_libs")
        # 3) dex 字符串
        for cat_id, pats in dex_matches.items():
            cat = cats.get(cat_id)
            if cat is None:
                continue
            for pat in cat.patterns:
                if pat.lower() in pats:
                    add(cat_id, pat, "dex_strings")

        order = ["manifest_components", "native_libs", "dex_strings"]
        out: list[SdkHit] = []
        hardening_note = ""
        for cat in cats.values():
            slot = matched.get(cat.id)
            if not slot:
                continue
            channels = [c for c in order if c in slot["channels"]]
            hit_count = len(channels)
            confidence = self.mappings.confidence_by_hits.get(hit_count, "medium")
            out.append(
                SdkHit(
                    category_id=cat.id, category_name=cat.label,
                    matched_patterns=list(slot["patterns"]), channels=channels,
                    hit_count=hit_count, confidence=confidence,
                    subjects=list(cat.subjects), declares_obligation=cat.declares_obligation,
                )
            )
            if cat.id == "hardening":
                hardening_note = "命中 " + "、".join(slot["patterns"])
        sdk_partial = bool(hardening_note)
        return out, sdk_partial, hardening_note

    # ────────────────────────── 政策定位 ──────────────────────────
    def _locate_policy(
        self,
        zf: zipfile.ZipFile,
        infos: list[zipfile.ZipInfo],
        manifest_strings: list[str],
        warnings: list[str],
        budget: _ReadBudget,
    ) -> tuple[PolicyText, list[dict], bool]:
        candidates: list[dict] = []
        texts: list[_TextCandidate] = []
        urls: list[str] = []
        partial = False
        for s in manifest_strings:
            for u in _extract_policy_urls(s):
                if u not in urls:
                    urls.append(u)

        def record_urls(text: str) -> None:
            for u in _extract_policy_urls(text):
                if u not in urls:
                    urls.append(u)

        image_path = ""
        # assets/**
        for info in infos:
            name = info.filename
            if not name.startswith("assets/") or name.endswith("/"):
                continue
            if info.flag_bits & 0x1:
                continue  # 加密条目，已在调用方写警告
            base = name.rsplit("/", 1)[-1]
            ext = "." + base.rsplit(".", 1)[-1].lower() if "." in base else ""
            if not POLICY_NAME_RE.search(base):
                # 普通文本类 assets：只用于 URL 线索（不当作政策正文）
                if ext in (".txt", ".json", ".xml", ".md", "") and info.file_size <= 2 * 1024 * 1024:
                    try:
                        raw = self._budgeted_read(zf, info, budget, warnings)
                    except Exception:  # noqa: BLE001
                        raw = b""
                    if raw is None:
                        partial = True
                    elif raw:
                        decoded, _enc = _decode_bytes(raw)
                        record_urls(decoded)
                # 普通 html：URL 线索 + inline_html 候选
                if ext in (".html", ".htm") and info.file_size <= MAX_ASSET_FILE_BYTES:
                    try:
                        raw = self._budgeted_read(zf, info, budget, warnings)
                    except Exception as exc:  # noqa: BLE001
                        warnings.append(f"assets 文件读取跳过：{name}（{exc}）")
                        continue
                    if raw is None:
                        partial = True
                        continue
                    decoded, enc = _decode_bytes(raw)
                    norm = normalize_text(decoded, is_html=True)
                    record_urls(norm)
                    if len(norm) >= POLICY_MIN_CHARS and any(w in norm for w in TITLE_WORDS) and any(w in norm for w in COLLECT_WORDS):
                        candidates.append({
                            "source": "inline_html", "raw_path": name, "score": 0.7,
                            "snippet": norm[:60],
                        })
                        texts.append(_TextCandidate("inline_html", name, 0.7, norm, enc, False))
                continue
            if ext in IMAGE_EXTS:
                candidates.append({"source": "assets", "raw_path": name, "score": 0.95, "snippet": "图片文件，无文字层"})
                if not image_path:
                    image_path = name
                continue
            if info.file_size > MAX_ASSET_FILE_BYTES:
                warnings.append(f"assets 大文件跳过：{name}（{info.file_size} 字节 > 5 MB）")
                continue
            try:
                raw = self._budgeted_read(zf, info, budget, warnings)
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"assets 文件读取跳过：{name}（{exc}）")
                continue
            if raw is None:
                partial = True
                continue
            decoded, enc = _decode_bytes(raw)
            norm = normalize_text(decoded, is_html=_looks_like_html(name, decoded))
            record_urls(norm)
            if not norm:
                continue
            truncated = False
            if len(norm) > MAX_POLICY_CHARS:
                norm = norm[:MAX_POLICY_CHARS]
                truncated = True
                warnings.append(f"政策文件超过 200 KB，已截断：{name}")
            candidates.append({"source": "assets", "raw_path": name, "score": 0.95, "snippet": norm[:60]})
            texts.append(_TextCandidate("assets", name, 0.95, norm, enc, truncated))

        # res/raw/**
        for info in infos:
            name = info.filename
            if not name.startswith("res/raw/") or name.endswith("/"):
                continue
            base = name.rsplit("/", 1)[-1]
            ext = "." + base.rsplit(".", 1)[-1].lower() if "." in base else ""
            if not POLICY_NAME_RE.search(base) or ext in IMAGE_EXTS:
                continue
            if info.file_size > MAX_ASSET_FILE_BYTES:
                warnings.append(f"res/raw 大文件跳过：{name}（{info.file_size} 字节 > 5 MB）")
                continue
            try:
                raw = self._budgeted_read(zf, info, budget, warnings)
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"res/raw 文件读取跳过：{name}（{exc}）")
                continue
            if raw is None:
                partial = True
                continue
            decoded, enc = _decode_bytes(raw)
            norm = normalize_text(decoded, is_html=_looks_like_html(name, decoded))
            record_urls(norm)
            if not norm:
                continue
            truncated = len(norm) > MAX_POLICY_CHARS
            if truncated:
                norm = norm[:MAX_POLICY_CHARS]
                warnings.append(f"政策文件超过 200 KB，已截断：{name}")
            candidates.append({"source": "res_raw", "raw_path": name, "score": 0.9, "snippet": norm[:60]})
            texts.append(_TextCandidate("res_raw", name, 0.9, norm, enc, truncated))

        # strings.xml（明文资源；仅 res/values*/strings.xml）
        for info in infos:
            name = info.filename
            if not re.fullmatch(r"res/values[^/]*/strings\.xml", name):
                continue
            if info.flag_bits & 0x1:
                warnings.append(f"文本资源已加密，跳过：{name}")
                partial = True
                continue
            if info.file_size > self.max_text_entry_bytes:
                warnings.append(
                    f"文本资源超过单文件上限 {_fmt_limit(self.max_text_entry_bytes)}，跳过：{name}（{info.file_size} 字节）"
                )
                partial = True
                continue
            try:
                raw = self._budgeted_read(zf, info, budget, warnings)
            except Exception:  # noqa: BLE001
                continue
            if raw is None:
                partial = True
                continue
            decoded, enc = _decode_bytes(raw)
            for key, value in re.findall(r"<string[^>]*name=\"([^\"]*)\"[^>]*>(.*?)</string>", decoded, flags=re.S):
                if not (("privacy" in key.lower()) or ("隐私" in key)):
                    continue
                cleaned = normalize_text(_unescape(value), is_html=("<" in value))
                if not cleaned:
                    continue
                record_urls(cleaned)
                candidates.append({"source": "string_resource", "raw_path": name, "score": 0.8, "snippet": cleaned[:60]})
                texts.append(_TextCandidate("string_resource", name, 0.8, cleaned, enc, False))

        best: _TextCandidate | None = None
        long_enough = [t for t in texts if len(t.text) >= POLICY_MIN_CHARS]
        pool = long_enough or texts
        if pool:
            # 分数高者优先；同分取更长文本
            best = sorted(pool, key=lambda t: (t.score, len(t.text)), reverse=True)[0]

        if best is None:
            for u in urls:
                candidates.append({"source": "remote_url_hint", "raw_path": "", "score": 0.4, "snippet": u})

        if best is not None:
            policy = PolicyText(
                found=True,
                source=best.source,
                raw_path=best.raw_path,
                text=best.text,
                char_count=len(best.text),
                encoding=best.encoding,
                is_simple_chinese=is_simple_chinese(best.text),
                chunkable=len(best.text) >= POLICY_MIN_CHARS and _garbled_ratio(best.text) < 0.05,
                image_only=False,
                url_hints=urls,
                truncated=best.truncated,
            )
        elif image_path:
            policy = PolicyText(
                found=True, source="assets", raw_path=image_path, text="", char_count=0,
                encoding="unknown", is_simple_chinese=True, chunkable=False,
                image_only=True, url_hints=urls, truncated=False,
            )
        else:
            policy = PolicyText(
                found=False,
                source="remote_url_hint" if urls else "absent",
                raw_path="", text="", char_count=0, encoding="utf-8",
                is_simple_chinese=True, chunkable=False, image_only=False,
                url_hints=urls, truncated=False,
            )
        return policy, candidates, partial
