"""测试用的最小 APK 构造器：编码二进制 AXML、最小 DEX 与 zip 容器。"""

from __future__ import annotations

import io
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Node:
    tag: str
    attrs: dict[str, Any] = field(default_factory=dict)
    children: list["Node"] = field(default_factory=list)


def E(tag: str, attrs: dict[str, Any] | None = None, *children: "Node") -> Node:
    return Node(tag=tag, attrs=dict(attrs or {}), children=list(children))


# ─────────────────────────── 字符串池 ───────────────────────────
def _len8(n: int) -> bytes:
    if n > 0x7F:
        return bytes([0x80 | ((n >> 8) & 0x7F), n & 0xFF])
    return bytes([n])


def _pool_chunk(strings: list[str]) -> tuple[bytes, dict[str, int]]:
    offsets: list[int] = []
    data = bytearray()
    index: dict[str, int] = {}
    for i, s in enumerate(strings):
        index[s] = i
        offsets.append(len(data))
        raw = s.encode("utf-8")
        data += _len8(len(s)) + _len8(len(raw)) + raw + b"\x00"
    while len(data) % 4:
        data += b"\x00"
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    chunk_size = strings_start + len(data)
    header = struct.pack(
        "<HHIIIIII", 0x0001, header_size, chunk_size, len(strings), 0, 0x100, strings_start, 0
    )
    body = b"".join(struct.pack("<I", o) for o in offsets) + bytes(data)
    return header + body, index


# ─────────────────────────── 元素事件 ───────────────────────────
def _attr_type(value: Any) -> tuple[int, int]:
    if isinstance(value, bool):
        return 0x12, 1 if value else 0
    if isinstance(value, int):
        return 0x10, value & 0xFFFFFFFF
    return 0x03, 0  # 字符串：data 在下面按索引填


def encode_axml(root: Node) -> bytes:
    # 收集字符串：先把所有 tag/属性名/字符串值放进去，保证索引稳定
    strings: list[str] = []
    sidx: dict[str, int] = {}

    def intern(s: str) -> int:
        if s not in sidx:
            sidx[s] = len(strings)
            strings.append(s)
        return sidx[s]

    events: list[tuple[str, Node]] = []

    def walk(n: Node) -> None:
        intern(n.tag)
        for k, v in n.attrs.items():
            intern(k)
            if isinstance(v, str):
                intern(v)
        events.append(("start", n))
        for c in n.children:
            walk(c)
        events.append(("end", n))

    walk(root)
    pool, index = _pool_chunk(strings)
    chunks = bytearray(pool)

    def u32(x: int) -> bytes:
        return struct.pack("<I", x & 0xFFFFFFFF)

    for kind, n in events:
        if kind == "start":
            attrs = list(n.attrs.items())
            header_size = 36
            total = header_size + 20 * len(attrs)
            out = bytearray()
            out += struct.pack("<HHII", 0x0102, header_size, total, 0)  # lineNumber=0, comment=-1? ok
            out[12:16] = u32(0xFFFFFFFF)  # comment
            out += u32(0xFFFFFFFF)  # ns
            out += u32(index[n.tag])  # name
            out += struct.pack("<HHHHHH", 20, 20, len(attrs), 0, 0, 0)
            for k, v in attrs:
                t, data = _attr_type(v)
                name_i = index[k]
                if t == 0x03:
                    raw_i = index[v]
                    data = index[v]
                else:
                    raw_i = 0xFFFFFFFF
                out += u32(0xFFFFFFFF) + u32(name_i) + u32(raw_i) + struct.pack("<HBBI", 8, 0, t, data)
            chunks += out
        else:
            out = struct.pack("<HHII", 0x0103, 24, 24, 0) + u32(0xFFFFFFFF) + u32(0xFFFFFFFF) + u32(index[n.tag])
            chunks += out

    total = 8 + len(chunks)
    return struct.pack("<HHI", 0x0003, 8, total) + bytes(chunks)


# ─────────────────────────── 最小 DEX ───────────────────────────
def _uleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def build_dex(strings: list[str]) -> bytes:
    header_size = 0x70
    ids_off = header_size
    data_start = ids_off + 4 * len(strings)
    data_start += (-data_start) % 4
    offsets: list[int] = []
    blob = bytearray()
    for s in strings:
        if len(blob) % 4:
            blob += b"\x00" * (4 - len(blob) % 4)
        offsets.append(data_start + len(blob))
        utf16_len = len(s.encode("utf-16-le")) // 2
        blob += _uleb128(utf16_len) + s.encode("utf-8") + b"\x00"
    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 0x38, len(strings))
    struct.pack_into("<I", header, 0x3C, ids_off)
    table = b"".join(struct.pack("<I", o) for o in offsets)
    pad = b"\x00" * (data_start - ids_off - len(table))
    return bytes(header) + table + pad + bytes(blob)


# ─────────────────────────── 示例内容 ───────────────────────────
SIMPLE_POLICY = (
    "本隐私政策说明我们如何收集、使用、存储和保护您的个人信息。"
    "当您使用本服务时，我们会收集您的设备型号、操作系统版本和日志信息，用于保障服务的安全稳定运行。"
    "我们仅在实现本政策所述目的所必需的期限内保留您的个人信息，超出期限后将删除或匿名化处理。"
    "未经您的同意，我们不会向第三方共享您的个人信息，法律法规另有规定的除外。"
    "您可以通过本政策列明的方式查询、更正或删除您的个人信息，也可以撤回已作出的授权同意。"
    "本政策自发布之日起生效，如有更新我们将以弹窗或公告等方式通知您。"
)

TRAD_POLICY = (
    "我們重視您的隱私。本隱私政策說明我們如何收集、使用、儲存及保護您的個人資料。"
    "當您使用本服務時，我們可能會收集您的裝置資訊與網路連線資料，用於提供、維護及改善服務。"
    "我們會採取合理的技術與管理措施保護您的個人資料安全，並依相關規定處理您的權益請求。"
    "我們僅在實現本政策所述目的所必需的期限內保留您的個人資料，超出期限後將刪除或匿名化處理。"
    "您可以透過本政策列明的方式查詢、更正或刪除您的個人資料，也可以撤回已作出的授權同意。"
    "未經您的同意，我們不會向第三方分享您的個人資料。本政策自發佈之日起生效。"
)


def baseline_manifest() -> Node:
    return E(
        "manifest",
        {"package": "com.demo.app", "versionCode": 142, "versionName": "1.4.2"},
        E("uses-sdk", {"minSdkVersion": 24, "targetSdkVersion": 34}),
        E("uses-permission", {"name": "android.permission.READ_CONTACTS"}),
        E("uses-permission", {"name": "android.permission.ACCESS_FINE_LOCATION"}),
        E(
            "application",
            {"label": "Demo"},
            E("activity", {"name": ".MainActivity", "exported": True}, E("intent-filter"), E("meta-data", {"name": "demo.KEY"})),
            E("service", {"name": "com.igexin.sdk.PushService", "exported": False}, E("meta-data", {"name": "XG_V2_ACCESS_ID"})),
        ),
    )


def build_apk(
    path: str | Path,
    manifest: Node | bytes | None = None,
    entries: dict[str, bytes] | None = None,
) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if manifest is None:
        manifest = baseline_manifest()
    raw_manifest = manifest if isinstance(manifest, bytes) else encode_axml(manifest)
    with zipfile.ZipFile(p, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", raw_manifest)
        for name, data in (entries or {}).items():
            zf.writestr(name, data)
    return p
