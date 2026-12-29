"""Android 二进制 XML（AXML）解析：纯标准库实现，不依赖 androguard/JVM。

只覆盖解析 AndroidManifest.xml 所需的事件：字符串池、资源映射（跳过）、
开始/结束命名空间、开始/结束元素与带类型的属性。
格式参考 AOSP `ResourceTypes.h`。
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_RESOURCE_MAP_TYPE = 0x0180

UTF8_FLAG = 0x00000100

TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12


class AxmlError(ValueError):
    """二进制 XML 结构非法。"""


@dataclass
class Element:
    name: str
    attrs: dict[str, Any] = field(default_factory=dict)
    children: list["Element"] = field(default_factory=list)

    def find_all(self, name: str) -> list["Element"]:
        return [c for c in self.children if c.name == name]

    def find(self, name: str) -> "Element | None":
        for c in self.children:
            if c.name == name:
                return c
        return None

    def attr(self, name: str, default: Any = None) -> Any:
        return self.attrs.get(name, default)

    def iter_descendants(self):
        for c in self.children:
            yield c
            yield from c.iter_descendants()


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _i32(data: bytes, off: int) -> int:
    return struct.unpack_from("<i", data, off)[0]


def _decode_utf8_length(data: bytes, pos: int) -> tuple[int, int]:
    """UTF-8 字符串的长度前缀：1 或 2 字节（高位 0x80 表示两字节）。"""
    b0 = data[pos]
    if b0 & 0x80:
        return ((b0 & 0x7F) << 8) | data[pos + 1], pos + 2
    return b0, pos + 1


def _decode_utf16_length(data: bytes, pos: int) -> tuple[int, int]:
    v = _u16(data, pos)
    if v & 0x8000:
        return ((v & 0x7FFF) << 16) | _u16(data, pos + 2), pos + 4
    return v, pos + 2


def parse_string_pool(data: bytes, chunk: int) -> list[str]:
    if chunk + 28 > len(data):
        raise AxmlError("string pool header out of range")
    header_size = _u16(data, chunk + 2)
    chunk_size = _u32(data, chunk + 4)
    string_count = _u32(data, chunk + 8)
    flags = _u32(data, chunk + 16)
    strings_start = _u32(data, chunk + 20)
    if chunk + chunk_size > len(data):
        raise AxmlError("string pool chunk exceeds file")
    if chunk + header_size + string_count * 4 > len(data):
        raise AxmlError("string pool offsets out of range")
    is_utf8 = bool(flags & UTF8_FLAG)
    offsets = [_u32(data, chunk + header_size + i * 4) for i in range(string_count)]
    base = chunk + strings_start
    out: list[str] = []
    for rel in offsets:
        pos = base + rel
        try:
            if is_utf8:
                _, pos = _decode_utf8_length(data, pos)
                byte_len, pos = _decode_utf8_length(data, pos)
                raw = data[pos : pos + byte_len]
                out.append(raw.decode("utf-8", errors="replace"))
            else:
                char_len, pos = _decode_utf16_length(data, pos)
                raw = data[pos : pos + char_len * 2]
                out.append(raw.decode("utf-16-le", errors="replace"))
        except (IndexError, struct.error):
            out.append("")
    return out


def _attr_value(strings: list[str], raw_idx: int, data_type: int, value: int) -> Any:
    if data_type == TYPE_STRING:
        if 0 <= value < len(strings):
            return strings[value]
        return ""
    if data_type in (TYPE_INT_DEC, TYPE_INT_HEX):
        return value - (1 << 32) if value & 0x80000000 else value
    if data_type == TYPE_INT_BOOLEAN:
        return value != 0
    if data_type == TYPE_REFERENCE:
        return f"@0x{value:08x}"
    if data_type == TYPE_ATTRIBUTE:
        return f"?0x{value:08x}"
    if data_type == TYPE_FLOAT:
        return struct.unpack("<f", struct.pack("<I", value & 0xFFFFFFFF))[0]
    if raw_idx != 0xFFFFFFFF and raw_idx < len(strings):
        return strings[raw_idx]
    return ""


def parse_axml(data: bytes) -> Element:
    """解析二进制 AndroidManifest.xml，返回根元素（通常是 <manifest>）。"""
    if len(data) < 8:
        raise AxmlError("axml too short")
    root_type = _u16(data, 0)
    root_header = _u16(data, 2)
    root_size = _u32(data, 4)
    if root_type != RES_XML_TYPE:
        # 允许纯文本 XML？这里不做，交由调用方判定
        raise AxmlError(f"not binary xml: type=0x{root_type:04x}")
    end = min(len(data), root_size) if root_size else len(data)
    if root_header < 8 or root_header > end:
        raise AxmlError("bad xml header size")
    strings: list[str] = []
    pos = root_header
    stack: list[Element] = []
    root: Element | None = None
    while pos + 8 <= end:
        ctype = _u16(data, pos)
        hdr = _u16(data, pos + 2)
        size = _u32(data, pos + 4)
        if size < 8 or pos + size > end:
            raise AxmlError(f"bad chunk at 0x{pos:x}: type=0x{ctype:04x} size={size}")
        if ctype == RES_STRING_POOL_TYPE:
            strings = parse_string_pool(data, pos)
        elif ctype == RES_XML_START_ELEMENT_TYPE:
            if pos + 36 > len(data):
                raise AxmlError("start element truncated")
            ns_idx = _u32(data, pos + 16)
            name_idx = _u32(data, pos + 20)
            attr_start = _u16(data, pos + 24)
            attr_size = _u16(data, pos + 26)
            attr_count = _u16(data, pos + 28)
            name = strings[name_idx] if name_idx < len(strings) else ""
            attrs: dict[str, Any] = {}
            abase = pos + 16 + attr_start
            if attr_size < 20:
                attr_size = 20
            for i in range(attr_count):
                aoff = abase + i * attr_size
                if aoff + 20 > len(data):
                    break
                aname_idx = _u32(data, aoff + 4)
                raw_idx = _u32(data, aoff + 8)
                data_type = data[aoff + 15]
                value = _u32(data, aoff + 16)
                if aname_idx >= len(strings):
                    continue
                aname = strings[aname_idx]
                attrs[aname] = _attr_value(strings, raw_idx, data_type, value)
            el = Element(name=name, attrs=attrs)
            if stack:
                stack[-1].children.append(el)
            else:
                root = el
            stack.append(el)
        elif ctype == RES_XML_END_ELEMENT_TYPE:
            if stack:
                stack.pop()
        pos += size
    if root is None:
        raise AxmlError("no root element")
    return root
