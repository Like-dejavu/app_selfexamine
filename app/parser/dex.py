"""DEX 字符串池读取：纯标准库实现（只读 string_ids，不做反编译/执行）。"""

from __future__ import annotations

import struct
from typing import Iterator


class DexError(ValueError):
    """DEX 结构损坏。"""


_HEADER_SIZE = 0x70
_STRING_ID_ITEM_SIZE = 4


def iter_dex_strings(data: bytes) -> Iterator[str]:
    """逐个产出 DEX string_ids 中的 MUTF-8 字符串（不缓存全部，流式扫描）。"""
    if len(data) < _HEADER_SIZE or data[:4] != b"dex\n":
        raise DexError("bad dex magic")
    if data[4:7] not in (b"035", b"037", b"038", b"039", b"040", b"041"):
        # 新版本仍兼容同一 string_id 结构，仅宽度不同
        pass
    (string_ids_size,) = struct.unpack_from("<I", data, 0x38)
    (string_ids_off,) = struct.unpack_from("<I", data, 0x3C)
    if string_ids_size == 0:
        return
    if string_ids_off + string_ids_size * _STRING_ID_ITEM_SIZE > len(data):
        raise DexError("string_ids out of range")
    n = len(data)
    for i in range(string_ids_size):
        (data_off,) = struct.unpack_from("<I", data, string_ids_off + i * 4)
        if data_off <= 0 or data_off >= n:
            continue
        pos = data_off
        # uleb128 utf16_size
        shift = 0
        while pos < n:
            b = data[pos]
            pos += 1
            if not (b & 0x80):
                break
            shift += 7
            if shift > 35:
                break
        end = data.find(b"\x00", pos)
        if end < 0:
            end = n
        raw = data[pos:end]
        if not raw:
            yield ""
            continue
        try:
            yield raw.decode("utf-8")
        except UnicodeDecodeError:
            # MUTF-8：C0 80 表示 NUL，代理对是 CESU-8；用 replace 兜底
            yield raw.replace(b"\xc0\x80", b"\x00").decode("utf-8", errors="replace")
