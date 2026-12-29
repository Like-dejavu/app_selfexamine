"""M2 PolicyChunker + 条款相关性检索。

分块规则（抽取契约 §二）：按标题层级切分，单块 800—2000 字，块间保留 1 句重叠；
`char_offset` 是块内首字在完整政策文本中的偏移，用于回算全局字符区间。
检索阶段只按条款关键词打分取 Top-K，不调用模型，也不改写原文。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

MIN_CHARS = 800
MAX_CHARS = 2000
DEFAULT_TOP_K = 3

EXTRACT_CLAUSES = (
    "1-01", "2-01", "2-04", "3-09", "5-01",
    "1-03", "1-04", "3-04", "3-06", "3-08", "4-01", "6-01",
)

# 每条款用于片段检索的线索词（只是检索排序，不参与任何判定）。
CLAUSE_KEYWORDS: dict[str, tuple[str, ...]] = {
    "1-01": ("隐私政策", "收集", "使用", "个人信息", "处理规则", "本政策"),
    "1-03": ("收集", "使用", "目的", "方式", "范围", "信息类型"),
    "1-04": ("隐私政策", "阅读", "查看", "清晰", "易懂", "链接", "第三方共享清单", "详见"),
    "2-01": ("收集", "通讯录", "位置", "设备", "信息", "权限", "获取", "相册", "麦克风", "SDK"),
    "2-04": ("同意", "视为同意", "继续使用", "即表示", "不同意", "其他", "附则"),
    "3-04": ("删除", "更正", "更正您的", "修改", "联系我们", "客服", "申诉", "注销"),
    "3-06": ("注销", "账号", "账户", "注册", "删除账号", "注销账号"),
    "3-08": ("投诉", "举报", "反馈", "客服", "邮箱", "电话", "联系我们", "受理", "工作日"),
    "3-09": ("同意", "授权", "允许", "征得", "您可", "拒绝", "关闭授权", "弹窗"),
    "4-01": ("功能", "用于", "使用", "用途", "为了", "提供服务", "设备", "位置", "通讯录"),
    "5-01": ("第三方", "共享", "转让", "公开披露", "委托", "SDK", "合作方", "合作伙伴", "披露"),
    "6-01": ("查阅", "复制", "副本", "转移", "可携带", "迁移", "更正", "删除", "权利", "联系"),
}

_HEADING_LINE = re.compile(
    r"^\s{0,6}(?:"
    r"第[一二三四五六七八九十百零〇\d]+[章节条部分]"
    r"|[一二三四五六七八九十]+、"
    r"|\d{1,2}(?:\.\d{1,2})*[、.．]"
    r"|[（(][一二三四五六七八九十\d]+[）)]"
    r")\s*[^\n。；;]{0,40}$"
)
_SENTENCE_END = re.compile(r"[。！？；!?;\n]")


@dataclass(frozen=True)
class Chunk:
    chunk_id: str
    section: str
    text: str
    char_offset: int
    char_end: int = 0

    def __post_init__(self) -> None:
        if not self.char_end:
            object.__setattr__(self, "char_end", self.char_offset + len(self.text))


@dataclass
class ChunkingResult:
    chunks: list[Chunk] = field(default_factory=list)
    by_clause: dict[str, list[Chunk]] = field(default_factory=dict)
    chunks_by_clause: dict[str, int] = field(default_factory=dict)


class PolicyChunker:
    """按标题 + 句界把政策文本切成可定位的 800—2000 字片段。"""

    def __init__(self, *, min_chars: int = MIN_CHARS, max_chars: int = MAX_CHARS):
        self.min_chars = min_chars
        self.max_chars = max_chars

    # ---------------------------------------------------------------- public
    def chunk(self, policy_text: str) -> list[Chunk]:
        text = policy_text or ""
        if not text.strip():
            return []
        spans = self._sections(text)
        merged = self._merge(spans)
        chunks: list[Chunk] = []
        for start, end, title in merged:
            for s, e, t in self._split_long(text, start, end, title):
                s, e = self._trim(text, s, e)
                if e - s <= 0:
                    continue
                chunks.append(Chunk(
                    chunk_id=f"c{len(chunks) + 1:03d}", section=t[:80],
                    text=text[s:e], char_offset=s, char_end=e,
                ))
        return chunks

    def retrieve(self, chunks: list[Chunk], clause_id: str, top_k: int = DEFAULT_TOP_K) -> list[Chunk]:
        if not chunks:
            return []
        kws = CLAUSE_KEYWORDS.get(clause_id, ())
        scored: list[tuple[int, int, Chunk]] = []
        for idx, ch in enumerate(chunks):
            hay = (ch.section + "\n") * 2 + ch.text
            score = sum(hay.count(kw) for kw in kws)
            scored.append((score, idx, ch))
        scored.sort(key=lambda x: (-x[0], x[1]))
        picked = scored[: max(1, top_k)]
        picked.sort(key=lambda x: x[1])
        return [ch for _, _, ch in picked]

    def plan(self, policy_text: str, *, top_k: int = DEFAULT_TOP_K) -> ChunkingResult:
        chunks = self.chunk(policy_text)
        by_clause: dict[str, list[Chunk]] = {}
        counts: dict[str, int] = {}
        for clause_id in EXTRACT_CLAUSES:
            got = self.retrieve(chunks, clause_id, top_k=top_k)
            by_clause[clause_id] = got
            counts[clause_id] = len(got)
        return ChunkingResult(chunks=chunks, by_clause=by_clause, chunks_by_clause=counts)

    # --------------------------------------------------------------- internal
    def _sections(self, text: str) -> list[tuple[int, int, str]]:
        starts: list[tuple[int, str]] = []
        pos = 0
        for line in text.splitlines(keepends=True):
            stripped = line.strip()
            if stripped and len(stripped) <= 60 and _HEADING_LINE.match(stripped):
                starts.append((pos, stripped))
            pos += len(line)
        if not starts:
            return [(0, len(text), "隐私政策")]
        spans: list[tuple[int, int, str]] = []
        if starts[0][0] > 0 and text[: starts[0][0]].strip():
            spans.append((0, starts[0][0], "隐私政策"))
        for i, (s, title) in enumerate(starts):
            e = starts[i + 1][0] if i + 1 < len(starts) else len(text)
            spans.append((s, e, title))
        return spans

    def _merge(self, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
        if not spans:
            return []
        merged: list[tuple[int, int, str]] = []
        cur_s, cur_e, cur_t = spans[0]
        for s, e, t in spans[1:]:
            if (cur_e - cur_s) < self.min_chars and (e - cur_s) <= self.max_chars:
                cur_e = e
            else:
                merged.append((cur_s, cur_e, cur_t))
                cur_s, cur_e, cur_t = s, e, t
        merged.append((cur_s, cur_e, cur_t))
        return merged

    def _split_long(self, text: str, start: int, end: int, title: str) -> list[tuple[int, int, str]]:
        if end - start <= self.max_chars:
            return [(start, end, title)]
        # 句界：在 [start,end) 内每句的结束位置
        bounds = [start]
        for m in _SENTENCE_END.finditer(text, start, end):
            bounds.append(m.end())
        if bounds[-1] < end:
            bounds.append(end)
        sentences = [(bounds[i], bounds[i + 1]) for i in range(len(bounds) - 1)
                     if bounds[i + 1] > bounds[i]]
        out: list[tuple[int, int, str]] = []
        i = 0
        while i < len(sentences):
            j = i
            seg_end = sentences[i][1]
            if sentences[i][1] - sentences[i][0] > self.max_chars:
                # 超长“句”：硬切片
                s = sentences[i][0]
                while s < sentences[i][1]:
                    e = min(s + self.max_chars, sentences[i][1])
                    out.append((s, e, title))
                    s = e
                i += 1
                continue
            while j + 1 < len(sentences) and sentences[j + 1][1] - sentences[i][0] <= self.max_chars:
                j += 1
                seg_end = sentences[j][1]
            out.append((sentences[i][0], seg_end, title))
            if j + 1 >= len(sentences):
                break
            # 下一块与当前块重叠 1 句（若重叠后仍不超过上限）
            next_i = j if (sentences[j][1] - sentences[j][0] + (sentences[j + 1][1] - sentences[j + 1][0])) <= self.max_chars else j + 1
            if next_i == j and j < i:
                next_i = j + 1
            if next_i <= i:
                next_i = i + 1
            i = next_i if next_i > i else i + 1
        return out or [(start, end, title)]

    @staticmethod
    def _trim(text: str, s: int, e: int) -> tuple[int, int]:
        while s < e and text[s].isspace():
            s += 1
        while e > s and text[e - 1].isspace():
            e -= 1
        return s, e
