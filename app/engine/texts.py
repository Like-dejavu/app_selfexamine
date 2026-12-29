"""规则引擎用到的文本度量：分句、超长句、关键词胁迫式表述、条款藏匿位置、5-01 要件命中。"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.mapping import Mappings

# 判定表 §2.3 分支 1：胁迫式同意固定短语
COERCIVE_PHRASES = ("视为同意", "继续使用即表示同意", "不同意则无法使用", "视为已阅读并同意")

# 判定表 §2.5：否认共享的固定表述
DENIAL_PHRASES = ("不会向第三方共享", "不对外提供", "不会向任何第三方共享", "不会与第三方共享")

# 判定表 §2.5：把共享清单指向外部
CHECKLIST_PHRASES = ("详见《第三方共享清单》", "详见《第三方共享清单", "详见第三方共享清单")

LONG_SENTENCE_THRESHOLD = 60
BURIED_TITLE_PATTERN = re.compile(r"^(其他|附则|补充说明)$")
PI_KEYWORDS = ("收集", "使用", "共享", "权限", "个人信息")
PI_SECTION_KEYWORDS = ("共享", "第三方", "权限")
BURIED_RATIO = 0.05

_SENTENCE_SPLIT = re.compile(r"[。！？!?；;\n]+")
_HEADING_PREFIX = re.compile(
    r"^(?:第[一二三四五六七八九十百零〇\d]+[章节部分条]|"
    r"[一二三四五六七八九十]+[、.．]|"
    r"\d+[、.．)）]|"
    r"[（(][一二三四五六七八九十\d]+[)）]|"
    r"附[则录]|[一二三四五六七八九十]+、\s*)?"
)


def split_sentences(text: str) -> list[str]:
    """按句读与换行切句；保留句子的实际字符（去首尾空白），长度按字符数计。"""
    return [s.strip() for s in _SENTENCE_SPLIT.split(text) if s.strip()]


def carries_pi_content(sentence: str, mappings: Mappings) -> bool:
    if any(k in sentence for k in PI_KEYWORDS):
        return True
    return any(
        any(label and label in sentence for label in labels)
        for labels in mappings.subject_labels.values()
    )


def long_pi_sentences(text: str, mappings: Mappings) -> list[str]:
    """判定表 §2.3 分支 2：len(s) >= 60 且 carries_pi_content(s)。"""
    return [
        s for s in split_sentences(text)
        if len(s) >= LONG_SENTENCE_THRESHOLD and carries_pi_content(s, mappings)
    ]


def find_coercive(text: str) -> str | None:
    """返回命中的第一个胁迫式短语。"""
    for phrase in COERCIVE_PHRASES:
        if phrase in text:
            return phrase
    return None


def sentence_containing(text: str, phrase: str, limit: int = 80) -> str:
    for s in split_sentences(text):
        if phrase in s:
            return s[:limit]
    return phrase


@dataclass(frozen=True)
class Section:
    title: str
    body: str


def split_sections(text: str) -> list[Section]:
    """按"短标题行"把政策切成章节。标题行：长度 <= 20、以编号/章节词开头且不含句读。"""
    sections: list[Section] = []
    title = ""
    buf: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if 0 < len(line) <= 20 and not re.search(r"[。；;，,：:]", line):
            stripped = _HEADING_PREFIX.sub("", line).strip()
            if BURIED_TITLE_PATTERN.match(stripped):
                if buf or title:
                    sections.append(Section(title, "\n".join(buf)))
                title = stripped
                buf = []
                continue
        buf.append(raw_line)
    if buf or title:
        sections.append(Section(title, "\n".join(buf)))
    return sections


def find_buried_clause(text: str) -> tuple[bool, str, str]:
    """判定表 §2.3 分支 3。

    关键条款（共享/第三方/权限）**仅**出现在章节"其他|附则|补充说明"，
    且该节字数 < 全文 5%。返回 (命中?, 章节名, 命中的关键词)。
    """
    if not text:
        return False, "", ""
    sections = split_sections(text)
    buried_hits: list[tuple[str, str]] = []
    for sec in sections:
        if not sec.title:
            continue
        for kw in PI_SECTION_KEYWORDS:
            if kw in sec.body:
                buried_hits.append((sec.title, kw))
                break
    if not buried_hits:
        return False, "", ""
    # 关键词只出现在这些章节里：埋藏章节之外的正文不得再出现任一关键词
    other_text = "".join(sec.body for sec in sections if not sec.title)
    for kw in PI_SECTION_KEYWORDS:
        if kw in other_text:
            return False, "", ""
    body_len = sum(len(s.body) for s in sections if s.title)
    buried_bodies = [sec.body for sec in sections if sec.title]
    buried_len = sum(len(b) for b in buried_bodies)
    total = len(text)
    if total and buried_len < BURIED_RATIO * total:
        title, kw = buried_hits[0]
        return True, title, kw
    return False, "", ""


@dataclass(frozen=True)
class RequirementMatch:
    hit_ids: frozenset[str]
    denial_present: bool


def match_sharing_requirements(text: str, requirements: list, *, include_anonymization: bool = False) -> RequirementMatch:
    """判定表 §2.5 要件命中集 R。

    否认表述里的"共享"不算作"共享章节"命中：先在文本副本中抹掉否认短语，再做关键词匹配。
    """
    scrubbed = text
    denial_present = False
    for phrase in DENIAL_PHRASES:
        if phrase in scrubbed:
            denial_present = True
            scrubbed = scrubbed.replace(phrase, "")
    hit_ids = set()
    for req in requirements:
        if req.id == "anonymization" and not include_anonymization:
            continue
        if any(kw in scrubbed for kw in req.keywords):
            hit_ids.add(req.id)
    return RequirementMatch(hit_ids=frozenset(hit_ids), denial_present=denial_present)

