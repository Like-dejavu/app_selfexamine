"""M6 ReportBuilder：同一份判定数据渲染 HTML + Markdown 双读者报告（report-1.0）。"""

from __future__ import annotations

import hashlib
import html
import re
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..engine.clause_engine import A_CLAUSES, B_CLAUSES, C_CLAUSES
from ..mapping import Mappings, load_mappings

TEMPLATE_VERSION = "report-1.0"

CLAUSE_TITLES: dict[str, str] = {
    "1-01": "隐私政策公开收集使用规则",
    "1-02": "隐私政策更新与变更通知",
    "1-03": "收集使用目的、方式、范围列明",
    "1-04": "政策易于访问、清晰易懂",
    "2-01": "申请权限或信息项未在政策中声明",
    "2-02": "超范围、高频收集",
    "2-03": "强制索权、频繁索权",
    "2-04": "是否以欺诈、误导方式诱导同意",
    "3-01": "明示收集目的、方式、范围",
    "3-02": "征得同意的方式",
    "3-03": "对外提供前单独同意",
    "3-04": "删除或更正功能的说明",
    "3-05": "账号注销的响应时限",
    "3-06": "注销账号功能说明",
    "3-07": "撤回同意的方式",
    "3-08": "投诉举报方式说明",
    "3-09": "是否明示征得同意",
    "4-01": "收集是否与业务功能无关",
    "4-02": "加密等安全措施",
    "4-03": "去标识化处理",
    "4-04": "安全事件处置",
    "4-05": "未成年人个人信息保护",
    "4-06": "个人信息保护负责人与联系方式",
    "5-01": "是否向他人提供个人信息（共享、SDK 委托处理）",
    "5-02": "共享前征得同意",
    "5-03": "公开披露的同意",
    "6-01": "个人信息副本、迁移权利",
    "6-02": "个人信息保护政策说明",
    "6-03": "更正、补充、删除渠道",
    "6-04": "投诉与举报渠道及反馈",
    "6-05": "争议解决方式",
}

VERDICT_BADGE = {
    "violation": ("风险", "badge-violation"),
    "compliant": ("通过", "badge-compliant"),
    "undetermined": ("无法判定", "badge-undetermined"),
    "clue_found": ("线索", "badge-clue"),
    "clue_absent": ("未见线索", "badge-clue-absent"),
    "not_covered": ("不检查", "badge-not-covered"),
}

FIXED_BANNER = (
    "本报告只做安装包静态内容与隐私政策文本的对照：不运行 App、不抓包。"
    "31 项检查中，5 项给出结论、7 项只给线索、19 项不检查。"
    "报告结论以监管部门的认定为准。"
)
DISCLAIMER = (
    "免责说明：本报告由静态分析自动生成，仅反映安装包声明与政策文本是否一致，"
    "不代表对 App 实际行为的认定。" + FIXED_BANNER
)
BOUNDARY = "本工具不运行 App、不抓包，31 项检查里有 19 项它不检查（例如是否强制索权、是否超范围收集）。"


@dataclass
class ReportBundle:
    html: str
    markdown: str
    plain_summary: dict[str, Any]
    template_version: str = TEMPLATE_VERSION
    files: dict[str, str] = field(default_factory=dict)
    sha256: dict[str, str] = field(default_factory=dict)


def _esc(v: Any) -> str:
    return html.escape(str(v if v is not None else ""), quote=True)


def _md(v: Any) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _as_dict(obj: Any) -> Any:
    if is_dataclass(obj):
        return asdict(obj)
    return obj


def _truncate(text: str, limit: int = 45) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


class ReportBuilder:
    def __init__(self, mappings: Mappings | None = None, *, template_version: str = TEMPLATE_VERSION):
        self.mappings = mappings or load_mappings()
        self.template_version = template_version

    # ------------------------------------------------------------- summary
    def plain_summary(self, facts: Any, results: list[Any]) -> dict[str, Any]:
        fd = _as_dict(facts) if not isinstance(facts, dict) else facts
        fd = fd or {}
        perms = [p for p in (fd.get("permissions") or []) if _get(p, "name")]
        sdk_hits = fd.get("sdk_candidates") or []
        cats: set[str] = set()
        pkgs: set[str] = set()
        for h in sdk_hits:
            cats.add(_get(h, "category_name") or _get(h, "category_id") or "")
            for p in (_get(h, "matched_patterns") or []):
                if p:
                    pkgs.add(p)
        cats.discard("")
        n_perm, n_cat, n_pkg = len(perms), len(cats), len(pkgs)
        violation = sum(1 for r in results if _get(r, "verdict") == "violation")
        undetermined = sum(1 for r in results if _get(r, "verdict") == "undetermined")
        clue_present = sum(1 for r in results if _get(r, "verdict") == "clue_found")
        head1 = f"这个 App 声明申请 {n_perm} 项权限、用了 {n_cat} 类第三方 SDK（共 {n_pkg} 个包名）。"
        if violation > 0:
            head2 = f"其中 {violation} 处与隐私政策对不上："
        elif undetermined == 0:
            head2 = "在静态清单与政策文本这一面，未发现不一致。"
        else:
            head2 = f"有 {undetermined} 处本次查不清（缺少政策文本或证据不足）。"
        points: list[str] = []
        if violation > 0:
            for r in results:
                if _get(r, "verdict") != "violation":
                    continue
                points.append(self._violation_point(r))
        else:
            compliant = [r for r in results if _get(r, "verdict") == "compliant"]
            for r in compliant[:2]:
                points.append(_truncate(f"{_get(r, 'clause_id')} {CLAUSE_TITLES.get(_get(r, 'clause_id'), '')}：{_get(r, 'display_text') or '已说明'}"))
        if clue_present > 0:
            first_clue = next((r for r in results if _get(r, "verdict") == "clue_found"), None)
            title = CLAUSE_TITLES.get(_get(first_clue, "clause_id"), "") if first_clue is not None else ""
            points.append(f"另有 {clue_present} 条线索需要人工核对（例如：{title}）。")
        return {
            "headline": head1 + head2,
            "points": points,
            "boundary": BOUNDARY,
            "violation": violation,
            "undetermined": undetermined,
            "clue_present": clue_present,
            "permissions": n_perm,
            "sdk_categories": n_cat,
            "sdk_packages": n_pkg,
        }

    def _violation_point(self, r: Any) -> str:
        clause_id = _get(r, "clause_id")
        reason = _get(r, "reason_code")
        if clause_id == "1-01" and reason == "NO_POLICY_IN_PACKAGE":
            return _truncate("安装包里没有找到隐私政策，也没有找到政策链接。")
        if clause_id == "2-01" and reason == "UNDECLARED_SUBJECT":
            subs = _get(r, "missing_subjects") or []
            labels = []
            for s in subs:
                labels.append(self._subject_label(s))
            text = "、".join(labels[:3]) or "部分个人信息"
            return _truncate(f"政策没有写到它要申请的 {text} 权限。")
        if clause_id == "5-01" and reason == "DECLARATION_MISSING":
            cats = _get(r, "missing_categories") or []
            labels = [_get(c, "category_label") for c in cats if _get(c, "category_label")]
            label_txt = "、".join(labels[:3]) or "第三方"
            return _truncate(f"隐私政策里没有说明会把信息交给第三方；{label_txt}等 SDK 都没提。")
        if clause_id == "3-09" and reason == "NO_CONSENT_STATEMENT":
            return _truncate("政策里没有写“收集前要先征得你同意”。")
        display = _get(r, "display_text") or ""
        return _truncate(f"第 {clause_id} 条：{display}")

    def _subject_label(self, subject: str) -> str:
        labels = self.mappings.subject_labels.get(subject) or []
        for cand in labels:
            if cand and len(cand) <= 6 and not re.search(r"[A-Za-z_]", cand):
                return cand
        return labels[0] if labels else subject

    # ---------------------------------------------------------- remediation
    def remediation(self, r: Any) -> str:
        clause_id = _get(r, "clause_id")
        reason = _get(r, "reason_code")
        if clause_id == "5-01" and reason == "DECLARATION_MISSING":
            cats = _get(r, "missing_categories") or []
            if cats:
                parts = []
                for c in cats:
                    label = _get(c, "category_label") or _get(c, "category_id") or ""
                    pkgs = _get(c, "packages") or []
                    pkg_txt = "、".join(pkgs) if pkgs else "对应 SDK"
                    req = _get(c, "required_subjects") or []
                    subj_txt = "、".join(f"{self._subject_label(s)}（{s}）" if self._subject_label(s) != s else s for s in req) or "相关个人信息"
                    parts.append(f"我们接入{label}类 SDK（{pkg_txt}），为{label}相关功能会收集{subj_txt}")
                return "建议在隐私政策【第三方共享】章节补充：" + "；".join(parts) + "；具体用途以 SDK 官方说明为准。"
            return "建议在隐私政策【第三方共享】章节补充：说明接入的第三方 SDK 类别、收集的个人信息类型与用途，并列出接收方名称或类型。"
        if clause_id == "2-01":
            subs = _get(r, "missing_subjects") or []
            labels = "、".join(f"{self._subject_label(s)}" for s in subs) or "相关"
            return (
                f"建议在隐私政策“我们如何收集和使用您的个人信息”一节补充：为向您提供相关功能，"
                f"我们会申请 {labels} 权限，用于……（请按实际业务填写用途，并说明不提供时的影响）。"
            )
        if clause_id == "1-01" and reason == "NO_POLICY_IN_PACKAGE":
            return (
                "建议在 App 首次运行前，于安装包 assets/ 或应用内显著位置提供完整隐私政策文本，"
                "并在政策中写明名称、版本、更新日期与开发者联系方式；同时说明收集使用规则。"
            )
        if clause_id == "3-09":
            return (
                "建议在政策中写明：在收集您的个人信息前，我们会以弹窗等显著方式告知并征得您的同意；"
                "您拒绝提供不影响基础功能的使用（如适用）。"
            )
        if clause_id == "2-04":
            return (
                "建议删除“视为同意”“继续使用即表示同意”等表述，改为在收集前以显著方式征得用户明示同意；"
                "并将单句长度控制在 60 字以内、把关键条款放在显著位置。"
            )
        if clause_id == "5-01":
            return (
                "建议在隐私政策中设立【第三方共享与委托处理】章节，逐类说明第三方 SDK 的名称或类型、"
                "收集的个人信息类型、使用目的与共享方式，并说明对受托方的监督义务。"
            )
        return f"请按条款 {clause_id} 对应的整改口径补充政策表述（详见《条款断言表》）。"

    # ---------------------------------------------------------------- build
    def build(
        self,
        task: Any,
        facts: Any,
        results: list[Any],
        *,
        report_dir: str | Path | None = None,
        now: str | None = None,
    ) -> ReportBundle:
        taskd = dict(task) if isinstance(task, dict) else _as_dict(task)
        fd = _as_dict(facts) if not isinstance(facts, dict) else facts
        fd = fd or {}
        generated_at = now or datetime.now(timezone.utc).isoformat(timespec="seconds")
        summary = self.plain_summary(fd, results)
        ctx = {
            "task": taskd, "facts": fd, "results": results, "summary": summary,
            "generated_at": generated_at, "meta": fd.get("meta") or {},
            "policy": fd.get("policy") or {}, "mappings": self.mappings,
            "builder": self, "task_id": taskd.get("id") or taskd.get("task_id") or "",
        }
        html_doc = self._render_html(ctx)
        md_doc = self._render_markdown(ctx)
        bundle = ReportBundle(html=html_doc, markdown=md_doc, plain_summary=summary)
        if report_dir is not None:
            d = Path(report_dir)
            d.mkdir(parents=True, exist_ok=True)
            tid = re.sub(r"[^A-Za-z0-9_-]", "_", str(ctx["task_id"])) or "sample"
            stem = f"privacy-selfcheck-{tid}-report"
            html_path = d / f"{stem}.html"
            md_path = d / f"{stem}.md"
            html_path.write_text(html_doc, encoding="utf-8")
            md_path.write_text(md_doc, encoding="utf-8")
            bundle.files = {"html": str(html_path), "md": str(md_path)}
            bundle.sha256 = {
                "html": hashlib.sha256(html_doc.encode("utf-8")).hexdigest(),
                "md": hashlib.sha256(md_doc.encode("utf-8")).hexdigest(),
            }
        return bundle

    # ---------------------------------------------------------------- HTML
    def _render_html(self, c: dict[str, Any]) -> str:
        esc = _esc
        t = c["task"]
        facts = c["facts"]
        meta = c["meta"]
        policy = c["policy"]
        results: list[Any] = c["results"]
        summary = c["summary"]
        degraded = bool(t.get("degraded"))
        policy_missing = not bool(policy.get("found", False))
        yellow = []
        if degraded:
            yellow.append("本次分析存在降级：部分条款未能取得模型结果，已标记为“无法判定”，请以其余条款结论为准并人工复核。")
        if policy_missing:
            yellow.append("未在安装包中找到可读的隐私政策文本，多数条款只能给出“无法判定”，1-01 按清单事实处理。")
        yellow_html = ""
        if yellow:
            yellow_html = '<div class="banner banner-yellow">' + "<br>".join(esc(x) for x in yellow) + "</div>"

        def rows_for(cls: str) -> list[Any]:
            return [r for r in results if (_get(r, "clause_class") or "") == cls]

        def badge(verdict: str) -> str:
            label, css = VERDICT_BADGE.get(verdict, (verdict, "badge-undetermined"))
            return f'<span class="badge {css}">{esc(label)}</span>'

        a_rows = "".join(
            f"<tr><td>{esc(_get(r, 'clause_id'))}</td><td>{esc(CLAUSE_TITLES.get(_get(r, 'clause_id'), ''))}</td>"
            f"<td>{badge(_get(r, 'verdict'))}</td><td>{esc(_get(r, 'display_text'))}</td>"
            f"<td>{esc(_get(r, 'reason_code'))}</td><td>{_fmt_num(_get(r, 'confidence'))}</td></tr>"
            for r in rows_for("A")
        ) or '<tr><td colspan="6">暂无结论</td></tr>'
        b_rows = "".join(
            f"<tr><td>{esc(_get(r, 'clause_id'))}</td><td>{esc(CLAUSE_TITLES.get(_get(r, 'clause_id'), ''))}</td>"
            f"<td>{badge(_get(r, 'verdict'))}</td><td>{esc(_get(r, 'display_text'))}</td>"
            f"<td>{esc(_get(r, 'reason_code'))}</td></tr>"
            for r in rows_for("B")
        ) or '<tr><td colspan="5">暂无线索</td></tr>'
        c_rows = "".join(
            f"<tr><td>{esc(_get(r, 'clause_id'))}</td><td>{esc(CLAUSE_TITLES.get(_get(r, 'clause_id'), ''))}</td>"
            f"<td>{esc(_get(r, 'display_text') or '需动态测试/人工核查，本工具不覆盖')}</td></tr>"
            for r in rows_for("C")
        )
        perms = facts.get("permissions") or []
        perm_html = "".join(
            f"<li>{esc(_get(p, 'name'))}"
            + (f"（{esc(_get(p, 'subject'))}）" if _get(p, "subject") else "")
            + "</li>" for p in perms
        ) or "<li>未声明申请权限</li>"
        sdk_html = ""
        for h in facts.get("sdk_candidates") or []:
            pkgs = "、".join(_get(h, "matched_patterns") or []) or "—"
            sdk_html += (
                f"<li>{esc(_get(h, 'category_name') or _get(h, 'category_id'))}：{esc(pkgs)}"
                f"（命中 {esc(_get(h, 'hit_count', 0))} 次）</li>"
            )
        sdk_html = sdk_html or "<li>未识别到映射表内的第三方 SDK 特征</li>"
        findings = [r for r in results if _get(r, "verdict") == "violation"]
        cards = ""
        for r in findings:
            cards += (
                f'<div class="card"><div class="card-head"><strong>{esc(_get(r, "clause_id"))} · '
                f'{esc(CLAUSE_TITLES.get(_get(r, "clause_id"), ""))}</strong>{badge("violation")}</div>'
                f'<p><span class="muted">原因码：</span>{esc(_get(r, "reason_code"))}</p>'
                f'<p><span class="muted">差异：</span>{esc(_get(r, "display_text"))}</p>'
                f'<pre class="fix">{esc(c["builder"].remediation(r))}</pre></div>'
            )
        if not cards:
            cards = '<p class="muted">本次未发现需要整改的结论项。通过项已在上方结论表中列出。</p>'
        points_html = "".join(f"<li>{esc(p)}</li>" for p in summary["points"]) or "<li>本次没有需要展开的要点。</li>"

        generated = esc(c["generated_at"])
        return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>App 隐私合规自查报告</title>
<style>
:root {{ --ink:#0f172a; --muted:#64748b; --line:#e2e8f0; --bg:#f8fafc; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; padding:24px; font-family:"Microsoft YaHei","PingFang SC","Noto Sans CJK SC",system-ui,sans-serif; color:var(--ink); background:var(--bg); line-height:1.65; font-size:14px; }}
main {{ max-width:1040px; margin:0 auto; background:#fff; border:1px solid var(--line); border-radius:12px; padding:28px 34px; }}
h1 {{ font-size:24px; margin:0 0 10px; }}
h2 {{ font-size:17px; margin:28px 0 10px; padding-left:10px; border-left:4px solid #2563eb; }}
h3 {{ font-size:15px; margin:18px 0 8px; }}
.meta {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:4px 18px; color:#334155; font-size:12.5px; }}
.meta code {{ word-break:break-all; }}
.banner {{ border-radius:8px; padding:10px 14px; margin:14px 0; font-size:13px; }}
.banner-blue {{ background:#eff6ff; border:1px solid #bfdbfe; color:#1e3a8a; }}
.banner-yellow {{ background:#fef3c7; border:1px solid #fde68a; color:#92400e; }}
table {{ width:100%; border-collapse:collapse; margin:8px 0 4px; font-size:13px; }}
th, td {{ border:1px solid var(--line); padding:7px 9px; text-align:left; vertical-align:top; }}
th {{ background:#f1f5f9; font-weight:600; }}
.badge {{ display:inline-block; padding:1px 9px; border-radius:999px; font-size:12px; white-space:nowrap; }}
.badge-violation {{ background:#fee2e2; color:#b91c1c; border:1px solid #fecaca; }}
.badge-compliant {{ background:#dcfce7; color:#15803d; border:1px solid #bbf7d0; }}
.badge-undetermined {{ background:#fef3c7; color:#b45309; border:1px solid #fde68a; }}
.badge-clue {{ background:#ede9fe; color:#6d28d9; border:1px dashed #c4b5fd; }}
.badge-clue-absent {{ background:#ede9fe; color:#6d28d9; border:1px solid #ddd6fe; }}
.badge-not-covered {{ background:#e2e8f0; color:#64748b; border:1px solid #cbd5e1; }}
.summary {{ background:#f0f9ff; border:1px solid #bae6fd; border-radius:10px; padding:14px 18px; }}
.summary .headline {{ font-size:15.5px; font-weight:700; margin:0 0 6px; }}
.summary ul {{ margin:6px 0; padding-left:20px; }}
.card {{ border:1px solid #fecaca; border-left:4px solid #b91c1c; border-radius:8px; padding:12px 16px; margin:10px 0; background:#fffafa; }}
.card-head {{ display:flex; justify-content:space-between; align-items:center; gap:10px; }}
.card p {{ margin:6px 0; }}
.fix {{ background:#f8fafc; border:1px dashed #94a3b8; border-radius:6px; padding:10px 12px; white-space:pre-wrap; word-break:break-word; font-family:inherit; font-size:13px; margin:8px 0 2px; }}
.muted {{ color:var(--muted); }}
footer {{ margin-top:26px; padding-top:12px; border-top:1px solid var(--line); color:var(--muted); font-size:12px; }}
</style></head>
<body><main>
<h1>App 隐私合规自查报告</h1>
<div class="meta">
<div>文件：<code>{esc(t.get('apk_filename') or '—')}</code></div>
<div>包名：<code>{esc(meta.get('package_name') or meta.get('package') or '—')}</code></div>
<div>大小：{esc(_fmt_size(t.get('apk_size')))}</div>
<div>SHA-256：<code>{esc(t.get('apk_sha256') or '—')}</code></div>
<div>政策来源：{esc(_policy_source_label(t.get('policy_source'), policy))}</div>
<div>版本：{esc(c['builder'].template_version)} · {esc(t.get('rule_version') or '')} · {esc(t.get('prompt_version') or '')} · {esc(t.get('model_name') or '未配置模型')}</div>
</div>
<div class="banner banner-blue">{esc(FIXED_BANNER)}</div>
{yellow_html}
<h2>一、一句话看懂</h2>
<div class="summary"><p class="headline">{esc(summary['headline'])}</p><ul>{points_html}</ul>
<p class="muted">{esc(summary['boundary'])}</p></div>
<h2>二、覆盖率说明</h2>
<table><thead><tr><th>类别</th><th>数量</th><th>本工具给出什么</th></tr></thead><tbody>
<tr><td>A 类 · 给出结论</td><td>{len(rows_for('A'))}</td><td>通过 / 风险（对不上）/ 无法判定</td></tr>
<tr><td>B 类 · 线索</td><td>{len(rows_for('B'))}</td><td>线索 / 未见线索，需人工核对</td></tr>
<tr><td>C 类 · 不检查</td><td>{len(rows_for('C'))}</td><td>需动态测试或人工核查，本工具不覆盖</td></tr>
<tr><td>本次三态计数</td><td>{summary['violation'] + summary['undetermined'] + sum(1 for r in results if _get(r, 'verdict') == 'compliant')}</td><td>风险 <strong>{summary['violation']}</strong> · 通过 {sum(1 for r in results if _get(r, 'verdict') == 'compliant')} · 无法判定 <strong>{summary['undetermined']}</strong> · 线索 {summary['clue_present']}</td></tr>
</tbody></table>
<h2>三、清单概况</h2>
<h3>声明申请的权限（{len(perms)} 项）</h3><ul>{perm_html}</ul>
<h3>识别到的第三方 SDK 类别（{len(facts.get('sdk_candidates') or [])} 类）</h3><ul>{sdk_html}</ul>
<h2>四、A 类结论（{len(rows_for('A'))} 条）</h2>
<table><thead><tr><th>编号</th><th>条款</th><th>结论</th><th>说明</th><th>原因码</th><th>置信度</th></tr></thead><tbody>{a_rows}</tbody></table>
<h2>五、B 类线索（{len(rows_for('B'))} 条）</h2>
<table><thead><tr><th>编号</th><th>条款</th><th>观察</th><th>说明</th><th>原因码</th></tr></thead><tbody>{b_rows}</tbody></table>
<h2>六、C 类：本工具不检查的条款（{len(rows_for('C'))} 条）</h2>
<table><thead><tr><th>编号</th><th>条款</th><th>原因</th></tr></thead><tbody>{c_rows}</tbody></table>
<h2>七、开发者整改建议</h2>
{cards}
<footer>{esc(DISCLAIMER)}<br>生成时间：{generated} · 引用证据上限：8 条/条款 · 本报告为静态对照结果。</footer>
</main></body></html>"""

    # ------------------------------------------------------------ Markdown
    def _render_markdown(self, c: dict[str, Any]) -> str:
        t = c["task"]
        facts = c["facts"]
        meta = c["meta"]
        policy = c["policy"]
        results: list[Any] = c["results"]
        summary = c["summary"]
        out: list[str] = []
        out.append("# App 隐私合规自查报告\n")
        out.append(f"- 文件：`{_md(t.get('apk_filename') or '—')}`")
        out.append(f"- 包名：`{_md(meta.get('package_name') or meta.get('package') or '—')}`")
        out.append(f"- 大小：{_md(_fmt_size(t.get('apk_size')))}")
        out.append(f"- SHA-256：`{_md(t.get('apk_sha256') or '—')}`")
        out.append(f"- 政策来源：{_md(_policy_source_label(t.get('policy_source'), policy))}")
        out.append(f"- 版本：{c['builder'].template_version} · {_md(t.get('rule_version') or '')} · {_md(t.get('prompt_version') or '')} · {_md(t.get('model_name') or '未配置模型')}\n")
        out.append(f"> {FIXED_BANNER}\n")
        if t.get("degraded"):
            out.append("> ⚠️ 本次分析存在降级：部分条款未能取得模型结果，已标记为“无法判定”，请人工复核。\n")
        if not bool(policy.get("found", False)):
            out.append("> ⚠️ 未在安装包中找到可读的隐私政策文本，多数条款只能给出“无法判定”。\n")
        out.append("## 一、一句话看懂\n")
        out.append(f"**{summary['headline']}**\n")
        for p in summary["points"]:
            out.append(f"- {p}")
        out.append(f"\n{summary['boundary']}\n")

        def rows_for(cls: str) -> list[Any]:
            return [r for r in results if (_get(r, "clause_class") or "") == cls]

        out.append("## 二、覆盖率说明\n")
        out.append("| 类别 | 数量 | 本工具给出什么 |")
        out.append("|---|---|---|")
        out.append(f"| A 类 · 给出结论 | {len(rows_for('A'))} | 通过 / 风险（对不上）/ 无法判定 |")
        out.append(f"| B 类 · 线索 | {len(rows_for('B'))} | 线索 / 未见线索，需人工核对 |")
        out.append(f"| C 类 · 不检查 | {len(rows_for('C'))} | 需动态测试或人工核查，本工具不覆盖 |\n")
        out.append("## 三、清单概况\n")
        perms = facts.get("permissions") or []
        out.append(f"### 声明申请的权限（{len(perms)} 项）\n")
        for p in perms:
            subj = f"（{_get(p, 'subject')}）" if _get(p, "subject") else ""
            out.append(f"- `{_md(_get(p, 'name'))}`{subj}")
        if not perms:
            out.append("- 未声明申请权限")
        out.append(f"\n### 识别到的第三方 SDK 类别（{len(facts.get('sdk_candidates') or [])} 类）\n")
        for h in facts.get("sdk_candidates") or []:
            pkgs = "、".join(_get(h, "matched_patterns") or []) or "—"
            out.append(f"- {_get(h, 'category_name') or _get(h, 'category_id')}：{pkgs}（命中 {_get(h, 'hit_count', 0)} 次）")
        if not (facts.get("sdk_candidates") or []):
            out.append("- 未识别到映射表内的第三方 SDK 特征")
        out.append("")
        out.append(f"## 四、A 类结论（{len(rows_for('A'))} 条）\n")
        out.append("| 编号 | 条款 | 结论 | 说明 | 原因码 | 置信度 |")
        out.append("|---|---|---|---|---|---|")
        for r in rows_for("A"):
            out.append(f"| {_get(r, 'clause_id')} | {_md(CLAUSE_TITLES.get(_get(r, 'clause_id'), ''))} | {_md(_verdict_label(_get(r, 'verdict')))} | {_md(_get(r, 'display_text'))} | {_md(_get(r, 'reason_code'))} | {_fmt_num(_get(r, 'confidence'))} |")
        out.append("")
        out.append(f"## 五、B 类线索（{len(rows_for('B'))} 条）\n")
        out.append("| 编号 | 条款 | 观察 | 说明 | 原因码 |")
        out.append("|---|---|---|---|---|")
        for r in rows_for("B"):
            out.append(f"| {_get(r, 'clause_id')} | {_md(CLAUSE_TITLES.get(_get(r, 'clause_id'), ''))} | {_md(_verdict_label(_get(r, 'verdict')))} | {_md(_get(r, 'display_text'))} | {_md(_get(r, 'reason_code'))} |")
        out.append("")
        out.append(f"## 六、C 类：本工具不检查的条款（{len(rows_for('C'))} 条）\n")
        out.append("| 编号 | 条款 | 原因 |")
        out.append("|---|---|---|")
        for r in rows_for("C"):
            out.append(f"| {_get(r, 'clause_id')} | {_md(CLAUSE_TITLES.get(_get(r, 'clause_id'), ''))} | {_md(_get(r, 'display_text') or '需动态测试/人工核查，本工具不覆盖')} |")
        out.append("")
        out.append("## 七、开发者整改建议\n")
        findings = [r for r in results if _get(r, "verdict") == "violation"]
        for r in findings:
            out.append(f"### {_get(r, 'clause_id')} · {CLAUSE_TITLES.get(_get(r, 'clause_id'), '')}\n")
            out.append(f"- 原因码：{_get(r, 'reason_code')}")
            out.append(f"- 差异：{_get(r, 'display_text')}\n")
            out.append("```text")
            out.append(c["builder"].remediation(r))
            out.append("```\n")
        if not findings:
            out.append("本次未发现需要整改的结论项。通过项已在上方结论表中列出。\n")
        out.append("---\n")
        out.append(DISCLAIMER)
        out.append(f"\n生成时间：{c['generated_at']} · 引用证据上限：8 条/条款 · 本报告为静态对照结果。")
        return "\n".join(out)


def _fmt_num(v: Any) -> str:
    try:
        return f"{float(v):.2f}"
    except (TypeError, ValueError):
        return "—"


def _fmt_size(v: Any) -> str:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return "—"
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.2f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def _verdict_label(v: str) -> str:
    return {
        "violation": "风险", "compliant": "通过", "undetermined": "无法判定",
        "clue_found": "线索", "clue_absent": "未见线索", "not_covered": "不检查",
    }.get(v, v)


def _policy_source_label(source: Any, policy: dict[str, Any]) -> str:
    base = {"auto": "自动定位（包内）", "pasted": "用户粘贴", "file": "用户上传文件"}.get(str(source or "auto"), str(source or "auto"))
    found = bool(policy.get("found", False))
    src = policy.get("source") or ""
    if str(source or "auto") == "auto":
        base += f" · found={'是' if found else '否'}"
        if src:
            base += f"（{src}）"
    return base
