"""真实流水线：M1 解析 → M2 分块/提示词 → M3 模型三票 → M4 校验 → M5 判定 → M6 报告。

由 TaskService.run_task 的线程调用；内部用 asyncio 驱动模型调用。
"""

from __future__ import annotations

import asyncio
import threading
import time
from dataclasses import replace
from typing import Any

from .chunking import EXTRACT_CLAUSES, ChunkingResult, PolicyChunker
from .config import Settings
from .domain.extraction import ClauseExtraction
from .domain.facts import ApkFacts, PolicyText
from .engine import ClauseEngine, EngineContext
from .mapping import load_mappings
from .model_gateway import GatewayError, GatewayResult, ModelGateway, ModelUnavailable
from .parser import ApkParser
from .prompts import PromptBuilder
from .report import ReportBuilder
from .validation import FinalOutcome, Validator, VoteOutcome

# 估算单价（元 / 百万 tokens），仅用于 task.cost_estimate 展示
PRICE_IN_PER_M = 2.0
PRICE_OUT_PER_M = 8.0


class PrivacyPipeline:
    def __init__(
        self,
        settings: Settings,
        *,
        parser: ApkParser | None = None,
        gateway: ModelGateway | None = None,
        validator: Validator | None = None,
        builder: ReportBuilder | None = None,
        engine: ClauseEngine | None = None,
        chunker: PolicyChunker | None = None,
        prompt_builder: PromptBuilder | None = None,
    ):
        self.settings = settings
        mappings = load_mappings()
        self.parser = parser or ApkParser(mappings, max_dex_bytes=settings.max_dex_mb * 1024 * 1024)
        self.gateway = gateway or ModelGateway(settings)
        self.validator = validator or Validator(mappings)
        self.builder = builder or ReportBuilder(mappings)
        self.engine = engine or ClauseEngine(mappings, prompt_version=settings.prompt_version)
        self.chunker = chunker or PolicyChunker()
        self.prompt_builder = prompt_builder or PromptBuilder(mappings=mappings, prompt_version=settings.prompt_version)

    # ---------------------------------------------------------------- entry
    def run(self, service: Any, task_id: str) -> None:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            asyncio.run(self._run(service, task_id))
            return
        # 罕见：调用方线程已有事件循环，另起线程运行，避免 asyncio.run 冲突
        box: dict[str, BaseException] = {}

        def _worker() -> None:
            try:
                asyncio.run(self._run(service, task_id))
            except BaseException as exc:  # noqa: BLE001
                box["exc"] = exc

        t = threading.Thread(target=_worker, name=f"pipeline-{task_id[:8]}")
        t.start()
        t.join()
        if "exc" in box:
            raise box["exc"]

    # ------------------------------------------------------------------ core
    async def _run(self, service: Any, task_id: str) -> None:
        task = service.get_task(task_id)
        if not task:
            return
        started = time.perf_counter()

        # ---- M1 parsing
        apk_path = service.uploads_dir / f"{task['apk_sha256']}.apk"
        facts = self.parser.parse(apk_path)
        policy_source = task.get("policy_source") or "auto"
        user_policy_text = task.get("policy_text")
        if policy_source in ("pasted", "file") and user_policy_text and user_policy_text.strip():
            p = facts.policy
            facts = replace(facts, policy=replace(
                p, found=True, source=policy_source, text=user_policy_text, char_count=len(user_policy_text),
                image_only=False, chunkable=len(user_policy_text.strip()) > 0, truncated=False,
            ))
        service.mark_stage(task_id, "locating_policy")
        service.set_facts(task_id, facts, {
            "found": facts.policy.found, "source": facts.policy.source,
            "char_count": facts.policy.char_count, "image_only": facts.policy.image_only,
            "url_hints": list(facts.policy.url_hints), "chunkable": facts.policy.chunkable,
            "truncated": facts.policy.truncated,
        })

        # ---- M2 chunking
        service.mark_stage(task_id, "chunking")
        policy_text = facts.policy.text or ""
        usable = bool(
            facts.policy.found and policy_text.strip() and not facts.policy.image_only
            and facts.meta.static_completeness != "unparseable"
        )
        if usable:
            plan = self.chunker.plan(policy_text)
        else:
            plan = ChunkingResult(
                chunks=[], by_clause={c: [] for c in EXTRACT_CLAUSES},
                chunks_by_clause={c: 0 for c in EXTRACT_CLAUSES},
            )
        feature_list = [ln.strip() for ln in (task.get("features_text") or "").splitlines() if ln.strip()]

        # ---- M3 extracting (12 clauses x 3 votes, gateway semaphore = 4)
        extracted: dict[str, list[GatewayResult] | GatewayError | None] = {c: None for c in EXTRACT_CLAUSES}
        degraded = False
        tokens_in = 0
        tokens_out = 0
        if usable and plan.chunks:
            service.mark_stage(task_id, "extracting", 40)
            calls = {
                cid: self.prompt_builder.render(cid, facts, plan.chunks, feature_list=feature_list)
                for cid in EXTRACT_CLAUSES
            }

            async def _one(cid: str) -> tuple[str, list[GatewayResult] | GatewayError]:
                try:
                    return cid, await self.gateway.vote(calls[cid], 3)
                except GatewayError as exc:
                    return cid, exc
                except Exception as exc:  # noqa: BLE001 - 统一为模型不可用降级
                    return cid, ModelUnavailable(f"{type(exc).__name__}: {exc}")

            tasks = [asyncio.create_task(_one(cid)) for cid in EXTRACT_CLAUSES]
            done_n = 0
            for fut in asyncio.as_completed(tasks):
                cid, outcome = await fut
                extracted[cid] = outcome
                done_n += 1
                service.mark_stage(task_id, "extracting", 40 + int(28 * done_n / len(EXTRACT_CLAUSES)))

        # ---- M4 validating
        service.mark_stage(task_id, "validating", 68)
        valid_extractions: list[ClauseExtraction] = []
        for cid in EXTRACT_CLAUSES:
            outcome = extracted.get(cid)
            if outcome is None:
                continue  # 无可用政策文本/片段：由引擎门禁给 TEXT_ABSENT / CHUNK_INSUFFICIENT
            if isinstance(outcome, GatewayError):
                degraded = True
                service.save_extraction(
                    task_id, cid, 0, {"error": outcome.code, "message": outcome.message},
                    valid=False, rule_failed=outcome.code, confidence=None,
                    prompt_version=self.settings.prompt_version, tokens_in=0, tokens_out=0, latency_ms=None,
                )
                continue
            gws: list[GatewayResult] = outcome
            votes: list[VoteOutcome] = []
            for i, gw in enumerate(gws):
                try:
                    vo = self.validator.validate_vote(gw.extraction, cid, policy_text, plan.chunks, vote_index=i)
                except Exception as exc:  # noqa: BLE001 - 单票异常不拖垮整任务
                    bad = replace(gw.extraction, clause_id=cid)
                    vo = VoteOutcome(vote_index=i, raw=bad, extraction=None, valid=False,
                                     rule_failed=f"VALIDATOR_ERROR:{type(exc).__name__}")
                votes.append(vo)
                tokens_in += gw.tokens_in
                tokens_out += gw.tokens_out
                service.save_extraction(
                    task_id, cid, i, gw.raw, valid=vo.valid, rule_failed=vo.rule_failed,
                    confidence=gw.extraction.confidence, prompt_version=self.settings.prompt_version,
                    tokens_in=gw.tokens_in, tokens_out=gw.tokens_out, latency_ms=gw.latency_ms,
                )
            final = self.validator.combine(cid, votes)
            if final.extraction is None:
                degraded = True
                self._persist_excluded(service, task_id, cid, final, votes)
                continue
            ex = final.extraction
            active = []
            for ev in ex.evidence:
                rid = service.add_evidence(
                    task_id, cid, subject=ev.subject, declared=bool(ev.declared), quote=ev.quote,
                    char_start=ev.char_start, char_end=ev.char_end, chunk_id=ev.chunk_id,
                    confidence=ev.confidence if ev.confidence is not None else ex.confidence,
                    excluded=False, exclude_reason=None, ref="", section=ev.section,
                )
                active.append(replace(ev, id=str(rid)))
            valid_extractions.append(replace(ex, evidence=active, valid=True))
            self._persist_excluded(service, task_id, cid, final, votes)

        # ---- M5 judging
        service.mark_stage(task_id, "judging", 82)
        ctx = EngineContext(
            feature_list=feature_list,
            has_account=True,
            chunks_by_clause=dict(plan.chunks_by_clause),
        )
        results = self.engine.evaluate(task_id, facts, valid_extractions, ctx)
        service.save_results(task_id, results)
        self._persist_rule_evidence(service, task_id, results)

        # ---- M6 rendering
        service.mark_stage(task_id, "rendering", 92)
        fresh = service.get_task(task_id) or task
        bundle = self.builder.build(fresh, facts, results, report_dir=service.reports_dir)
        for fmt in ("html", "md"):
            if fmt in bundle.files:
                service.save_report(task_id, fmt, bundle.files[fmt], bundle.sha256[fmt], bundle.template_version)

        cost = round(tokens_in / 1_000_000 * PRICE_IN_PER_M + tokens_out / 1_000_000 * PRICE_OUT_PER_M, 6)
        service.finish(
            task_id, degraded=degraded, tokens_in=tokens_in, tokens_out=tokens_out, cost_estimate=cost,
        )
        _ = started

    # -------------------------------------------------------------- helpers
    def _persist_excluded(self, service: Any, task_id: str, clause_id: str,
                          final: FinalOutcome, votes: list[VoteOutcome]) -> None:
        if final.selected_index is not None:
            chosen = [v for v in votes if v.vote_index == final.selected_index]
        else:
            chosen = votes
        seen: set[tuple[str, str, int]] = set()
        for vo in chosen:
            for ex in vo.excluded:
                key = (ex.quote, ex.reason, ex.char_start)
                if key in seen:
                    continue
                seen.add(key)
                service.add_evidence(
                    task_id, clause_id, subject=ex.subject, declared=bool(ex.declared), quote=ex.quote,
                    char_start=ex.char_start, char_end=ex.char_end, chunk_id=ex.chunk_id,
                    confidence=ex.confidence, excluded=True, exclude_reason=ex.reason, ref="", section="",
                )

    def _persist_rule_evidence(self, service: Any, task_id: str, results: list[Any]) -> None:
        existing = {
            r["ref"] for r in service.db.query_all(
                "SELECT ref FROM evidence WHERE task_id = ? AND ref LIKE 'rule:%'", (task_id,)
            )
        }
        for r in results:
            clause_id = getattr(r, "clause_id", "")
            for eid in list(getattr(r, "evidence_ids", []) or []):
                if not isinstance(eid, str) or not eid.startswith("rule:") or eid in existing:
                    continue
                existing.add(eid)
                service.add_evidence(
                    task_id, clause_id, subject="", declared=False,
                    quote=(getattr(r, "display_text", "") or eid)[:300],
                    char_start=None, char_end=None, chunk_id=None, confidence=None,
                    excluded=False, exclude_reason=None, ref=eid, section="rule",
                )
