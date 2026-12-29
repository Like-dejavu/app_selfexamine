"""M3 ModelGateway：OpenAI 兼容 /chat/completions 调用、重试与三次投票。

约束（概要设计 §3.1 / §6.3）：
- temperature=0、response_format=json_object；
- 超时 30s（Settings.model_timeout_s）；
- 5xx / 网络超时退避重试 2 次（2s、4s）；仍失败 → ModelUnavailable；
- 全局并发信号量 4；同一条款 k=3 次独立调用。
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from .config import Settings
from .domain.extraction import ClauseExtraction, EvidenceItem

MAX_TOKENS = 800
RETRY_DELAYS = (2.0, 4.0)
_FENCE_RE = re.compile(r"^```[a-zA-Z]*\s*|\s*```$")

VALID_VERDICTS = {"violation", "compliant", "undetermined", "clue_found", "clue_absent"}


class GatewayError(Exception):
    """模型调用失败的统一异常；code 用于规则层 reason_code / degraded 判定。"""

    def __init__(self, code: str, message: str = "", *, status_code: int | None = None):
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.message = message or code
        self.status_code = status_code


class ModelUnavailable(GatewayError):
    def __init__(self, message: str = "model unavailable after retries"):
        super().__init__("MODEL_UNAVAILABLE", message)


@dataclass
class GatewayResult:
    extraction: ClauseExtraction
    raw: dict[str, Any] = field(default_factory=dict)
    tokens_in: int = 0
    tokens_out: int = 0
    latency_ms: int = 0
    attempts: int = 1
    raw_text: str = ""


class _Transport:
    """封装 httpx：允许测试注入 MockTransport。"""

    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None):
        self.settings = settings
        self._transport = transport
        # 每个事件循环各自持有 AsyncClient：后台任务在线程池中通过 asyncio.run 运行，
        # 复用上一个（已关闭）循环的客户端连接池会报 "Event loop is closed"。
        self._clients: dict[int, tuple[asyncio.AbstractEventLoop, httpx.AsyncClient]] = {}

    def client(self) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        found = self._clients.get(id(loop))
        if found is None or found[0] is not loop:
            found = (loop, httpx.AsyncClient(
                timeout=httpx.Timeout(self.settings.model_timeout_s),
                transport=self._transport,
            ))
            self._clients[id(loop)] = found
        return found[1]

    async def aclose(self) -> None:
        clients = list(self._clients.values())
        self._clients.clear()
        for loop, client in clients:
            try:
                if not loop.is_closed():
                    await client.aclose()
            except Exception:  # noqa: BLE001 - 关闭阶段不向上抛
                pass


class ModelGateway:
    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep=asyncio.sleep,
    ):
        self.settings = settings
        self._http = _Transport(settings, transport)
        self._sleep = sleep
        self._semaphores: dict[int, tuple[asyncio.AbstractEventLoop, asyncio.Semaphore]] = {}
        self._mock_queue: list[dict[str, Any]] | None = None

    def _semaphore(self) -> asyncio.Semaphore:
        """按当前事件循环返回并发信号量（全局上限 4 个在途请求）。"""
        loop = asyncio.get_running_loop()
        found = self._semaphores.get(id(loop))
        if found is None or found[0] is not loop:
            found = (loop, asyncio.Semaphore(4))
            self._semaphores[id(loop)] = found
        return found[1]

    # ------------------------------------------------------------- test hooks
    def set_mock_responses(self, responses: list[dict[str, Any] | str | Exception] | None) -> None:
        """测试/离线回放：按调用顺序返回给定 JSON 载荷（dict/str）或抛出异常。"""
        self._mock_queue = responses or []

    async def aclose(self) -> None:
        await self._http.aclose()

    # ----------------------------------------------------------------- public
    async def extract(self, call: Any, *, vote_index: int = 0) -> GatewayResult:
        started = time.perf_counter()
        last_error: Exception | None = None
        attempts = 0
        for attempt in range(len(RETRY_DELAYS) + 1):
            attempts = attempt + 1
            try:
                raw_text, payload, tokens_in, tokens_out = await self._call_once(call)
                self._check_payload(payload)
                ex = self._to_extraction(call, payload)
                latency_ms = int((time.perf_counter() - started) * 1000)
                return GatewayResult(
                    extraction=ex, raw=payload, tokens_in=tokens_in, tokens_out=tokens_out,
                    latency_ms=latency_ms, attempts=attempts, raw_text=raw_text,
                )
            except GatewayError:
                raise
            except httpx.TimeoutException as exc:
                last_error = exc
            except httpx.TransportError as exc:
                last_error = exc
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status >= 500 or status == 429:
                    last_error = exc
                else:
                    raise GatewayError("MODEL_UNAVAILABLE", f"HTTP {status}", status_code=status) from exc
            except (ValueError, json.JSONDecodeError) as exc:
                last_error = exc
                if attempt < len(RETRY_DELAYS):
                    await self._sleep(RETRY_DELAYS[attempt])
                    continue
                raise GatewayError("MODEL_OUTPUT_INVALID", str(exc)[:200]) from exc
            if attempt < len(RETRY_DELAYS):
                await self._sleep(RETRY_DELAYS[attempt])
        raise ModelUnavailable(str(last_error)[:200] if last_error else "model unavailable")

    async def vote(self, call: Any, k: int = 3) -> list[GatewayResult]:
        tasks = [self.extract(call, vote_index=i) for i in range(k)]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, BaseException):
                if isinstance(r, GatewayError):
                    raise r
                raise ModelUnavailable(str(r)[:200]) from r
        return list(results)  # type: ignore[arg-type]

    # --------------------------------------------------------------- internals
    async def _call_once(self, call: Any) -> tuple[str, dict[str, Any], int, int]:
        if self._mock_queue is not None:
            async with self._semaphore():
                if not self._mock_queue:
                    raise ModelUnavailable("mock queue exhausted")
                item = self._mock_queue.pop(0)
            if isinstance(item, Exception):
                raise item
            if isinstance(item, str):
                payload = json.loads(item)
            else:
                payload = item
            return json.dumps(payload, ensure_ascii=False), payload, 0, 0
        if not self.settings.model_api_key:
            raise ModelUnavailable("MODEL_API_KEY is empty")
        if "api.deepseek.com" in self.settings.model_base_url and self.settings.model_api_key.startswith("sk-local"):
            raise ModelUnavailable("test key cannot reach remote model")
        url = self.settings.model_base_url.rstrip("/") + "/chat/completions"
        body = {
            "model": self.settings.model_name,
            "messages": call.messages(),
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "max_tokens": MAX_TOKENS,
            "stream": False,
        }
        headers = {
            "Authorization": f"Bearer {self.settings.model_api_key}",
            "Content-Type": "application/json",
        }
        async with self._semaphore():
            resp = await self._http.client().post(url, json=body, headers=headers)
        if resp.status_code >= 400:
            raise httpx.HTTPStatusError(f"HTTP {resp.status_code}", request=resp.request, response=resp)
        data = resp.json()
        content = data["choices"][0]["message"]["content"]
        if isinstance(content, list):
            content = "".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
        usage = data.get("usage") or {}
        tokens_in = int(usage.get("prompt_tokens") or 0)
        tokens_out = int(usage.get("completion_tokens") or 0)
        return content, self._parse_content(content), tokens_in, tokens_out

    @staticmethod
    def _parse_content(content: str) -> dict[str, Any]:
        if not isinstance(content, str) or not content.strip():
            raise ValueError("empty model content")
        text = _FENCE_RE.sub("", content.strip())
        payload = json.loads(text)
        if not isinstance(payload, dict):
            raise ValueError("model content is not a JSON object")
        return payload

    @staticmethod
    def _check_payload(payload: dict[str, Any]) -> None:
        if not payload:
            raise ValueError("empty payload")
        if "verdict" not in payload:
            raise ValueError("payload missing verdict")
        if payload.get("verdict") not in VALID_VERDICTS:
            raise ValueError(f"invalid verdict: {payload.get('verdict')!r}")

    def _to_extraction(self, call: Any, payload: dict[str, Any]) -> ClauseExtraction:
        clause_id = str(payload.get("clause_id") or getattr(call, "clause_id", ""))
        verdict = str(payload.get("verdict"))
        confidence = payload.get("confidence", 0.0)
        try:
            confidence = float(confidence) if confidence is not None else 0.0
        except (TypeError, ValueError):
            confidence = 0.0
        if confidence > 1.0:
            confidence = 1.0
        if confidence < 0.0:
            confidence = 0.0
        evidence: list[EvidenceItem] = []
        raw_evidence = payload.get("evidence")
        if raw_evidence is None:
            raw_evidence = []
        if not isinstance(raw_evidence, list):
            raw_evidence = []
        for i, item in enumerate(raw_evidence):
            if not isinstance(item, dict):
                continue
            quoted = item.get("quote")
            if not isinstance(quoted, str):
                quoted = ""
            def _int(v: Any) -> int:
                try:
                    return max(0, int(v))
                except (TypeError, ValueError):
                    return 0
            evidence.append(EvidenceItem(
                id="",
                quote=quoted,
                chunk_id=str(item.get("chunk_id") or ""),
                section=str(item.get("section") or ""),
                char_start=_int(item.get("char_start")),
                char_end=_int(item.get("char_end")),
                subject=str(item.get("subject") or ""),
                declared=bool(item.get("declared", True)),
                confidence=confidence,
            ))
        def _strs(v: Any) -> list[str]:
            if not isinstance(v, list):
                return []
            return sorted({str(x) for x in v if isinstance(x, str) and x.strip()})
        reason_code = str(payload.get("reason_code") or ("OK" if verdict in ("violation", "compliant") else "AMBIGUOUS"))
        notes = payload.get("notes")
        if not isinstance(notes, str):
            notes = ""
        if not notes and isinstance(payload.get("note"), str):
            notes = payload["note"]
        if not notes and isinstance(payload.get("unmapped_hint"), list):
            notes = "；".join(str(x) for x in payload["unmapped_hint"] if isinstance(x, str))
        if not notes and isinstance(payload.get("unmapped_hint"), str):
            notes = payload["unmapped_hint"]
        ev_notes: list[str] = []
        for raw_ev in raw_evidence if isinstance(raw_evidence, list) else []:
            if isinstance(raw_ev, dict):
                n = raw_ev.get("note")
                if isinstance(n, str) and n.strip() and n.strip() not in ev_notes:
                    ev_notes.append(n.strip())
        if ev_notes:
            joined = "；".join(ev_notes)[:300]
            notes = f"{notes}；{joined}" if notes and joined not in notes else (notes or joined)
        prompt_version = str(payload.get("prompt_version") or getattr(call, "prompt_version", self.settings.prompt_version))
        return ClauseExtraction(
            clause_id=clause_id,
            verdict=verdict,  # type: ignore[arg-type]
            confidence=confidence,
            reason_code=reason_code,
            notes=notes,
            evidence=evidence,
            declared_subjects=_strs(payload.get("declared_subjects")),
            missing_subjects=_strs(payload.get("missing_subjects")),
            valid=True,
            prompt_version=prompt_version,
        )
