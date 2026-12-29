"""M3 ModelGateway 单元测试：真实 httpx 调用路径（MockTransport）、重试、投票与容错。"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from app.config import Settings
from app.model_gateway import GatewayError, ModelGateway, ModelUnavailable

OK_PAYLOAD = {
    "clause_id": "2-01",
    "verdict": "violation",
    "confidence": 0.9,
    "reason_code": "UNDECLARED_SUBJECT",
    "notes": "",
    "evidence": [
        {"quote": "我们会收集您的设备型号", "chunk_id": "c001", "section": "隐私政策", "subject": "device_id", "declared": True}
    ],
    "declared_subjects": ["device_id"],
    "missing_subjects": ["contacts"],
}


def _settings(workdir) -> Settings:
    return Settings(data_dir=workdir, model_api_key="test-key", model_name="fake-model", model_base_url="https://api.example.test/v1")


def _call(cid="2-01"):
    return SimpleNamespace(
        clause_id=cid, prompt_version="prompt-v1.0",
        messages=lambda: [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}],
    )


def _completion(content: str, prompt_tokens=100, completion_tokens=20) -> dict:
    return {"choices": [{"message": {"content": content}}], "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens}}


def test_real_http_request_shape_and_parsing(workdir):
    seen: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = json.loads(request.content.decode("utf-8"))
        assert request.method == "POST" and str(request.url) == "https://api.example.test/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer test-key"
        assert body["model"] == "fake-model" and body["temperature"] == 0 and body["max_tokens"] == 800
        assert body["response_format"] == {"type": "json_object"} and body["stream"] is False
        assert body["messages"] == [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
        return httpx.Response(200, json=_completion("```json\n" + json.dumps(OK_PAYLOAD, ensure_ascii=False) + "\n```"))

    gw = ModelGateway(_settings(workdir), transport=httpx.MockTransport(handler), sleep=lambda d: asyncio.sleep(0))
    res = asyncio.run(gw.extract(_call()))
    assert len(seen) == 1
    assert res.tokens_in == 100 and res.tokens_out == 20 and res.attempts == 1
    ex = res.extraction
    assert ex.clause_id == "2-01" and ex.verdict == "violation" and ex.confidence == 0.9
    assert ex.reason_code == "UNDECLARED_SUBJECT" and ex.declared_subjects == ["device_id"] and ex.missing_subjects == ["contacts"]
    assert ex.evidence[0].quote == "我们会收集您的设备型号" and ex.evidence[0].subject == "device_id" and ex.evidence[0].declared is True
    assert res.raw == OK_PAYLOAD and res.raw_text.startswith("```json")


def test_5xx_retries_twice_with_backoff_then_succeeds(workdir):
    sleeps: list[float] = []
    calls = {"n": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(500, json={"error": "boom"})
        if calls["n"] == 2:
            return httpx.Response(429, json={"error": "rate"})
        return httpx.Response(200, json=_completion(json.dumps(OK_PAYLOAD, ensure_ascii=False), 11, 7))

    async def fake_sleep(d):
        sleeps.append(d)

    gw = ModelGateway(_settings(workdir), transport=httpx.MockTransport(handler), sleep=fake_sleep)
    res = asyncio.run(gw.extract(_call()))
    assert calls["n"] == 3 and res.attempts == 3 and sleeps == [2.0, 4.0]
    assert res.tokens_in == 11 and res.tokens_out == 7


def test_timeout_after_retries_raises_model_unavailable(workdir):
    sleeps: list[float] = []
    calls = {"n": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        raise httpx.ReadTimeout("slow", request=request)

    async def fake_sleep(d):
        sleeps.append(d)

    gw = ModelGateway(_settings(workdir), transport=httpx.MockTransport(handler), sleep=fake_sleep)
    with pytest.raises(ModelUnavailable) as ei:
        asyncio.run(gw.extract(_call()))
    assert ei.value.code == "MODEL_UNAVAILABLE"
    assert calls["n"] == 3 and sleeps == [2.0, 4.0]


def test_4xx_is_not_retried(workdir):
    sleeps: list[float] = []
    calls = {"n": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(400, json={"error": "bad key"})

    async def fake_sleep(d):
        sleeps.append(d)

    gw = ModelGateway(_settings(workdir), transport=httpx.MockTransport(handler), sleep=fake_sleep)
    with pytest.raises(GatewayError) as ei:
        asyncio.run(gw.extract(_call()))
    assert ei.value.code == "MODEL_UNAVAILABLE" and ei.value.status_code == 400
    assert calls["n"] == 1 and sleeps == []


def test_invalid_model_output_retries_then_raises_output_invalid(workdir):
    sleeps: list[float] = []
    calls = {"n": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, json=_completion("这不是 JSON"))

    async def fake_sleep(d):
        sleeps.append(d)

    gw = ModelGateway(_settings(workdir), transport=httpx.MockTransport(handler), sleep=fake_sleep)
    with pytest.raises(GatewayError) as ei:
        asyncio.run(gw.extract(_call()))
    assert ei.value.code == "MODEL_OUTPUT_INVALID"
    assert calls["n"] == 3 and sleeps == [2.0, 4.0]


def test_vote_calls_three_times_and_propagates_failure(workdir):
    gw = ModelGateway(_settings(workdir))
    payloads = []
    for i in range(3):
        p = dict(OK_PAYLOAD, clause_id=f"vote-{i}")
        payloads.append(p)
    gw.set_mock_responses(payloads)
    results = asyncio.run(gw.vote(_call("2-01"), 3))
    assert [r.extraction.clause_id for r in results] == ["vote-0", "vote-1", "vote-2"]
    assert all(r.tokens_in == 0 and r.tokens_out == 0 for r in results)
    # 队列耗尽 → 任一票失败整轮抛 MODEL_UNAVAILABLE
    gw.set_mock_responses([OK_PAYLOAD, ModelUnavailable("down"), OK_PAYLOAD])
    with pytest.raises(ModelUnavailable):
        asyncio.run(gw.vote(_call(), 3))


def test_to_extraction_defaults_clamp_and_notes(workdir):
    gw = ModelGateway(_settings(workdir))
    ex = gw._to_extraction(_call("3-09"), {
        "verdict": "compliant", "confidence": 7, "evidence": [
            {"quote": "我们不会共享", "chunk_id": "c1", "note": "额外说明"},
            {"quote": "未经同意不会共享", "chunk_id": "c1", "note": "额外说明"},
        ],
    })
    assert ex.clause_id == "3-09" and ex.confidence == 1.0 and ex.reason_code == "OK"
    assert ex.notes == "额外说明"
    assert ex.evidence[0].declared is True and ex.evidence[0].confidence == 1.0
    ex2 = gw._to_extraction(_call("x"), {"verdict": "undetermined", "confidence": -3})
    assert ex2.confidence == 0.0 and ex2.reason_code == "AMBIGUOUS" and ex2.evidence == []
    assert ModelGateway._parse_content('```\n{"verdict":"compliant"}\n```') == {"verdict": "compliant"}
    with pytest.raises(ValueError):
        ModelGateway._parse_content("[]")
    with pytest.raises(ValueError):
        ModelGateway._parse_content("")
    with pytest.raises(ValueError):
        ModelGateway._check_payload({"verdict": "bogus"})
