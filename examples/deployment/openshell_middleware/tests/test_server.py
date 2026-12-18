# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import asyncio
import json
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import AsyncMock

import grpc
import pytest
import pytest_asyncio
from _proto import extension_pb2 as extension
from _proto import supervisor_middleware_pb2 as middleware
from _proto import supervisor_middleware_pb2_grpc as services
from server import MAX_BODY_BYTES, GuardrailsService

from nemoguardrails import Guardrails, RailsConfig

CAPABILITIES = (
    "openshell.supervisor-middleware.contract",
    "openshell.supervisor-middleware.http-hooks",
)
EXAMPLE = Path(__file__).resolve().parents[1]
BLOCKED_TEXT = "OPEN_SHELL_DEMO_DENY"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    for name in ("OPENAI_API_KEY", "NVIDIA_API_KEY", "NVIDIA_INFERENCE_KEY", "LIVE_TEST"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NEMO_GUARDRAILS_NO_USAGE_STATS", "1")
    monkeypatch.setenv("DO_NOT_TRACK", "1")
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")


@pytest_asyncio.fixture
async def rails():
    config = RailsConfig.from_path(str(EXAMPLE / "config"))
    async with Guardrails(config, require_iorails=True) as instance:
        yield instance


@asynccontextmanager
async def running(rails, *, timeout=0.5):
    server = grpc.aio.server(maximum_concurrent_rpcs=8)
    implementation = GuardrailsService(rails, timeout=timeout)
    services.add_SupervisorMiddlewareServicer_to_server(implementation, server)
    services.add_HttpHooksServicer_to_server(implementation, server)
    port = server.add_insecure_port("127.0.0.1:0")
    await server.start()
    try:
        async with grpc.aio.insecure_channel(f"127.0.0.1:{port}") as channel:
            yield (
                services.SupervisorMiddlewareStub(channel),
                services.HttpHooksStub(channel),
            )
    finally:
        await asyncio.wait_for(server.stop(0), timeout=2)


@pytest_asyncio.fixture
async def clients(rails):
    async with running(rails) as pair:
        yield pair


def peer(**overrides):
    fields = {
        "protocol_version": extension.ProtocolVersion(major=1, minor=0),
        "implementation_name": "test/gateway",
        "implementation_version": "1",
        "supported_capabilities": CAPABILITIES,
        "required_capabilities": CAPABILITIES,
    }
    fields.update(overrides)
    return extension.PeerMetadata(**fields)


def preflight(*, method="POST", path="/v1/chat/completions", query="", headers=None, **overrides):
    fields = {
        "request": middleware.HttpRequestPreflightHead(
            target=middleware.HttpRequestTarget(
                scheme="https", host="model.test", port=443, method=method, path=path, query=query
            ),
            headers=headers or [middleware.HttpHeader(name="content-type", value="application/json")],
        ),
        "phase": middleware.SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS,
        "permitted_body_modes": [middleware.HTTP_BODY_MODE_WHOLE_BODY],
        "limits": middleware.HttpBodyLimits(max_whole_body_bytes=MAX_BODY_BYTES),
        "context": middleware.RequestContext(sandbox_id="test-sandbox", request_id="test-request"),
    }
    fields.update(overrides)
    return middleware.HttpRequestHookEvent(preflight=middleware.HttpRequestHookPreflight(**fields))


def body(content="hello", **parameters):
    return json.dumps({"model": "example", "messages": [{"role": "user", "content": content}], **parameters}).encode()


async def inspect(hooks, payload, *, initial=None, trailers=()):
    initial = initial if initial is not None else preflight()
    call = hooks.EvaluateHttpRequestHook(timeout=2)
    await call.write(initial)
    selected = await call.read()
    assert selected.WhichOneof("result") == "preflight_result"
    selection = selected.preflight_result.inspect
    assert selection.WhichOneof("mode") == "whole_body"
    assert 0 < selection.whole_body.max_body_bytes <= min(MAX_BODY_BYTES, initial.preflight.limits.max_whole_body_bytes)
    await call.write(
        middleware.HttpRequestHookEvent(begin=middleware.HttpBegin(headers=initial.preflight.request.headers))
    )
    await call.write(
        middleware.HttpRequestHookEvent(whole_body=middleware.HttpWholeBody(data=payload, trailers=trailers))
    )
    await call.done_writing()
    result = await call.read()
    assert await call.read() is grpc.aio.EOF
    return result


def assert_denied(result, reason):
    assert result.WhichOneof("result") == "deny"
    assert result.deny.diagnostics.reason_code == reason
    assert BLOCKED_TEXT.encode() not in result.SerializeToString()


@pytest.mark.parametrize("minor", [0, 7])
async def test_discovery_and_configuration(clients, minor):
    control, _ = clients
    manifest = await control.Describe(
        middleware.MiddlewareDescribeRequest(
            gateway=peer(protocol_version=extension.ProtocolVersion(major=1, minor=minor))
        )
    )
    assert manifest.extension.protocol_version.major == 1
    assert len(manifest.bindings) == 1
    binding = manifest.bindings[0]
    assert binding.operation == middleware.SUPERVISOR_MIDDLEWARE_OPERATION_HTTP_REQUEST
    assert binding.phase == middleware.SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS
    assert binding.max_payload_bytes == MAX_BODY_BYTES
    assert set(manifest.extension.required_capabilities) == set(CAPABILITIES)
    assert not manifest.expected_audience
    assert (await control.ValidateConfig(middleware.ValidateConfigRequest())).valid
    invalid = middleware.ValidateConfigRequest()
    invalid.config.update({"config_path": "/untrusted/config"})
    assert not (await control.ValidateConfig(invalid)).valid


@pytest.mark.parametrize(
    "gateway",
    [
        None,
        extension.PeerMetadata(),
        peer(protocol_version=extension.ProtocolVersion(major=2)),
        peer(supported_capabilities=[CAPABILITIES[0]]),
        peer(required_capabilities=["test.unsupported"]),
    ],
    ids=["missing-metadata", "missing-version", "major-mismatch", "missing-capability", "unknown-required-capability"],
)
async def test_incompatible_peer_is_rejected(clients, gateway):
    control, _ = clients
    request = middleware.MiddlewareDescribeRequest()
    if gateway is not None:
        request.gateway.CopyFrom(gateway)
    with pytest.raises(grpc.aio.AioRpcError) as caught:
        await control.Describe(request)
    assert caught.value.code() is grpc.StatusCode.FAILED_PRECONDITION


async def test_allowed_streaming_request_stays_byte_for_byte_unchanged(clients):
    _, hooks = clients
    payload = b'{\n "messages": [{"role":"user","content":"hello"}], "model":"example", "stream":true\n}'
    result = await inspect(hooks, payload)
    assert result.WhichOneof("result") == "whole_body_result"
    assert result.whole_body_result.WhichOneof("body") == "unchanged"
    assert not result.whole_body_result.header_mutations
    assert not result.whole_body_result.trailer_mutations


async def test_real_guardrail_blocks(clients):
    _, hooks = clients
    assert_denied(await inspect(hooks, body(BLOCKED_TEXT)), "guardrail_denied")


@pytest.mark.parametrize(
    "payload",
    [
        b"not json",
        b'{"messages":[{"role":"user","content":"hello","content":"OPEN_SHELL_DEMO_DENY"}]}',
        b"[]",
        b'{"messages":[]}',
        body(""),
        body(None),
        body([{"type": "text", "text": "hello"}]),
        json.dumps({"messages": [{"role": "user", "content": BLOCKED_TEXT}, {"role": "user", "content": ""}]}).encode(),
    ],
    ids=[
        "malformed",
        "duplicate-field",
        "non-object",
        "missing-user",
        "empty",
        "null",
        "multimodal",
        "trailing-empty-user",
    ],
)
async def test_invalid_body_cannot_become_a_skipped_check(clients, payload):
    _, hooks = clients
    assert_denied(await inspect(hooks, payload), "invalid_body")


@pytest.mark.parametrize(
    "initial",
    [
        preflight(path="/v1/responses"),
        preflight(method="GET"),
        preflight(query="mode=unchecked"),
        preflight(headers=[middleware.HttpHeader(name="content-type", value="text/plain")]),
        preflight(
            headers=[
                middleware.HttpHeader(name="content-type", value="application/json"),
                middleware.HttpHeader(name="content-encoding", value="gzip"),
            ]
        ),
        preflight(permitted_body_modes=[middleware.HTTP_BODY_MODE_DUPLEX]),
        preflight(limits=middleware.HttpBodyLimits(max_whole_body_bytes=0)),
    ],
    ids=["route", "method", "query", "content-type", "encoding", "no-whole-body-mode", "zero-capacity"],
)
async def test_unsupported_request_is_refused_at_preflight(clients, initial):
    _, hooks = clients
    call = hooks.EvaluateHttpRequestHook(timeout=2)
    await call.write(initial)
    await call.done_writing()
    assert_denied(await call.read(), "unsupported_request")
    assert await call.read() is grpc.aio.EOF


async def test_real_rewrite_preserves_fields_and_removes_stale_integrity():
    text = "tell me about guardrails and every option they support, at length, in detail"
    config = RailsConfig.from_content(
        config={
            "models": [],
            "rails": {
                "input": {"flows": ["context bloat detection on input"]},
                "config": {"context_bloat_detection": {"max_chars": 40, "action": "truncate"}},
            },
        }
    )
    payload = json.loads(body(text, stream=True, temperature=0.25))
    payload["messages"].insert(0, {"role": "system", "content": "preserve this context"})
    headers = [
        middleware.HttpHeader(name="content-type", value="application/json"),
        middleware.HttpHeader(name="content-md5", value="obsolete"),
    ]
    async with Guardrails(config, require_iorails=True) as rails, running(rails) as (_, hooks):
        result = await inspect(
            hooks,
            json.dumps(payload).encode(),
            initial=preflight(headers=headers),
            trailers=[middleware.HttpHeader(name="content-digest", value="obsolete")],
        )
    assert result.WhichOneof("result") == "whole_body_result"
    changed = result.whole_body_result
    assert changed.WhichOneof("body") == "replacement"
    payload["messages"][-1]["content"] = text[:40]
    assert json.loads(changed.replacement) == payload
    assert "content-md5" in {mutation.remove.name for mutation in changed.header_mutations}
    assert "content-digest" in {mutation.remove.name for mutation in changed.trailer_mutations}


@pytest.mark.parametrize("before_preflight", [True, False])
async def test_out_of_order_body_is_rejected(clients, before_preflight):
    _, hooks = clients
    call = hooks.EvaluateHttpRequestHook(timeout=2)
    if not before_preflight:
        await call.write(preflight())
        assert (await call.read()).WhichOneof("result") == "preflight_result"
    await call.write(middleware.HttpRequestHookEvent(whole_body=middleware.HttpWholeBody(data=body())))
    assert_denied(await call.read(), "protocol_error")
    assert await call.read() is grpc.aio.EOF


@pytest.mark.parametrize("limit", [64, MAX_BODY_BYTES])
async def test_body_limit_is_enforced(clients, limit):
    _, hooks = clients
    initial = preflight(limits=middleware.HttpBodyLimits(max_whole_body_bytes=limit))
    assert_denied(await inspect(hooks, b" " * (limit + 1), initial=initial), "body_over_limit")


async def test_guardrails_error_is_fail_closed_without_leaking(rails, monkeypatch):
    monkeypatch.setattr(rails, "check_async", AsyncMock(side_effect=RuntimeError(BLOCKED_TEXT)))
    async with running(rails) as (_, hooks):
        assert_denied(await inspect(hooks, body()), "evaluation_error")


async def test_check_timeout_is_fail_closed_and_server_stops(rails, monkeypatch):
    async def slow_check(*args, **kwargs):
        await asyncio.sleep(10)

    monkeypatch.setattr(rails, "check_async", slow_check)
    async with running(rails, timeout=0.02) as (_, hooks):
        assert_denied(await inspect(hooks, body()), "timeout")


async def test_cancelled_exchange_does_not_prevent_the_next_request(clients):
    _, hooks = clients
    call = hooks.EvaluateHttpRequestHook(timeout=2)
    await call.write(preflight())
    assert (await call.read()).WhichOneof("result") == "preflight_result"
    assert call.cancel()
    assert await call.code() is grpc.StatusCode.CANCELLED
    result = await inspect(hooks, body())
    assert result.WhichOneof("result") == "whole_body_result"
