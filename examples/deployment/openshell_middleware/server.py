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

"""Request-only OpenShell middleware using Guardrails in the same process."""

import argparse
import asyncio
import json
import signal
from pathlib import Path

import grpc
from _proto import extension_pb2 as extension
from _proto import supervisor_middleware_pb2 as middleware
from _proto import supervisor_middleware_pb2_grpc as middleware_grpc

from nemoguardrails import Guardrails, RailsConfig
from nemoguardrails.rails.llm.options import RailStatus, RailType

MAX_BODY_BYTES = 262144
CAPABILITIES = (
    "openshell.supervisor-middleware.contract",
    "openshell.supervisor-middleware.http-hooks",
)
_INTEGRITY_HEADERS = frozenset({"content-md5", "content-digest", "repr-digest", "digest", "etag"})


def _deny(reason_code: str) -> middleware.HttpRequestHookResult:
    return middleware.HttpRequestHookResult(
        deny=middleware.HttpDenial(diagnostics=middleware.MiddlewareDiagnostics(reason_code=reason_code))
    )


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError("Non-finite JSON number")


def _preflight_result(preflight: middleware.HttpRequestHookPreflight) -> middleware.HttpRequestHookResult:
    target = preflight.request.target
    headers = preflight.request.headers
    content_types = [h.value.split(";", 1)[0].strip().lower() for h in headers if h.name.lower() == "content-type"]
    encodings = [h.value.strip().lower() for h in headers if h.name.lower() == "content-encoding"]
    if (
        preflight.phase != middleware.SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS
        or preflight.config.fields
        or target.method != "POST"
        or target.path != "/v1/chat/completions"
        or target.query
        or content_types != ["application/json"]
        or encodings not in ([], ["identity"])
        or middleware.HTTP_BODY_MODE_WHOLE_BODY not in preflight.permitted_body_modes
        or not preflight.limits.max_whole_body_bytes
    ):
        return _deny("unsupported_request")
    limit = min(MAX_BODY_BYTES, preflight.limits.max_whole_body_bytes)
    if preflight.HasField("declared_body_bytes") and preflight.declared_body_bytes > limit:
        return _deny("body_over_limit")
    return middleware.HttpRequestHookResult(
        preflight_result=middleware.HttpPreflightResult(
            inspect=middleware.HttpInspect(whole_body=middleware.HttpWholeBodyMode(max_body_bytes=limit))
        )
    )


class GuardrailsService(middleware_grpc.SupervisorMiddlewareServicer, middleware_grpc.HttpHooksServicer):
    def __init__(self, rails: Guardrails, *, timeout: float = 5.0):
        self.rails = rails
        self.timeout = timeout

    async def Describe(self, request, context):
        peer = request.gateway
        if (
            not request.HasField("gateway")
            or not peer.HasField("protocol_version")
            or peer.protocol_version.major != 1
            or not peer.implementation_name
            or not peer.implementation_version
            or not set(CAPABILITIES).issubset(peer.supported_capabilities)
            or not set(peer.required_capabilities).issubset(CAPABILITIES)
        ):
            await context.abort(grpc.StatusCode.FAILED_PRECONDITION, "Incompatible protocol metadata")
        return middleware.MiddlewareManifest(
            name="example/nemoguardrails",
            bindings=[
                middleware.MiddlewareBinding(
                    operation=middleware.SUPERVISOR_MIDDLEWARE_OPERATION_HTTP_REQUEST,
                    phase=middleware.SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS,
                    max_payload_bytes=MAX_BODY_BYTES,
                )
            ],
            extension=extension.PeerMetadata(
                protocol_version=extension.ProtocolVersion(major=1, minor=0),
                implementation_name="example/nemoguardrails",
                implementation_version="0.1.0",
                supported_capabilities=CAPABILITIES,
                required_capabilities=CAPABILITIES,
            ),
        )

    async def ValidateConfig(self, request, context):
        valid = not request.config.fields
        return middleware.ValidateConfigResponse(
            valid=valid, reason="" if valid else "This example accepts only an empty configuration"
        )

    async def EvaluateHttpRequestHook(self, request_iterator, context):
        remaining = context.time_remaining()
        timeout = self.timeout if remaining is None else min(self.timeout, remaining)
        try:
            async with asyncio.timeout(timeout):
                first = await anext(request_iterator)
                if first.WhichOneof("event") != "preflight":
                    yield _deny("protocol_error")
                    return
                selection = _preflight_result(first.preflight)
                yield selection
                if selection.WhichOneof("result") == "deny":
                    return
                begin = await anext(request_iterator)
                if begin.WhichOneof("event") != "begin":
                    yield _deny("protocol_error")
                    return
                body = await anext(request_iterator)
                if body.WhichOneof("event") != "whole_body":
                    yield _deny("protocol_error")
                    return
                limit = selection.preflight_result.inspect.whole_body.max_body_bytes
                if len(body.whole_body.data) > limit:
                    yield _deny("body_over_limit")
                    return
                yield await self._check_body(body.whole_body, begin.begin.headers, limit)
        except StopAsyncIteration:
            yield _deny("protocol_error")
        except TimeoutError:
            yield _deny("timeout")
        except Exception:
            # Do not expose exception text: checks can include request content in errors.
            yield _deny("evaluation_error")

    async def _check_body(self, body, headers, limit):
        try:
            payload = json.loads(
                body.data.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant
            )
        except (ValueError, UnicodeError, RecursionError):
            return _deny("invalid_body")
        if not isinstance(payload, dict):
            return _deny("invalid_body")
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages or any(not isinstance(m, dict) for m in messages):
            return _deny("invalid_body")
        user = next((m for m in reversed(messages) if m.get("role") == "user"), None)
        if user is None or not isinstance(user.get("content"), str) or not user["content"].strip():
            return _deny("invalid_body")
        result = await self.rails.check_async(messages, rail_types=[RailType.INPUT])
        if result.status == RailStatus.BLOCKED:
            return _deny("guardrail_denied")
        if result.status == RailStatus.PASSED:
            return middleware.HttpRequestHookResult(
                whole_body_result=middleware.HttpWholeBodyResult(unchanged=middleware.HttpUnchanged())
            )
        if result.status != RailStatus.MODIFIED:
            return _deny("evaluation_error")
        user["content"] = result.content
        replacement = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        if len(replacement) > limit:
            return _deny("body_over_limit")
        return middleware.HttpRequestHookResult(
            whole_body_result=middleware.HttpWholeBodyResult(
                replacement=replacement,
                header_mutations=self._integrity_removals(headers),
                trailer_mutations=self._integrity_removals(body.trailers),
            )
        )

    @staticmethod
    def _integrity_removals(headers):
        return [
            middleware.HeaderMutation(remove=middleware.RemoveHeader(name=name))
            for name in sorted({h.name.lower() for h in headers} & _INTEGRITY_HEADERS)
        ]


async def serve(bind: str, config_path: Path, timeout: float) -> None:
    config = RailsConfig.from_path(str(config_path))
    if not config.rails.input.flows:
        raise ValueError("Configure at least one input rail before starting this service")
    stopped = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stopped.set)
    async with Guardrails(config, require_iorails=True) as rails:
        server = grpc.aio.server(
            maximum_concurrent_rpcs=16,
            options=[
                ("grpc.max_receive_message_length", MAX_BODY_BYTES + 262144),
                ("grpc.max_send_message_length", MAX_BODY_BYTES + 262144),
            ],
        )
        service = GuardrailsService(rails, timeout=timeout)
        middleware_grpc.add_SupervisorMiddlewareServicer_to_server(service, server)
        middleware_grpc.add_HttpHooksServicer_to_server(service, server)
        if not server.add_insecure_port(bind):
            raise OSError("Could not bind middleware listener")
        await server.start()
        print(f"Guardrails middleware ready on {bind}; unauthenticated local development only", flush=True)
        try:
            await stopped.wait()
        finally:
            await server.stop(grace=1)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1:50051")
    parser.add_argument("--config", type=Path, default=Path(__file__).parent / "config")
    parser.add_argument("--timeout", type=float, default=5.0, help="Maximum hook exchange duration in seconds")
    parser.add_argument(
        "--allow-insecure-development",
        action="store_true",
        required=True,
        help="Acknowledge this service has no TLS or caller authentication",
    )
    args = parser.parse_args()
    if not 0 < args.timeout <= 30:
        parser.error("--timeout must be greater than zero and no more than 30 seconds")
    asyncio.run(serve(args.bind, args.config, args.timeout))


if __name__ == "__main__":
    main()
