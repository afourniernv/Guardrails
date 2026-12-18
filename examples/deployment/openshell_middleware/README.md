# Guardrails through OpenShell middleware

Run Guardrails in a Python gRPC service outside the OpenShell sandbox. OpenShell
calls it before adding provider credentials and forwarding a model request.
Guardrails checks the input; OpenShell allows, edits, or blocks the request.

## Coverage

The service checks the **last user message's text** in buffered JSON requests to
`POST /v1/chat/completions`. It does not check system messages, earlier turns,
tool results, responses, or WebSockets. Requests with `stream: true` are supported,
but response chunks are not inspected.

Allowed requests stay byte-for-byte unchanged. Edits preserve other JSON fields
and remove stale body-integrity headers and trailers. Unsupported traffic, empty
or non-string user content, invalid input, check failures, and timeouts are refused.

The included regex rail blocks `OPEN_SHELL_DEMO_DENY`. This is a test rule, not a
general safety classifier. No model, API key, Relay, or Guardrails HTTP server is
needed.

## Install and generate bindings

Use Python 3.11–3.13 and uv. From this example directory:

```shell
uv sync --locked --group proto --group test
```

The OpenShell SDK does not include middleware server bindings. Generate them
from a checkout at `dff5c7f7a4204177803e47ae3af75353709905c9`; the generator
verifies the revision and requires clean protocol files.

```shell
OPENSHELL_SOURCE=/absolute/path/to/pinned/openshell
uv run --locked --group proto python generate_proto.py \
  --openshell-source "$OPENSHELL_SOURCE"
```

Dependencies and generated files stay local to this example. Guardrails is loaded
from this checkout.

## Start the middleware

```shell
NEMO_GUARDRAILS_NO_USAGE_STATS=1 uv run --locked python server.py \
  --allow-insecure-development
```

The default listener is `127.0.0.1:50051`. The gateway and supervisor must be able
to reach it. Adjust `--bind` and the address in `gateway.toml` for your driver.

**Local development only:** there is no TLS or caller authentication. Keep it on
a trusted local network; `0.0.0.0` exposes it beyond loopback. Production requires
TLS, gateway signing, and service-side token verification, not just HTTPS.

## Attach it in OpenShell

Start the recording fixture in another terminal:

```shell
uv run --locked python tests/fixture.py
```

It returns synthetic OpenAI-shaped responses and records bodies at `GET /requests`
without authentication. Use only test data. Its `--bind` and `--port` options
default to `127.0.0.1:18081`.

1. With the middleware running, add `gateway.toml` to your gateway configuration
   and restart the gateway. Registration does not start the service.
2. Adjust host, port, and executable path in `policy.yaml`, then create a sandbox:

```shell
openshell sandbox create --name guardrails-example \
  --policy /absolute/path/to/policy.yaml
```

Inside the sandbox:

```shell
curl -i http://host.openshell.internal:18081/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"example","messages":[{"role":"user","content":"hello"}]}'

curl -i http://host.openshell.internal:18081/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"example","messages":[{"role":"user","content":"OPEN_SHELL_DEMO_DENY"}]}'
```

Expect 200 for the first request and 403 for the second. From the host, check
`curl http://127.0.0.1:18081/requests`: only the first body should appear.
`openshell logs guardrails-example` shows the middleware decision.

Middleware selection is host-wide; L7 policy separately restricts the method and
path. Middleware cannot grant network access. OpenShell adds provider credentials
after checking, though request content may contain other sensitive data. If the
service is unavailable, gateway discovery fails at startup or affected requests
are blocked after startup.

## Run tests

```shell
uv run --locked --group test pytest tests -q
```

These tests use local gRPC and built-in rails, including a modifying rail. They
run separately from root `make test` and require generated bindings.

The service limits bodies to 256 KiB and concurrent RPCs to 16. `--timeout` bounds
the async exchange, not CPU-bound regex work or all ongoing rail computation.
Keep patterns simple. Model-backed checks need separate resource and cancellation
testing.

References: [OpenShell middleware](https://docs.nvidia.com/openshell/latest/extensibility/supervisor-middleware)
and [Guardrails Python APIs](https://docs.nvidia.com/nemo/guardrails/latest/run-guardrailed-inference/using-python-apis/overview).
