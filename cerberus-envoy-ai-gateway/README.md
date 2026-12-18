# Cerberus Envoy AI Gateway Bridge

A drop-in [Envoy AI Gateway](https://aigateway.envoyproxy.io) integration
for Cerberus: a small OTLP trace bridge that converts the gateway's LLM and
MCP telemetry into Cerberus events.

> [!WARNING]
> **Experimental (v1).** This bridge is new and not yet production-hardened —
> expect rough edges and breaking changes. There is also **no published
> container image yet**: you build and push it yourself (see Deployment below).

The Envoy AI Gateway extproc already emits OpenTelemetry traces for every
LLM call (OpenInference conventions: model, provider, token counts, optional
request/response content) and every MCP call (JSON-RPC method, tool name,
backend). Point that exporter at this bridge and the traffic shows up in
Cerberus — no gateway forking, no filters injected, no app changes.

```
client ──▶ Envoy AI Gateway ──▶ LLM providers / MCP servers
                 │ extproc (async OTLP traces)
                 ▼
        cerberus-envoy-ai-gateway          ◀── this package
                 │ batch POST /v1/ingest/batch
                 ▼
          Cerberus backend
```

Because trace export is asynchronous, the bridge is **never in the request
path**: if it's down, gateway traffic is unaffected.

## Status: **experimental (v1 scaffold)**

Working end-to-end: span decode → classify → map → sanitize/hash → batch
POST. Events are stored like any other Cerberus event, and MCP tool calls
feed tool discovery.

### Known gaps in v1

| Gap | Why |
|---|---|
| MCP tool **arguments** are not recorded by the gateway (re-confirmed on `main` @ `6722cca` — MCP spans carry only the tool name) | Discovery works at tool-name level: tool calls arrive with counts, errors and durations, but observed arguments stay empty. The mapper already probes candidate keys (`mcp.tool.arguments`, `mcp.request.arguments`, `mcp.request.argument.*`, `input.value`) so argument capture lights up if a future gateway version records them — re-check with `CERBERUS_DUMP_SPANS=true` after upgrades. **Partial workaround:** the *model's requested* arguments for a tool call are captured on the **LLM** event instead, under `body.output[].tool_calls[].arguments`, when `CERBERUS_CAPTURE_LLM_CONTENT` is on. Note these are what the model asked for, not what the server observed, and see the streamed-OpenAI row below. Full server-side argument observation requires `cerberus-mcp` on the MCP server itself. |
| LLM tool-call arguments for **streamed OpenAI** responses | Not currently captured. Anthropic (streaming included) and non-streamed OpenAI are unaffected. |
| `mcp_schema_report` / `input_schema` | Gateway spans don't carry `tools/list` response payloads (hook exists in `mapper_mcp.py` if that changes). Tool schemas come only from `cerberus-mcp`-instrumented servers. |
| `result_summary` for MCP calls | Tool results are not recorded in gateway spans. |
| `trace_id` does **not** correlate LLM events with MCP events | The gateway reads inbound trace context from **different carriers** on each path: the LLM path extracts W3C context from **HTTP headers**, the MCP path extracts it **only** from the JSON-RPC `params._meta` map (never from headers), and the gateway creates no shared parent linking them. A client that sets an HTTP `traceparent` — the normal case — therefore produces a parented LLM span and a **disconnected root MCP span with a different `trace_id`** (upstream envoyproxy/ai-gateway#1348). Both events still carry `custom_data.trace_id`, but only join if the MCP client also injects the same traceparent into `_meta`. **To correlate an agent's LLM and MCP activity, use `user_id`** — the MCP path falls back to the HTTP header for attribute mapping, so a header your app already sends on both (mapped via `OTEL_AIGW_SPAN_REQUEST_HEADER_ATTRIBUTES`) lands on both span types. That gives session/user-level correlation without any application changes. For a correlation key you don't want stored in the clear, `CERBERUS_HASH_ATTRIBUTES` carries it as a stable HMAC digest that still joins. |
| An unsampled upstream `traceparent` silently drops the request | The gateway's sampler is parent-based unless overridden, so an inbound `traceparent` ending `-00` makes it record **nothing** on whichever path reads that carrier — no attributes, no export, no event. This is worse than sending no traceparent at all (an absent parent always samples). Per the carrier split in the row above, that means a `-00` **HTTP header** drops LLM spans but leaves MCP spans untouched; only a `-00` in **`_meta`** drops those. Set `OTEL_TRACES_SAMPLER=always_on` as shown below; it restores capture on **both** paths and still inherits the upstream `trace_id`, so correlation is not the price of the fix. If your application samples traces at less than 100% and propagates context into the gateway, anything else will silently cost you that share of your AI traffic. Measured on aigw v0.7.0 and v1.0.0, identically on both: 3 requests per cell, every one dropped under the parent-based default and every one exported under `always_on`. That covers **sampling and trace-context behaviour only** — attribute names are still verified against v0.7.0 alone, so this is not a claim that v1.0.0 is supported generally. To re-check on a version bump, run `OTEL_TRACES_SAMPLER= ./run.sh` in one shell (it stays in the foreground), then in another: `./drive.sh --traceparent 00-11111111111111111111111111111111-2222222222222222-00`. Nothing reaching the stub ingest is the drop; re-run without the sampler override and the events appear. |
| Retry / backoff on ingest failures | At-most-once: failed batches are dropped and counted (matches flex-gateway v1). |
| Circuit breaker for sustained outages | Failures are logged + counted only. |
| OTLP/gRPC (port 4317) listener | v1 is OTLP/HTTP only — set `OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf` on the gateway extproc (the OTel default is gRPC and will otherwise export into the void). **In `aigw run` standalone mode use `OTEL_EXPORTER_OTLP_TRACES_PROTOCOL` instead**, plus `OTEL_LOGS_EXPORTER=none`: the CLI also autoconfigures OTEL logging from the generic variable and its log exporter is gRPC-only, so the generic form makes the gateway exit at startup with `OTEL logs support gRPC protocol only` (verified on v0.7.0). The Kubernetes extproc doesn't share that autoconfig path and is unaffected. |
| TTFT / inter-token latency | Only available in Envoy dynamic metadata (`io.envoy.ai_gateway`), not spans. A future access-log (ALS) tap can add it. |
| MCP client name/version | Not in gateway spans (sent as `null`). |
| Prometheus metrics for the bridge itself | `/stats` JSON only. |
| Hosted container image | Build it yourself (`make image`) and push to your registry. |
| Multi-replica dedup | Run **1 replica**; N replicas would each receive a share of spans (fine), but the OTel exporter load-balances — never fan the same endpoint into multiple bridges via a mesh that duplicates. |
| OTLP receiver is unauthenticated | Standard for in-cluster collectors, but the bridge signs everything it receives with your API key — the NetworkPolicy in `deploy/kubernetes/bridge.yaml` ships **active** (preset to `envoy-gateway-system`) so only the gateway can reach `:4318`; change its `namespaceSelector` if your proxy pods run elsewhere. Request bodies are capped at 16MB. |
| Backend support for the AI schemes | MCP and LLM events need a Cerberus backend that understands the `mcp://` and `llm://` schemes. That support shipped alongside this bridge, so there is no older backend to run against. One consequence worth knowing: Cerberus filters health-probe traffic by endpoint name, and these schemes are exempt, because the last path segment of an `mcp://` endpoint is a tool name and an MCP tool called `health` is real traffic. Ordinary HTTP health, ready and live probes are still filtered out, as they always have been. |
| HMAC key not re-fetched *after* startup | The key fetch retries transient failures (timeouts, connection errors, 5xx, 408/429) with exponential backoff at pod start, bounded by a total deadline (`CERBERUS_SECRET_FETCH_DEADLINE_MS`) so it can't outrun the `startupProbe` budget, so a briefly-unavailable backend no longer drops the bridge into raw-PII mode. But once startup finishes there is no background refresh: if the deadline is hit, every retry is exhausted, or the backend returned an auth/empty error (not retried), source IPs ship **unhashed** for the process lifetime until the pod restarts. |

## Configuration (environment variables)

| Variable | Required | Default | Purpose |
|---|:---:|---|---|
| `CERBERUS_INGEST_SERVICE` | ✓ | — | Cerberus backend URL. The bridge POSTs to `{value}/v1/ingest/batch`. Must be `https://` (see `CERBERUS_ALLOW_INSECURE_TRANSPORT`). |
| `CERBERUS_ALLOW_INSECURE_TRANSPORT` | | `false` | Since 0.2.0, the bridge refuses to start when `CERBERUS_INGEST_SERVICE` or `CERBERUS_BACKEND_URL` is plaintext `http://`, because the API key would travel unencrypted. Loopback hosts (`localhost`, `127.0.0.0/8`, `::1`) are always allowed. Set `true` only for local testing against a plaintext endpoint; the bridge then logs a warning at startup for each plaintext URL it accepts this way. |
| `CERBERUS_TOKEN` (or `CERBERUS_TOKEN_FILE`) | ✓ | — | Cerberus API key, sent as `X-API-Key`. |
| `CERBERUS_SECRET_KEY` | | unset | HMAC-SHA256 key for PII hashing. Inline alternative to `CERBERUS_BACKEND_URL`. |
| `CERBERUS_BACKEND_URL` | | unset | Must be `https://`, like the ingest URL. Fetch the HMAC key from `{value}/api/secret-key` at startup, with bounded retry (see the three `CERBERUS_SECRET_FETCH_*` knobs below). If the key can't be obtained, IPs are sent unhashed. |
| `CERBERUS_SECRET_FETCH_ATTEMPTS` | | `4` | Ceiling on key-fetch attempts for transient failures (connection error, timeout, 5xx, 408/429). Reached only when failures are fast — `CERBERUS_SECRET_FETCH_DEADLINE_MS` can stop the retries first, see below. |
| `CERBERUS_SECRET_FETCH_TIMEOUT_MS` | | `5000` | Per-attempt HTTP timeout for the key fetch. The last attempt is clamped to whatever is left of the deadline. |
| `CERBERUS_SECRET_FETCH_DEADLINE_MS` | | `10000` | Total wall-clock budget across all fetch attempts + backoff, and the bound that wins when it and the attempt count don't fit. The defaults can't run 4 × 5s of attempts inside 10s, so a backend that *hangs* gets ~2 attempts rather than 4 (one that fails fast, e.g. connection refused, gets all 4). This keeps startup from stalling for the full attempt budget chasing a key the bridge can run without; the give-up log line names which bound it hit. Raise both this and the deploy manifest's `startupProbe` allowance if you want the full attempt count against a slow backend. |
| `CERBERUS_CLIENT_IP_ATTRIBUTE` | | `http.client_ip` | Span attribute holding the client IP. Populate it via `OTEL_AIGW_SPAN_REQUEST_HEADER_ATTRIBUTES` (see below). First hop before any comma is used. |
| `CERBERUS_USER_ID_ATTRIBUTE` | | unset | Span attribute holding end-user identity (map a header like `x-user-id`). Required for per-end-user analytics. |
| `CERBERUS_SESSION_ID_ATTRIBUTE` | | unset | Span attribute holding the agent session id (map a header like `x-session-id`). Sets the event's top-level `session_id`, which Cerberus groups sessions and detections by; lets `CERBERUS_USER_ID_ATTRIBUTE` carry the end user instead. |
| `CERBERUS_USER_AGENT_ATTRIBUTE` | | `http.user_agent` | Span attribute holding the client User-Agent. |
| `CERBERUS_EXTRA_ATTRIBUTES` | | unset | Comma-separated span attributes to copy verbatim into `custom_data`, e.g. `tenant.id,request.id`. Keys are the attribute name with `.`/`-` turned into `_` (`tenant.id` → `custom_data.tenant_id`). A value is redacted (**best-effort**) when the flattened key **or any word-run in the attribute name** is a sensitive key: the name is split on every separator and case boundary, so `http.request.header.x-api-key`, `httpRequestHeaderAuthorization`, and `HTTPPrivateKey` are all caught. This is a safety net for the common spellings of a mis-selected credential, **not** a guarantee — a name with no internal boundary (`privatekey`) or a benign name holding a secret value is not caught, so don't select attributes that carry secrets. Values are truncated to 1024 chars; max 20 attributes. Byte-valued attributes are decoded to text rather than dropping the event. A mapping that collides with a key the bridge already sets (`trace_id`, `model`, …) is skipped and logged — gateway telemetry always wins. Pair with `OTEL_AIGW_SPAN_REQUEST_HEADER_ATTRIBUTES` to lift a header your app already sends onto **both** LLM and MCP spans, which is the supported way to correlate the two (see the `trace_id` known gap above). |
| `CERBERUS_HASH_ATTRIBUTES` | | unset | Same as `CERBERUS_EXTRA_ATTRIBUTES`, but each value is stored as an HMAC-SHA256 digest instead of verbatim — so events still **join** on it without the raw identifier ever reaching storage. Listing an attribute here captures it; you don't need to repeat it in `CERBERUS_EXTRA_ATTRIBUTES`. The digest is a keyed HMAC over the shared platform key, so the same identifier yields the same digest across LLM and MCP spans — which is what lets them join — and identifiers stay consistent platform-wide. Use it for correlation identifiers you'd rather not store verbatim, not for values that need to be kept secret. Hashing takes precedence over sensitive-name redaction — this is how you correlate on something like `corr.session_id`, which is otherwise redacted for having a sensitive-looking key. **If no HMAC key is available the value is redacted, never stored raw** — unlike `remote_addr`, which falls back to the unhashed IP. Note the flip side: every value then collapses to the same `[REDACTED]`, so **exclude that sentinel before treating an equal correlator as "same entity"**, or a keyless window reads as one join across unrelated traffic instead of as missing data. A key fetch that exhausts its retries is not re-attempted for the process lifetime, so that window can be the whole run. The two lists share the 20-attribute cap. |

> **Both lists reject attributes the bridge already reads** (`mcp.session.id`, `llm.system`, `http.user_agent`, whatever you set `CERBERUS_USER_ID_ATTRIBUTE` or `CERBERUS_SESSION_ID_ATTRIBUTE` to, …) with a startup error. The mappers copy those into `custom_data`, a top-level field, or the `endpoint` under their own names, so selecting one would leave the raw value beside the captured or hashed copy — and endpoint-embedded sources like `llm://{provider}/{model}` can't be pseudonymized at all without destroying the endpoint. Map your **own** header to a distinct attribute (`corr.session`, `tenant.id`) via `OTEL_AIGW_SPAN_REQUEST_HEADER_ATTRIBUTES` and select that. That is also the shape that correlates cleanly: your application sends the same header on its LLM and MCP calls, so the value lands on both span types.
| `CERBERUS_CAPTURE_LLM_CONTENT` | | `true` | Ship LLM prompts/completions in the event body (key-based redaction only — secrets inside free-form prompt text are NOT scrubbed). Needs the gateway to record content too (`OPENINFERENCE_HIDE_INPUTS/OUTPUTS` not `"true"`). Set to `false` to drop content. |
| `CERBERUS_CAPTURE_MCP_ARGUMENTS` | | `true` | Ship sanitized MCP tool/prompt arguments, which is what populates the observed arguments on a discovered tool. |
| `CERBERUS_BATCH_SIZE` | | `50` | Events per POST (server cap 1000). |
| `CERBERUS_FLUSH_INTERVAL_MS` | | `2000` | Flush cadence (min 100). |
| `CERBERUS_QUEUE_CAPACITY` | | `10000` | Bounded queue; drop-on-full with counter. Memory ≈ capacity × ~2–10KB. |
| `CERBERUS_MAX_EVENT_BYTES` | | `57344` | Per-event cap, sized to leave headroom under the ingest API's own per-event limit. Oversized events shed content, then drop. |
| `CERBERUS_MCP_SERVER_FALLBACK` | | `envoy-ai-gateway` | MCP server name when the backend attribute is absent from spans. |
| `CERBERUS_LISTEN_PORT` | | `4318` | OTLP/HTTP listen port. |
| `CERBERUS_LOG_LEVEL` | | `info` | `debug` / `info` / `warning` / `error`. |
| `CERBERUS_DUMP_SPANS` | | `false` | **Dev only.** Print every decoded span as JSON (may include prompt content — never enable in production). |

## Setup

```bash
make venv    # uv venv + editable install with dev extras
make test    # pytest (golden mapper tests, pipeline, sink-vs-stub-ingest)
make lint    # ruff + black --check
```

## Deployment (Kubernetes)

1. **Deploy the bridge** — in
   [`deploy/kubernetes/bridge.yaml`](./deploy/kubernetes/bridge.yaml), edit
   the Secret (API key) and the Deployment env + image (`CERBERUS_INGEST_SERVICE`,
   `CERBERUS_BACKEND_URL`, your pushed image) — four CHANGE-ME values. The file
   also ships an **active NetworkPolicy** preset to the standard
   `envoy-gateway-system` namespace; if your gateway proxy pods run elsewhere,
   update its `namespaceSelector` or the bridge will receive no spans. Then:

   ```bash
   kubectl apply -f deploy/kubernetes/bridge.yaml
   ```

2. **Point the gateway's extproc at it** — add the env vars from
   [`deploy/ai-gateway/extproc-env.yaml`](./deploy/ai-gateway/extproc-env.yaml)
   to the AI Gateway extproc:

   ```yaml
   - name: OTEL_EXPORTER_OTLP_ENDPOINT
     value: http://cerberus-bridge.cerberus.svc.cluster.local:4318
   - name: OTEL_EXPORTER_OTLP_PROTOCOL
     value: http/protobuf        # REQUIRED — OTel defaults to gRPC
   - name: OTEL_TRACES_EXPORTER
     value: otlp
   - name: OTEL_METRICS_EXPORTER
     value: none
   - name: OTEL_TRACES_SAMPLER
     value: always_on   # not parentbased_* — an unsampled upstream traceparent would drop the request
   - name: OTEL_AIGW_SPAN_REQUEST_HEADER_ATTRIBUTES
     value: "x-forwarded-for:http.client_ip,x-user-id:user.id,user-agent:http.user_agent"
   # Let content into spans so the bridge can capture it (the default).
   # Set both to "true" + CERBERUS_CAPTURE_LLM_CONTENT=false to suppress it.
   - name: OPENINFERENCE_HIDE_INPUTS
     value: "false"
   - name: OPENINFERENCE_HIDE_OUTPUTS
     value: "false"
   ```

   How to inject them depends on how you installed the gateway — in order
   of preference (verify against your chart version):
   - **Helm values** for `oci://docker.io/envoyproxy/ai-gateway-helm`
     (extproc env-var values, e.g. `extProc.extraEnvVars`);
   - the **`GatewayConfig`** CRD's extproc Kubernetes spec, when exposed;
   - escape hatch: `kubectl set env` on the extproc workload.

   > **Header mapping on Helm/Kubernetes:** `OTEL_AIGW_SPAN_REQUEST_HEADER_ATTRIBUTES`
   > only applies to standalone `aigw run`. For chart installs set the controller
   > value `controller.spanRequestHeaderAttributes` (older charts:
   > `controller.requestHeaderAttributes`) to the same mapping, or spans arrive
   > without `http.client_ip`/`user.id`/`http.user_agent` and events show
   > `remote_addr="unknown"`.

   If you already export gateway traces to your own collector, keep doing
   that — add an OTel Collector fan-out and point one exporter here.

3. **(Optional) per-end-user analytics** — make sure an upstream auth layer
   populates the user header you mapped (`x-user-id` above) and set
   `CERBERUS_USER_ID_ATTRIBUTE=user.id` on the bridge.

### Standalone mode (`aigw run`, no Kubernetes)

The gateway's CLI runs the full data plane locally and honors the same
OTel env vars as process environment. Useful for kicking the tires —
see [Playground](#playground-local-end-to-end).

## Playground (local end-to-end)

`playground/` boots the whole chain locally: a stub Cerberus ingest, a mock
OpenAI-compatible LLM, a mock MCP server, the bridge (docker compose), and —
if the `aigw` binary is installed (`go install
github.com/envoyproxy/ai-gateway/cmd/aigw@latest`) — a standalone Envoy AI
Gateway on `:1975` wired to all of them (`OPENAI_BASE_URL` → mock LLM,
`--mcp-config playground/mcp-servers.json` → mock MCP).

```bash
make run            # docker compose up + aigw run (see playground/run.sh)
playground/drive.sh # send one chat completion + one MCP tools/call
```

Success looks like the stub ingest printing one `llm_chat_completion` event
and one `mcp_tool_call` event with a 64-hex-char hashed `source_ip` and
`[REDACTED]` sensitive argument values.

Without `aigw`, `drive.sh --direct` POSTs pre-recorded OTLP payloads straight
to the bridge so you can still verify bridge → ingest behavior.

## Verification end-to-end

```bash
# Drive traffic through your gateway
curl -s http://<gateway>/v1/chat/completions \
     -H 'Content-Type: application/json' \
     -d '{"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]}'

# Bridge accepted and shipped it?
curl -s http://<bridge>:4318/stats | jq
# {"queued": 0, "events_llm": 1, ..., "posted": 1, "post_failures": 0,
#  "server_accepted": 1, "server_skipped": 0}
```

Then check the Cerberus dashboard for your client: an `llm://...` endpoint
event, and for MCP traffic rows in MCP discovery. The event's `remote_addr`
should be a 64-char lowercase hex digest (HMAC-SHA256) when a secret key is
configured. A growing `server_skipped` means the ingest server is filtering
events (see known gaps).

`events_llm` / `events_mcp` count events **enqueued** for delivery, not raw
spans seen — under queue pressure they exclude `dropped_oversize` and
`dropped_queue_full`. Full accounting: `spans_ignored + spans_filtered +
dropped_oversize + dropped_queue_full + events_llm + events_mcp` = spans received.

## Privacy

- Source IPs are normalized (`normalize_ip`) and pseudonymized with
  HMAC-SHA256 (`hash_pii`) **in the bridge**, before anything is queued
  (shipped as `remote_addr`, the backend's field name).
- MCP arguments and LLM content pass through `cerberus_core.sanitize_dict`,
  redacting `SENSITIVE_KEYS` (passwords, tokens, api keys, …). **Redaction is
  key-based only**: secrets embedded in free-form prompt/completion text are
  NOT scrubbed. LLM content is captured **by default** — set
  `CERBERUS_CAPTURE_LLM_CONTENT=false` where free-text secrets are a concern.
- Client-controlled header fields (`user_agent`, `user_id`) and error strings
  are length-capped so an oversized header can't push events over the size
  limit (which would silently suppress that client's telemetry).
- LLM prompt/completion content is **captured by default**: the bridge ships it
  (`CERBERUS_CAPTURE_LLM_CONTENT=true`) and the recommended gateway env records
  it. Content is key-redacted and truncated, not free-text-scrubbed. To disable,
  set `CERBERUS_CAPTURE_LLM_CONTENT=false` on the bridge **and**
  `OPENINFERENCE_HIDE_INPUTS/OUTPUTS=true` on the gateway.
- Events carry no credentials: the ingest server derives the client from the
  `X-API-Key` header.

## Parity note

Unlike `cerberus-flex-gateway` (a Rust **port** of the sanitization logic,
policed by `parity-fixtures/`), this package **imports** `cerberus-core`
directly — there is no second implementation to drift, so it needs no parity
runner. If you change `SENSITIVE_KEYS` in cerberus-core, this bridge picks
it up by version bump.

## Layout

```
cerberus-envoy-ai-gateway/
├── pyproject.toml
├── Makefile
├── Dockerfile
├── src/cerberus_envoy_ai_gateway/
│   ├── app.py            # FastAPI: POST /v1/traces, /health /ready /stats
│   ├── cli.py            # console entrypoint
│   ├── config.py         # CERBERUS_* env config
│   ├── otlp.py           # OTLP/HTTP decode (protobuf + JSON)
│   ├── classify.py       # span → LLM | MCP | ignore
│   ├── mapper_llm.py     # LLM span → CoreData event
│   ├── mapper_mcp.py     # MCP span → MCPEventData event (+schema-report hook)
│   ├── spanfields.py     # shared attribute/timestamp helpers
│   ├── pipeline.py       # sanitize (cerberus-core), hash PII, size caps
│   ├── queue.py          # bounded queue, drop-on-full
│   ├── sink.py           # batch POST /v1/ingest/batch
│   └── secret.py         # startup HMAC key fetch
├── deploy/
│   ├── kubernetes/bridge.yaml       # Secret + Deployment + Service
│   └── ai-gateway/extproc-env.yaml  # gateway-side env block
├── playground/           # local end-to-end harness (aigw standalone)
└── tests/                # golden OTLP fixtures + unit/integration tests
```

## Architecture references

- **Internal design / maintainer guide: [ARCHITECTURE.md](./ARCHITECTURE.md)** — data flow, why an OTLP bridge, module map, the span→event mapping spec, and the cross-repo backend contract.
- Envoy AI Gateway tracing: <https://aigateway.envoyproxy.io/docs/capabilities/observability/tracing>
- MCP gateway: <https://aigateway.envoyproxy.io/docs/capabilities/mcp/>
- Span attribute sources (gateway code): `internal/tracing/openinference/`,
  `internal/tracing/mcp.go` in <https://github.com/envoyproxy/ai-gateway>
