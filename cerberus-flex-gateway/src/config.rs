// Typed Config wrapper for the policy.
//
// `cargo anypoint config-gen` (invoked via `make build-asset-files`)
// produces a sibling `src/generated/config.rs` with the same field set
// derived from `definition/gcl.yaml` — but every non-required field is
// `Option<T>` and gcl.yaml `default:` values are not propagated to the
// Rust struct. This module duplicates the field set with proper types
// and serde defaults so the rest of the policy can use ergonomic typed
// values (e.g. `config.batch_size: u32` rather than `Option<i64>`).
// The generated module is still compiled in via `mod generated;` in
// lib.rs because it provides the `#[pdk::hl::entrypoint_flex]` init
// hook the PDK runtime depends on.
//
// Field names are camelCase in YAML and snake_case here; serde maps via
// `rename_all = "camelCase"`.

use serde::Deserialize;

use crate::pii_rules::PiiPatternConfig;
use crate::sanitize::REDACTED;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    /// Cerberus backend URL. Declared as `format: service` in
    /// `definition/gcl.yaml` — Flex Gateway registers an Envoy cluster
    /// for this URL at policy load and the PDK hands us a `Service`
    /// handle bound to it. Required for outbound dispatch from the
    /// WASM filter (proxy-wasm `dispatch_http_call` only accepts
    /// registered cluster names).
    #[serde(deserialize_with = "pdk::serde::deserialize_service")]
    pub ingest_service: pdk::hl::Service,

    /// Cerberus API key. Sent as the X-API-Key header on outbound
    /// requests; the server resolves client_id from the key.
    pub token: String,

    /// Optional. HMAC-SHA256 key for PII hashing.
    pub secret_key: Option<String>,

    /// Optional. Cerberus backend to fetch the HMAC key from at startup.
    /// Declared as `format: service` in `definition/gcl.yaml` so Flex
    /// Gateway registers an Envoy cluster for it at policy load and hands
    /// us a `Service` handle — required for the init-time outbound GET,
    /// since proxy-wasm `dispatch_http_call` only accepts registered
    /// cluster names (a runtime-manufactured `Service` is never wired up).
    #[serde(default, deserialize_with = "pdk::serde::deserialize_service_opt")]
    pub backend_url: Option<pdk::hl::Service>,

    /// Allow `ingestService` / `backendUrl` to use a plaintext scheme to
    /// a non-loopback host. Default: false — such a config is refused at
    /// load, since the API key and events would travel unencrypted.
    /// For local testing only.
    #[serde(default)]
    pub allow_insecure_transport: bool,

    /// Header to read client IP from. Default: X-Forwarded-For.
    #[serde(default = "default_client_ip_header")]
    pub client_ip_header: String,

    /// Optional. Header to read end-user identity from.
    pub user_id_header: Option<String>,

    /// Optional. Allowlist of request header names to capture
    /// (case-insensitive). Empty/unset = capture all headers.
    pub capture_headers: Option<Vec<String>>,

    /// Optional. Extra key names (case-insensitive) whose values are
    /// redacted in query params and JSON bodies — additive to the
    /// built-in SENSITIVE_KEYS floor.
    pub custom_sensitive_keys: Option<Vec<String>>,

    /// Optional. Customer regex scrubbing rules applied to query params
    /// and JSON bodies. Compiled once at policy load; invalid rules
    /// fail policy load. See pii_rules.rs.
    pub custom_pii_patterns: Option<Vec<PiiPatternConfig>>,

    /// Optional glob allowlist.
    pub capture_paths: Option<Vec<String>>,

    /// Optional glob denylist.
    pub exclude_paths: Option<Vec<String>>,

    /// Fraction of capturable traffic to sample. Default: 1.0 (all).
    #[serde(default = "default_sample_rate")]
    pub sample_rate: f64,

    /// Sampling unit when sampleRate < 1: "session" (default —
    /// deterministic keyed decision per session/identity, identical on
    /// every replica; see sampler.rs) or "request" (independent
    /// per-request coin, the pre-0.5.0 behavior). Unknown values warn
    /// and fall back to "session" in PolicyContext::new — a typo in
    /// this knob must not take capture down.
    #[serde(default = "default_sample_by")]
    pub sample_by: String,

    /// Optional. Extra request headers to use as the session sampling
    /// key when no MCP session id is present (e.g. traceparent,
    /// X-Conversation-Id). Checked in order; first present header
    /// wins. The value is used in memory only — never shipped.
    pub session_key_header: Option<Vec<String>>,

    /// Buffer + sanitize JSON request bodies. Default: true.
    #[serde(default = "default_capture_request_body")]
    pub capture_request_body: bool,

    /// Capture request bodies detected as LLM/AI prompt content.
    /// Default: true — AI/LLM request bodies are captured and sanitized
    /// like any other JSON body (customPiiPatterns value rules reach
    /// inside prompt text). Set to false to withhold prompt content
    /// entirely (detected LLM/AI traffic then ships its event without
    /// the body). MCP (JSON-RPC) bodies are never treated as AI content.
    #[serde(default = "default_capture_ai_content")]
    pub capture_ai_content: bool,

    /// Observe response bodies (application/json + text/event-stream).
    /// Default: false — opt-in first; the response stream is never even
    /// opened when off. Read-only tap: the response the client receives
    /// is never modified, buffered, or delayed.
    #[serde(default)]
    pub capture_response_body: bool,

    /// Allowlist of RESPONSE header names to capture (case-insensitive)
    /// into the event's `response_headers` map. Unlike captureHeaders,
    /// this is a pure opt-in: empty = capture no response headers.
    /// Default: ["mcp-session-id"] — the session correlator stateful
    /// APIs (e.g. MCP) assign in a response and clients echo on
    /// subsequent requests. Sanitization applies as for request headers.
    #[serde(default = "default_capture_response_headers")]
    pub capture_response_headers: Vec<String>,

    /// First N bytes of a response body retained. Default: 24576.
    #[serde(default = "default_response_head_bytes")]
    pub response_head_bytes: u32,

    /// Rolling last N bytes of a response body retained. Default: 16384.
    /// The tail is where SSE terminal events / usage live, hence
    /// generous relative to typical response tails.
    #[serde(default = "default_response_tail_bytes")]
    pub response_tail_bytes: u32,

    /// Max events per outbound batch. Default: 50.
    #[serde(default = "default_batch_size")]
    pub batch_size: u32,

    /// Flush interval in milliseconds. Default: 2000.
    #[serde(default = "default_flush_interval_ms")]
    pub flush_interval_ms: u32,

    /// Per-worker queue capacity. Default: 10000.
    #[serde(default = "default_queue_capacity")]
    pub queue_capacity: u32,

    /// Log verbosity. Default: info.
    /// TODO(v1.1): wire this through to PDK's logger. As of PDK 1.8.0
    /// there is no public API to set per-policy log verbosity at
    /// runtime — the gateway pod's global LOG_LEVEL env var dominates.
    /// We accept the field anyway so config remains forward-compatible.
    #[serde(default = "default_log_level")]
    #[allow(dead_code)]
    pub log_level: String,
}

fn default_client_ip_header() -> String {
    "X-Forwarded-For".to_string()
}
fn default_sample_rate() -> f64 {
    1.0
}
fn default_sample_by() -> String {
    "session".to_string()
}
fn default_capture_request_body() -> bool {
    true
}
fn default_capture_ai_content() -> bool {
    true
}
fn default_capture_response_headers() -> Vec<String> {
    vec!["mcp-session-id".to_string()]
}
fn default_response_head_bytes() -> u32 {
    24_576
}
fn default_response_tail_bytes() -> u32 {
    16_384
}
fn default_batch_size() -> u32 {
    50
}
fn default_flush_interval_ms() -> u32 {
    2000
}
fn default_queue_capacity() -> u32 {
    10_000
}
fn default_log_level() -> String {
    "info".to_string()
}

// ---------------------------------------------------------------------
// Config parsing
// ---------------------------------------------------------------------

/// Top-level config properties whose values must never reach a log
/// line, as named on the wire (camelCase). Both are declared
/// `security:sensitive` in definition/gcl.yaml.
const SENSITIVE_CONFIG_KEYS: [&str; 2] = ["token", "secretKey"];

/// Parse the policy configuration handed to us at init.
///
/// The error for a rejected config names the problem — unknown or
/// missing field, type mismatch, JSON syntax error, each with serde's
/// line/column — but never includes the configuration itself: it
/// carries `token` and `secretKey`, and the PDK runtime writes a failed
/// configure to the gateway log at Error level. See
/// [`redact_parse_error`] for the value scrubbing on top of that.
///
/// A config that parses is also refused when `ingestService` or
/// `backendUrl` would send the API key and events unencrypted (see
/// [`require_secure`]).
pub fn parse(bytes: &[u8]) -> anyhow::Result<Config> {
    let config = serde_json::from_slice::<Config>(bytes).map_err(|err| {
        anyhow::anyhow!(
            "cerberus-flex-gateway: failed to parse config: {}",
            redact_parse_error(bytes, &err)
        )
    })?;
    let allow = config.allow_insecure_transport;
    require_secure(&config.ingest_service, "ingestService", allow)?;
    if let Some(backend) = config.backend_url.as_ref() {
        require_secure(backend, "backendUrl", allow)?;
    }
    Ok(config)
}

// ---------------------------------------------------------------------
// Plaintext transport refusal
// ---------------------------------------------------------------------

/// Config setting that permits plaintext to a non-loopback host, as
/// named in the refusal message.
const INSECURE_TRANSPORT_OPT_IN: &str = "allowInsecureTransport: true";

/// Refuse a service URL that would send the API key and events
/// unencrypted.
///
/// A URL with no host is refused as not a valid URL whatever its scheme
/// and whatever `allow`, so that check runs first. Then `https` and
/// `wss` (case-insensitive) pass; any other scheme passes only for a
/// loopback host or when `allow` is true. The error names the setting,
/// the scheme and the host — never the full URL, so userinfo, paths and
/// query strings are not echoed into the log — and suggests the secure
/// scheme matching the refused one.
///
/// The PDK's URI parser already rejects an empty authority (`http://`,
/// `https:///x`, `http://user@`) while deserializing; what reaches here
/// without a host is an authority that is only userinfo, a port or empty
/// brackets, such as `https://:8443` or `http://[]`.
fn require_secure(service: &pdk::hl::Service, setting: &str, allow: bool) -> anyhow::Result<()> {
    if authority_host(service.uri().authority()).is_empty() {
        return Err(anyhow::anyhow!(
            "cerberus-flex-gateway: {setting} is not a valid URL. Use a well-formed \
             https:// or wss:// URL."
        ));
    }
    let Some((scheme, host)) = plaintext_remote(service) else {
        return Ok(());
    };
    if allow {
        return Ok(());
    }
    let hint = secure_hint(&scheme);
    Err(anyhow::anyhow!(
        "cerberus-flex-gateway: {setting} uses {scheme}:// to {host}, which would send your \
         Cerberus API key and events unencrypted. Use {hint}. To allow this for \
         local testing, set {INSECURE_TRANSPORT_OPT_IN}."
    ))
}

/// Warnings for the service URLs that [`parse`] accepted only because
/// `allowInsecureTransport` is true: one per plaintext URL to a
/// non-loopback host. Each names the setting, scheme and host only.
/// Logged once at policy load.
pub fn insecure_transport_warnings(config: &Config) -> Vec<String> {
    if !config.allow_insecure_transport {
        return Vec::new();
    }
    [
        ("ingestService", Some(&config.ingest_service)),
        ("backendUrl", config.backend_url.as_ref()),
    ]
    .into_iter()
    .filter_map(|(setting, service)| {
        let (scheme, host) = plaintext_remote(service?)?;
        Some(format!(
            "{setting} uses {scheme}:// to {host} because {INSECURE_TRANSPORT_OPT_IN} is set: \
             the Cerberus API key and events travel unencrypted. Use this only for local \
             testing."
        ))
    })
    .collect()
}

/// The lowercased scheme and host of a service URL that is plaintext to
/// a non-loopback host; `None` for `https`/`wss` or a loopback host.
fn plaintext_remote(service: &pdk::hl::Service) -> Option<(String, String)> {
    let uri = service.uri();
    let scheme = uri.scheme().to_ascii_lowercase();
    if scheme == "https" || scheme == "wss" {
        return None;
    }
    let host = authority_host(uri.authority());
    if is_loopback_host(host) {
        return None;
    }
    Some((scheme, host.to_ascii_lowercase()))
}

/// The secure scheme to suggest in place of a refused plaintext one.
fn secure_hint(scheme: &str) -> &'static str {
    match scheme {
        "http" => "https://",
        "ws" => "wss://",
        _ => "https:// or wss://",
    }
}

/// The host of a URI authority (`[userinfo@]host[:port]`), with the
/// userinfo and port dropped and IPv6 brackets removed.
fn authority_host(authority: &str) -> &str {
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host_port)| host_port);
    match host_port.strip_prefix('[') {
        Some(bracketed) => bracketed
            .split_once(']')
            .map_or(bracketed, |(host, _)| host),
        None => host_port
            .split_once(':')
            .map_or(host_port, |(host, _)| host),
    }
}

/// True for exactly `localhost` (case-insensitive), any address in
/// `127.0.0.0/8`, and `::1` (bracketed or not). Names that merely start
/// with or contain a loopback value, such as `localhost.example.com` or
/// `127.0.0.1.nip.io`, are not loopback.
fn is_loopback_host(host: &str) -> bool {
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Render a config deserialization error for logging.
///
/// serde's type-mismatch messages quote the offending value
/// (``invalid type: integer `1234`, expected a string``), so a
/// wrongly-typed `token` or `secretKey` would otherwise land in the
/// log verbatim. The values of the sensitive top-level properties are
/// therefore replaced with the redaction sentinel wherever they occur
/// in the message, both as serde renders strings (Debug-escaped and
/// quoted) and raw. JSON syntax errors carry only positions, never
/// content, so there is nothing to scrub when the config isn't
/// parseable at all.
///
/// Also used by the toolchain-generated init hook in
/// `src/generated/config.rs` (patched in by
/// `scripts/redact_generated_config.sh` during `make build-asset-files`).
pub fn redact_parse_error(bytes: &[u8], err: &serde_json::Error) -> String {
    let mut message = err.to_string();
    for value in sensitive_config_values(bytes) {
        // Quoted/escaped form first so the raw form doesn't leave a
        // stray pair of quotes behind.
        for needle in [format!("{value:?}"), value] {
            message = message.replace(&needle, REDACTED);
        }
    }
    message
}

/// String renderings of the sensitive top-level properties present in
/// `bytes`, if it parses as a JSON object at all. Non-string values
/// (the type-mismatch case) render as their JSON text, which is how
/// serde quotes them.
fn sensitive_config_values(bytes: &[u8]) -> Vec<String> {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(bytes)
    else {
        return Vec::new();
    };
    SENSITIVE_CONFIG_KEYS
        .iter()
        .filter_map(|key| map.get(*key))
        .map(|value| match value {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .filter(|s| !s.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Stand-ins for the sensitive fields so the scrubbing can be
    // exercised on serde errors of any shape, independent of the full
    // Config. The parse-failure path is also covered end to end by
    // pipeline_tests::config_parse_failure_does_not_log_sensitive_values.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Probe {
        token: String,
        #[serde(rename = "secretKey")]
        secret_key: Option<String>,
    }

    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct NumericProbe {
        token: u32,
    }

    fn redacted<T: serde::de::DeserializeOwned>(json: &str) -> String {
        let err = match serde_json::from_str::<T>(json) {
            Ok(_) => panic!("probe config must be rejected"),
            Err(err) => err,
        };
        redact_parse_error(json.as_bytes(), &err)
    }

    #[test]
    fn unknown_field_names_the_field_not_the_values() {
        let msg = redacted::<Probe>(r#"{"token":"tok-4f9a","secretKey":"sk-77c1","tokn":"x"}"#);
        assert!(msg.contains("unknown field `tokn`"), "{msg}");
        assert!(
            !msg.contains("tok-4f9a") && !msg.contains("sk-77c1"),
            "{msg}"
        );
    }

    #[test]
    fn wrongly_typed_token_is_scrubbed() {
        // A digits-only token in Local-mode YAML arrives as a JSON
        // number; serde's message quotes it.
        let msg = redacted::<Probe>(r#"{"token":81234567}"#);
        assert!(msg.contains("invalid type"), "{msg}");
        assert!(!msg.contains("81234567"), "{msg}");
        assert!(msg.contains(REDACTED), "{msg}");
    }

    #[test]
    fn wrongly_typed_secret_key_is_scrubbed() {
        let msg = redacted::<Probe>(r#"{"token":"tok-4f9a","secretKey":true}"#);
        assert!(msg.contains("invalid type"), "{msg}");
        assert!(!msg.contains("true") && !msg.contains("tok-4f9a"), "{msg}");
    }

    #[test]
    fn string_quoted_by_serde_is_scrubbed_including_escapes() {
        // serde renders strings Debug-escaped: a token containing a
        // quote or backslash must still be found and replaced.
        let msg = redacted::<NumericProbe>(r#"{"token":"tok\"q\\z"}"#);
        assert!(msg.contains("invalid type"), "{msg}");
        assert!(!msg.contains("tok"), "{msg}");
        assert!(msg.contains(&format!("string {REDACTED}")), "{msg}");
    }

    #[test]
    fn syntax_error_carries_no_config_content() {
        let msg = redacted::<Probe>(r#"{"token":"tok-4f9a","secretKey":"#);
        assert!(!msg.contains("tok-4f9a"), "{msg}");
    }

    // -----------------------------------------------------------------
    // Plaintext transport refusal
    // -----------------------------------------------------------------

    fn accepted(json: &str) {
        if let Err(err) = parse(json.as_bytes()) {
            panic!("config must be accepted: {json}: {err:#}");
        }
    }

    fn refusal(json: &str) -> String {
        match parse(json.as_bytes()) {
            Ok(_) => panic!("config must be refused: {json}"),
            Err(err) => format!("{err:#}"),
        }
    }

    fn ingest_config(url: &str) -> String {
        format!(r#"{{"ingestService":"{url}","token":"test-api-key"}}"#)
    }

    /// The whole refusal error for a plaintext URL to a remote host.
    fn refused_message(setting: &str, scheme: &str, host: &str, hint: &str) -> String {
        format!(
            "cerberus-flex-gateway: {setting} uses {scheme}:// to {host}, which would send \
             your Cerberus API key and events unencrypted. Use {hint}. To allow this for \
             local testing, set allowInsecureTransport: true."
        )
    }

    #[test]
    fn parse_refuses_http_ingest_to_remote_host() {
        let msg =
            refusal(r#"{"ingestService":"http://ingest.example.com","token":"t0k-must-not-log"}"#);
        assert_eq!(
            msg,
            refused_message("ingestService", "http", "ingest.example.com", "https://")
        );
        assert!(!msg.contains("t0k-must-not-log"), "{msg}");
    }

    #[test]
    fn refusal_hint_matches_the_refused_scheme() {
        // The PDK's URI parser rejects ws:// before this check runs, so
        // the ws → wss:// hint is covered by secure_hint_per_scheme.
        for (url, scheme, hint) in [
            ("http://ingest.example.com", "http", "https://"),
            ("HTTP://ingest.example.com", "http", "https://"),
            ("h2://ingest.example.com", "h2", "https:// or wss://"),
        ] {
            let msg = refusal(&ingest_config(url));
            let expected = format!(
                "cerberus-flex-gateway: ingestService uses {scheme}:// to ingest.example.com, \
                 which would send your Cerberus API key and events unencrypted. Use {hint}. \
                 To allow this for local testing, set allowInsecureTransport: true."
            );
            assert_eq!(msg, expected, "{url}");
        }
    }

    #[test]
    fn secure_hint_per_scheme() {
        assert_eq!(secure_hint("http"), "https://");
        assert_eq!(secure_hint("ws"), "wss://");
        assert_eq!(secure_hint("h2"), "https:// or wss://");
        assert_eq!(secure_hint("ftp"), "https:// or wss://");
    }

    #[test]
    fn parse_refuses_localhost_userinfo_lookalike() {
        // `localhost` here is the userinfo; the host is ingest.example.com.
        let msg = refusal(&ingest_config("http://localhost@ingest.example.com"));
        assert_eq!(
            msg,
            refused_message("ingestService", "http", "ingest.example.com", "https://")
        );
        assert!(!msg.contains("localhost@"), "{msg}");
    }

    fn opt_in_warnings(json: &str) -> Vec<String> {
        match parse(json.as_bytes()) {
            Ok(config) => insecure_transport_warnings(&config),
            Err(err) => panic!("config must be accepted: {json}: {err:#}"),
        }
    }

    #[test]
    fn opt_in_warns_for_each_plaintext_remote_url() {
        let warnings = opt_in_warnings(
            r#"{"ingestService":"http://user:hunter2@ingest.example.com/?k=v","backendUrl":"h2://backend.example.com","token":"test-api-key","allowInsecureTransport":true}"#,
        );
        assert_eq!(
            warnings,
            vec![
                "ingestService uses http:// to ingest.example.com because \
                 allowInsecureTransport: true is set: the Cerberus API key and events travel \
                 unencrypted. Use this only for local testing."
                    .to_string(),
                "backendUrl uses h2:// to backend.example.com because \
                 allowInsecureTransport: true is set: the Cerberus API key and events travel \
                 unencrypted. Use this only for local testing."
                    .to_string(),
            ]
        );
        for warning in &warnings {
            assert!(
                !warning.contains("hunter2") && !warning.contains("user:") && !warning.contains("k=v"),
                "{warning}"
            );
        }
    }

    #[test]
    fn opt_in_is_silent_for_loopback_and_secure_urls() {
        assert!(opt_in_warnings(
            r#"{"ingestService":"http://127.0.0.1:9089","backendUrl":"http://localhost:8080","token":"test-api-key","allowInsecureTransport":true}"#,
        )
        .is_empty());
        assert!(opt_in_warnings(
            r#"{"ingestService":"https://ingest.example.com","backendUrl":"https://ingest.example.com","token":"test-api-key","allowInsecureTransport":true}"#,
        )
        .is_empty());
    }

    #[test]
    fn no_warning_without_opt_in() {
        assert!(opt_in_warnings(&ingest_config("http://[::1]:8080")).is_empty());
        assert!(opt_in_warnings(&ingest_config("https://ingest.example.com")).is_empty());
    }

    #[test]
    fn parse_accepts_https_ingest() {
        accepted(&ingest_config("https://ingest.example.com"));
        // The scheme check is case-insensitive.
        accepted(&ingest_config("HTTPS://ingest.example.com:8443"));
        accepted(
            r#"{"ingestService":"https://ingest.example.com","backendUrl":"https://ingest.example.com","token":"test-api-key"}"#,
        );
    }

    #[test]
    fn parse_accepts_http_loopback() {
        for url in [
            "http://localhost:8080",
            "http://LOCALHOST",
            "http://127.0.0.1:9089",
            "http://127.10.20.30",
            "http://[::1]:8080",
        ] {
            accepted(&ingest_config(url));
        }
        accepted(
            r#"{"ingestService":"https://ingest.example.com","backendUrl":"http://localhost:8080","token":"test-api-key"}"#,
        );
    }

    #[test]
    fn parse_accepts_http_with_opt_in() {
        accepted(
            r#"{"ingestService":"http://ingest.example.com","backendUrl":"http://ingest.example.com","token":"test-api-key","allowInsecureTransport":true}"#,
        );
    }

    #[test]
    fn parse_refuses_http_backend_url() {
        let msg = refusal(
            r#"{"ingestService":"https://ingest.example.com","backendUrl":"http://ingest.example.com","token":"test-api-key"}"#,
        );
        assert_eq!(
            msg,
            refused_message("backendUrl", "http", "ingest.example.com", "https://")
        );
    }

    #[test]
    fn parse_refuses_lookalike_hosts() {
        for url in ["http://localhost.example.com", "http://127.0.0.1.nip.io"] {
            let msg = refusal(&ingest_config(url));
            assert!(msg.contains("allowInsecureTransport"), "{url}: {msg}");
        }
    }

    #[test]
    fn parse_refuses_non_loopback_ip_and_other_plaintext_schemes() {
        for (url, scheme, host, hint) in [
            ("http://10.0.0.5:8080", "http", "10.0.0.5", "https://"),
            ("http://0.0.0.0", "http", "0.0.0.0", "https://"),
            (
                "http://[2001:db8::1]:8080",
                "http",
                "2001:db8::1",
                "https://",
            ),
            (
                "HTTP://Ingest.Example.com",
                "http",
                "ingest.example.com",
                "https://",
            ),
            (
                "h2://ingest.example.com",
                "h2",
                "ingest.example.com",
                "https:// or wss://",
            ),
        ] {
            let msg = refusal(&ingest_config(url));
            assert_eq!(
                msg,
                refused_message("ingestService", scheme, host, hint),
                "{url}"
            );
        }
    }

    #[test]
    fn parse_error_omits_userinfo_and_query() {
        let msg = refusal(&ingest_config(
            "http://user:hunter2@ingest.example.com/?k=v",
        ));
        assert_eq!(
            msg,
            refused_message("ingestService", "http", "ingest.example.com", "https://")
        );
        assert!(
            !msg.contains("hunter2") && !msg.contains("user:") && !msg.contains("k=v"),
            "{msg}"
        );
    }

    fn opt_in_config(setting: &str, url: &str, allow: bool) -> String {
        let ingest = if setting == "ingestService" {
            url
        } else {
            "https://ingest.example.com"
        };
        let backend = if setting == "backendUrl" {
            format!(r#","backendUrl":"{url}""#)
        } else {
            String::new()
        };
        format!(
            r#"{{"ingestService":"{ingest}"{backend},"token":"test-api-key","allowInsecureTransport":{allow}}}"#
        )
    }

    /// URLs the PDK parses as a `Service` (the authority is not empty)
    /// but that name no host, so they reach [`require_secure`].
    const HOSTLESS_URLS: [&str; 8] = [
        "http://:8080",
        "http://:",
        "https://:8443",
        "HTTPS://:8443",
        "h2://:80",
        "http://user@:8080",
        "https://user:hunter2@:8443/?k=v",
        "http://[]",
    ];

    #[test]
    fn hostless_url_is_invalid_whatever_scheme_or_opt_in() {
        // The host check runs before the secure-scheme and opt-in
        // shortcuts, so neither https nor allowInsecureTransport lets a
        // URL without a host through.
        let mut wrong = Vec::new();
        for setting in ["ingestService", "backendUrl"] {
            let expected = format!(
                "cerberus-flex-gateway: {setting} is not a valid URL. Use a well-formed \
                 https:// or wss:// URL."
            );
            for url in HOSTLESS_URLS {
                for allow in [false, true] {
                    let got = match parse(opt_in_config(setting, url, allow).as_bytes()) {
                        Ok(_) => "accepted".to_string(),
                        Err(err) => format!("{err:#}"),
                    };
                    if got != expected {
                        wrong.push(format!("{setting}={url} allow={allow}: {got}"));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn pdk_rejects_empty_authority_before_require_secure() {
        // The PDK's URI parser refuses these while deserializing, so they
        // never reach require_secure. Pinned here so a PDK upgrade that
        // starts accepting one is caught: it would then need a case in
        // hostless_url_is_invalid_whatever_scheme_or_opt_in.
        for url in [
            "http://",
            "https://",
            "HTTPS://",
            "h2://",
            "http:///x",
            "https:///x",
            "http://?k=v",
            "https://#frag",
            "http://user@",
            "https://user:pw@",
            "wss://",
            "ws://",
        ] {
            for allow in [false, true] {
                let msg = refusal(&opt_in_config("ingestService", url, allow));
                assert!(
                    msg.starts_with("cerberus-flex-gateway: failed to parse config: "),
                    "{url} allow={allow}: {msg}"
                );
                assert!(!msg.contains("is not a valid URL"), "{url}: {msg}");
            }
        }
    }

    /// `make build-asset-files` regenerates src/generated/config.rs and
    /// then runs scripts/redact_generated_config.sh over it. Guard
    /// against a regeneration (or toolchain bump) that skips the script
    /// and brings the config echo back.
    #[test]
    fn generated_init_hook_does_not_echo_config() {
        let generated = include_str!("generated/config.rs");
        assert!(
            !generated.contains("from_utf8_lossy"),
            "generated init hook echoes the configuration; run scripts/redact_generated_config.sh"
        );
        assert!(
            generated.contains("crate::config::redact_parse_error"),
            "generated init hook must report parse errors through config::redact_parse_error"
        );
    }
}
