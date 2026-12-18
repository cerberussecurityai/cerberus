// Cross-implementation parity test runner.
//
// Reads YAML fixtures from ../parity-fixtures/ (sibling to this crate
// at the repo root) and asserts that this crate's sanitization
// primitives produce the same outputs as the other Cerberus
// implementations.
//
// `make sync-fixtures` creates `tests/fixtures -> ../../parity-fixtures`,
// which lets this file reference the fixtures via a stable relative path
// even when `cargo test` is run from a workspace root.
//
// These tests detect drift between the various Cerberus implementations
// of the shared sanitization contract.
//
// See parity-fixtures/README.md for the fixture format.

use std::path::PathBuf;

use serde::Deserialize;

use cerberus_flex_gateway::__test_exports::{
    content_type_is_json, hash_pii, is_sensitive_header_lower, keyed_decision, normalize_ip,
    parse_config, sanitize_value, sanitize_value_with, CompiledPiiRules, PathFilter,
    PiiPatternConfig,
};

fn fixtures_dir() -> PathBuf {
    // Prefer the symlink populated by `make sync-fixtures`; fall back
    // to walking up from CARGO_MANIFEST_DIR for direct `cargo test` runs
    // outside the Makefile's lifecycle.
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let symlinked = manifest.join("tests").join("fixtures");
    if symlinked.exists() {
        return symlinked;
    }
    manifest.parent().unwrap().join("parity-fixtures")
}

fn load<T: for<'de> Deserialize<'de>>(filename: &str) -> Vec<T> {
    let path = fixtures_dir().join(filename);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("missing fixture {}: {}", path.display(), e));
    let doc: FixtureDoc<T> = serde_yaml::from_str(&text)
        .unwrap_or_else(|e| panic!("malformed fixture {}: {}", path.display(), e));
    doc.cases
}

#[derive(Deserialize)]
struct FixtureDoc<T> {
    cases: Vec<T>,
}

// ============================================================================
// sanitize_dict
// ============================================================================

#[derive(Deserialize)]
struct SanitizeCase {
    name: String,
    input: serde_json::Value,
    expected: serde_json::Value,
}

#[test]
fn parity_sanitize_dict() {
    let cases: Vec<SanitizeCase> = load("sanitize_dict.yaml");
    for case in cases {
        let actual = sanitize_value(case.input.clone());
        assert_eq!(
            actual, case.expected,
            "case {:?}: got {:?}, expected {:?}",
            case.name, actual, case.expected
        );
    }
}

// ============================================================================
// normalize_ip
// ============================================================================

#[derive(Deserialize)]
struct NormalizeIpCase {
    name: String,
    input: Option<String>,
    expected: Option<String>,
}

#[test]
fn parity_normalize_ip() {
    let cases: Vec<NormalizeIpCase> = load("normalize_ip.yaml");
    for case in cases {
        // Python's normalize_ip(None) → None. Rust port deals in &str
        // so the None case is handled at the call site (lib.rs); for
        // the parity runner we treat null as "skip — not applicable".
        let Some(input) = case.input.as_deref() else {
            assert!(
                case.expected.is_none(),
                "case {:?}: null input must have null expected",
                case.name
            );
            continue;
        };
        let actual = normalize_ip(input);
        let expected = case.expected.clone().unwrap_or_default();
        assert_eq!(
            actual, expected,
            "case {:?}: got {:?}, expected {:?}",
            case.name, actual, expected
        );
    }
}

// ============================================================================
// hash_pii
// ============================================================================

#[derive(Deserialize)]
struct HashPiiInput {
    value: Option<String>,
    secret_key: String,
}

#[derive(Deserialize)]
struct HashPiiCase {
    name: String,
    input: HashPiiInput,
    expected: Option<String>,
}

#[test]
fn parity_hash_pii() {
    let cases: Vec<HashPiiCase> = load("hash_pii.yaml");
    for case in cases {
        match (&case.input.value, &case.expected) {
            (None, None) => {
                // The Rust port doesn't expose a None input — the call
                // site short-circuits. Nothing to assert here; skip.
            }
            (Some(value), Some(expected)) => {
                let actual = hash_pii(value, &case.input.secret_key);
                assert_eq!(
                    &actual, expected,
                    "case {:?}: got {:?}, expected {:?}",
                    case.name, actual, expected
                );
            }
            _ => panic!(
                "case {:?}: malformed fixture (input/expected null mismatch)",
                case.name
            ),
        }
    }
}

// ============================================================================
// content_type
// ============================================================================

#[derive(Deserialize)]
struct ContentTypeCase {
    name: String,
    content_type: String,
    expected_capture: bool,
}

#[test]
fn parity_content_type() {
    let cases: Vec<ContentTypeCase> = load("content_type.yaml");
    for case in cases {
        let actual = content_type_is_json(Some(&case.content_type));
        assert_eq!(
            actual, case.expected_capture,
            "case {:?}: matches={}, expected={}",
            case.name, actual, case.expected_capture
        );
    }
}

// ============================================================================
// sensitive_headers
// ============================================================================

#[derive(Deserialize)]
struct SensitiveHeaderCase {
    name: String,
    header: String,
    expected_sensitive: bool,
}

/// Translate Python's WSGI key form (`HTTP_X_API_KEY`) to the wire-form
/// the Rust sanitizer sees from Envoy (`x-api-key`). Returns None for
/// inputs that aren't in canonical Python WSGI form — those test
/// Python-specific encoding quirks and don't translate to Rust.
fn python_wsgi_to_wire_name(s: &str) -> Option<String> {
    let rest = s.strip_prefix("HTTP_")?;
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
        return None;
    }
    Some(rest.to_ascii_lowercase().replace('_', "-"))
}

#[test]
fn parity_sensitive_headers() {
    let cases: Vec<SensitiveHeaderCase> = load("sensitive_headers.yaml");
    let mut covered = 0;
    for case in cases {
        // Skip cases that exercise Python's WSGI-encoding casing quirks
        // (e.g. lowercase `http_authorization`, bare `AUTHORIZATION`).
        // The shared contract is "is this header name in the sensitive
        // set"; the encoding layer is per-implementation.
        let Some(rust_form) = python_wsgi_to_wire_name(&case.header) else {
            continue;
        };
        let actual = is_sensitive_header_lower(&rust_form);
        assert_eq!(
            actual, case.expected_sensitive,
            "case {:?}: header={:?} (rust form {:?}) sensitive={}, expected={}",
            case.name, case.header, rust_form, actual, case.expected_sensitive
        );
        covered += 1;
    }
    // Sanity check: don't silently turn into a no-op if all cases get
    // skipped by the translator.
    assert!(covered > 0, "no sensitive_headers cases survived translation");
}

// ============================================================================
// custom_pii_rules (Rust-only for now — flex-gateway ships the feature
// first; the fixture is the contract cerberus-core must match when the
// Python integrations adopt it)
// ============================================================================

#[derive(Deserialize)]
struct CustomPiiRulesCase {
    name: String,
    #[serde(default)]
    custom_sensitive_keys: Vec<String>,
    // Deserializes straight into the crate's config struct — the fixture
    // rule shape IS the policy-config rule shape.
    #[serde(default)]
    patterns: Vec<PiiPatternConfig>,
    #[serde(default)]
    secret_key: Option<String>,
    input: serde_json::Value,
    expected: serde_json::Value,
}

#[test]
fn parity_custom_pii_rules() {
    let cases: Vec<CustomPiiRulesCase> = load("custom_pii_rules.yaml");
    for case in cases {
        let (rules, _warnings) =
            CompiledPiiRules::compile(&case.custom_sensitive_keys, &case.patterns)
                .unwrap_or_else(|e| panic!("case {:?}: rule compile failed: {}", case.name, e));
        let actual =
            sanitize_value_with(case.input.clone(), &rules, case.secret_key.as_deref());
        assert_eq!(
            actual, case.expected,
            "case {:?}: got {:?}, expected {:?}",
            case.name, actual, case.expected
        );
    }
}

// ============================================================================
// path_filter (Rust-only — no Python equivalent)
// ============================================================================

#[derive(Deserialize)]
struct PathFilterCase {
    name: String,
    endpoint: String,
    capture_paths: Vec<String>,
    exclude_paths: Vec<String>,
    expected: bool,
}

#[test]
fn parity_path_filter() {
    let cases: Vec<PathFilterCase> = load("path_filter.yaml");
    for case in cases {
        let pf = PathFilter::compile(&case.capture_paths, &case.exclude_paths)
            .unwrap_or_else(|e| panic!("case {:?}: glob compile failed: {}", case.name, e));
        let actual = pf.should_capture(&case.endpoint);
        assert_eq!(
            actual, case.expected,
            "case {:?}: got {}, expected {}",
            case.name, actual, case.expected
        );
    }
}

// ============================================================================
// sample_decision (Rust-only for now — flex-gateway ships session
// sampling first; the fixture is the contract other integrations must
// match if they adopt the same rule)
// ============================================================================

#[derive(Deserialize)]
struct SampleDecisionInput {
    key_material: String,
    domain: String,
    key: String,
    epoch: Option<u64>,
    rate: f64,
}

#[derive(Deserialize)]
struct SampleDecisionExpected {
    /// Decimal string: the hash exercises the full u64 range and some
    /// YAML parsers mangle integers above 2⁶³.
    hash: String,
    keep: bool,
}

#[derive(Deserialize)]
struct SampleDecisionCase {
    name: String,
    input: SampleDecisionInput,
    expected: SampleDecisionExpected,
}

#[test]
fn parity_sample_decision() {
    let cases: Vec<SampleDecisionCase> = load("sample_decision.yaml");
    for case in cases {
        let (hash, keep) = keyed_decision(
            &case.input.key_material,
            &case.input.domain,
            &case.input.key,
            case.input.epoch,
            case.input.rate,
        );
        assert_eq!(
            hash.to_string(),
            case.expected.hash,
            "case {:?}: decision hash mismatch",
            case.name
        );
        assert_eq!(
            keep, case.expected.keep,
            "case {:?}: keep={}, expected={}",
            case.name, keep, case.expected.keep
        );
    }
}

// ============================================================================
// transport (the plaintext-transport refusal: cerberus_core.require_secure_url
// in Python, config::parse's check of ingestService here)
// ============================================================================

#[derive(Deserialize)]
struct TransportInput {
    url: String,
    allow_insecure: bool,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum TransportOutcome {
    Ok,
    Refused,
    Invalid,
}

#[derive(Deserialize)]
struct TransportCase {
    name: String,
    input: TransportInput,
    expected: TransportOutcome,
}

/// Load a minimal config with the URL as `ingestService`, the way the
/// policy checks it at load, and classify the result. The PDK's own URI
/// parse error counts as `invalid`, like a URL that parses but has no
/// host.
fn transport_outcome(url: &str, allow_insecure: bool) -> TransportOutcome {
    let config = serde_json::json!({
        "ingestService": url,
        "token": "parity-test-token",
        "allowInsecureTransport": allow_insecure,
    });
    let message = match parse_config(config.to_string().as_bytes()) {
        Ok(_) => return TransportOutcome::Ok,
        Err(err) => format!("{err:#}"),
    };
    if message.starts_with("cerberus-flex-gateway: ingestService is not a valid URL. ")
        || message.starts_with("cerberus-flex-gateway: failed to parse config: Error parsing ")
    {
        TransportOutcome::Invalid
    } else if message.starts_with("cerberus-flex-gateway: ingestService uses ") {
        TransportOutcome::Refused
    } else {
        panic!("unexpected config error for {url:?}: {message}")
    }
}

#[test]
fn parity_transport() {
    let cases: Vec<TransportCase> = load("transport.yaml");
    for case in cases {
        let actual = transport_outcome(&case.input.url, case.input.allow_insecure);
        assert_eq!(
            actual, case.expected,
            "case {:?}: url={:?} allow_insecure={}",
            case.name, case.input.url, case.input.allow_insecure
        );
    }
}

// Header iteration / multi-value handling and full event JSON round-trips
// are not covered by parity-fixtures/ — they require harness state that
// only PDK's UnitTestBuilder provides. Those live in src/pipeline_tests.rs
// (in-crate, since the harness needs the private `configure` entrypoint).
