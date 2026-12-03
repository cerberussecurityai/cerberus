"""Tests for cerberus_core transport security checks."""

import logging

import pytest
from cerberus_core.transport import (
    InsecureTransportError,
    is_loopback_host,
    parse_flag,
    require_secure_url,
)

SETTING = "CERBERUS_CONFIG['ws_url']"
OPT_IN = "CERBERUS_ALLOW_INSECURE_TRANSPORT=true"
INVALID_URL_MESSAGE = (
    f"{SETTING} is not a valid URL. Use a well-formed https:// or wss:// URL."
)
TRANSPORT_LOGGER = "cerberus_core.transport"


def _check(url, **kwargs):
    require_secure_url(url, setting=SETTING, opt_in=OPT_IN, **kwargs)


def _refused_message(scheme, host, hint):
    return (
        f"{SETTING} uses {scheme}:// to {host}, which would send your "
        f"Cerberus API key and events unencrypted. Use {hint}. "
        f"To allow this for local testing, set {OPT_IN}."
    )


def _transport_warnings(caplog):
    return [
        r for r in caplog.records
        if r.name == TRANSPORT_LOGGER and r.levelno == logging.WARNING
    ]


@pytest.mark.parametrize(
    "url",
    [
        "wss://api.example.com/ws/events",
        "https://api.example.com",
        "HTTPS://API.EXAMPLE.COM",
    ],
)
def test_secure_schemes_pass(url):
    _check(url)


def test_plaintext_remote_refused():
    # The message names the host only: lowercased, without port or path.
    with pytest.raises(InsecureTransportError) as exc:
        _check("ws://API.Example.com:8001/ws/events?x=1")
    assert str(exc.value) == _refused_message("ws", "api.example.com", "wss://")


def test_error_is_value_error():
    assert issubclass(InsecureTransportError, ValueError)


def test_exact_message():
    with pytest.raises(InsecureTransportError) as exc:
        _check("ws://api.example.com/ws/events")
    assert str(exc.value) == (
        f"{SETTING} uses ws:// to api.example.com, which would send your "
        "Cerberus API key and events unencrypted. Use wss://. "
        f"To allow this for local testing, set {OPT_IN}."
    )


@pytest.mark.parametrize(
    "url, scheme, hint",
    [
        ("http://api.example.com/v1", "http", "https://"),
        ("HTTP://api.example.com/v1", "http", "https://"),
        ("ws://api.example.com/ws", "ws", "wss://"),
        ("WS://api.example.com/ws", "ws", "wss://"),
        ("ftp://api.example.com/x", "ftp", "https:// or wss://"),
    ],
)
def test_hint_matches_refused_scheme(url, scheme, hint):
    with pytest.raises(InsecureTransportError) as exc:
        _check(url)
    assert str(exc.value) == (
        f"{SETTING} uses {scheme}:// to api.example.com, which would send your "
        f"Cerberus API key and events unencrypted. Use {hint}. "
        f"To allow this for local testing, set {OPT_IN}."
    )


@pytest.mark.parametrize("url", [123, b"wss://api.example.com/ws"])
@pytest.mark.parametrize("allow_insecure", [False, True])
def test_non_string_url_refused(url, allow_insecure):
    with pytest.raises(InsecureTransportError) as exc:
        _check(url, allow_insecure=allow_insecure)
    assert str(exc.value) == INVALID_URL_MESSAGE


@pytest.mark.parametrize("url", ["user:pass@host", "http://", "ws:///path"])
@pytest.mark.parametrize("allow_insecure", [False, True])
def test_url_without_host_refused(url, allow_insecure):
    with pytest.raises(InsecureTransportError) as exc:
        _check(url, allow_insecure=allow_insecure)
    message = str(exc.value)
    assert message == INVALID_URL_MESSAGE
    assert "user" not in message
    assert "pass" not in message


@pytest.mark.parametrize("url", ["https://", "https:///x", "wss://", "WSS://"])
@pytest.mark.parametrize("allow_insecure", [False, True])
def test_secure_scheme_without_host_refused(url, allow_insecure):
    # The host check runs before the secure-scheme shortcut: a URL with
    # no host is invalid whatever its scheme.
    with pytest.raises(InsecureTransportError) as exc:
        _check(url, allow_insecure=allow_insecure)
    assert str(exc.value) == INVALID_URL_MESSAGE


def test_userinfo_localhost_lookalike_refused():
    with pytest.raises(InsecureTransportError) as exc:
        _check("http://localhost@ingest.example.com")
    message = str(exc.value)
    assert message == _refused_message("http", "ingest.example.com", "https://")
    assert "localhost@" not in message


@pytest.mark.parametrize(
    "url",
    [
        "ws://localhost:8001/ws",
        "http://LOCALHOST",
        "http://127.0.0.1:8000",
        "http://127.5.6.7",
        "ws://[::1]:8001",
    ],
)
def test_loopback_allowed(url):
    _check(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost.attacker.com",
        "http://127.0.0.1.nip.io",
        "http://10.0.0.5",
        "http://collector.internal:8001",
        "HTTP://ingest.example.com",
    ],
)
def test_lookalikes_refused(url):
    with pytest.raises(InsecureTransportError):
        _check(url)


def test_unknown_scheme_refused():
    with pytest.raises(InsecureTransportError):
        _check("ftp://ingest.example.com")


def test_unknown_scheme_loopback_allowed():
    _check("ftp://127.0.0.1")


def test_opt_in_allows_remote_plaintext():
    _check("http://collector.internal:8001", allow_insecure=True)


def test_opt_in_warns_for_remote_plaintext(caplog):
    caplog.set_level(logging.WARNING, logger=TRANSPORT_LOGGER)
    _check(
        "http://user:hunter2@collector.internal:8001/x?token=abc",
        allow_insecure=True,
    )
    warnings = _transport_warnings(caplog)
    assert len(warnings) == 1
    message = warnings[0].getMessage()
    assert message == (
        f"{SETTING} uses http:// to collector.internal because {OPT_IN} is set: "
        "the Cerberus API key and events travel unencrypted. "
        "Use this only for local testing."
    )
    assert "hunter2" not in message
    assert "token=abc" not in message


@pytest.mark.parametrize(
    "url",
    ["ws://localhost:8001/ws", "http://127.0.0.1:8000", "ws://[::1]:8001"],
)
def test_opt_in_silent_for_loopback(caplog, url):
    caplog.set_level(logging.WARNING, logger=TRANSPORT_LOGGER)
    _check(url, allow_insecure=True)
    assert _transport_warnings(caplog) == []


@pytest.mark.parametrize(
    "url", ["https://ingest.example.com", "wss://ingest.example.com/ws"]
)
def test_opt_in_silent_for_secure_url(caplog, url):
    caplog.set_level(logging.WARNING, logger=TRANSPORT_LOGGER)
    _check(url, allow_insecure=True)
    assert _transport_warnings(caplog) == []


def test_no_warning_without_opt_in(caplog):
    caplog.set_level(logging.WARNING, logger=TRANSPORT_LOGGER)
    _check("http://127.0.0.1:8000")
    _check("https://ingest.example.com")
    assert _transport_warnings(caplog) == []


@pytest.mark.parametrize("url", ["http://[::1", "http://[bad]/x?token=abc", "ws://u:p@[::1"])
def test_malformed_url_refused_without_echo(url):
    with pytest.raises(InsecureTransportError) as exc:
        _check(url)
    message = str(exc.value)
    assert SETTING in message
    assert "[::1" not in message
    assert "token=abc" not in message
    assert "u:p" not in message


def test_malformed_url_refused_even_with_opt_in():
    with pytest.raises(InsecureTransportError):
        _check("http://[::1", allow_insecure=True)


def test_message_never_echoes_credentials():
    with pytest.raises(InsecureTransportError) as exc:
        _check("http://user:hunter2@ingest.example.com/x?token=abc")
    message = str(exc.value)
    assert "hunter2" not in message
    assert "token=abc" not in message
    assert message == _refused_message("http", "ingest.example.com", "https://")


@pytest.mark.parametrize("host", ["localhost", "LOCALHOST", "127.0.0.1", "127.9.9.9", "::1"])
def test_is_loopback_host_true(host):
    assert is_loopback_host(host) is True


@pytest.mark.parametrize(
    "host",
    ["localhost.attacker.com", "127.0.0.1.nip.io", "10.0.0.5", "example.com", "", None],
)
def test_is_loopback_host_false(host):
    assert is_loopback_host(host) is False


@pytest.mark.parametrize("value", [True, 1, "true", " YES ", "1", "on"])
def test_parse_flag_true(value):
    assert parse_flag(value) is True


@pytest.mark.parametrize("value", [False, 0, "false", "", None, "off", "nope", 2])
def test_parse_flag_false(value):
    assert parse_flag(value) is False
