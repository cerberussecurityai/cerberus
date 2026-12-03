"""Tests for cerberus_core transport security checks."""

import pytest
from cerberus_core.transport import (
    InsecureTransportError,
    is_loopback_host,
    parse_flag,
    require_secure_url,
)

SETTING = "CERBERUS_CONFIG['ws_url']"
OPT_IN = "CERBERUS_ALLOW_INSECURE_TRANSPORT=true"


def _check(url, **kwargs):
    require_secure_url(url, setting=SETTING, opt_in=OPT_IN, **kwargs)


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
    with pytest.raises(InsecureTransportError) as exc:
        _check("ws://api.example.com/ws/events")
    message = str(exc.value)
    assert "ws://" in message
    assert "api.example.com" in message
    assert SETTING in message
    assert OPT_IN in message


def test_error_is_value_error():
    assert issubclass(InsecureTransportError, ValueError)


def test_exact_message():
    with pytest.raises(InsecureTransportError) as exc:
        _check("ws://api.example.com/ws/events")
    assert str(exc.value) == (
        f"{SETTING} uses ws:// to api.example.com, which would send your "
        "Cerberus API key and events unencrypted. Use https:// or wss://. "
        f"To allow this for local testing, set {OPT_IN}."
    )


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
    assert "ingest.example.com" in message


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
