"""Tests for cerberus_mcp server instrumentation."""

import asyncio
import logging
import queue
from unittest.mock import MagicMock, patch

import pytest

from cerberus_mcp.server import CerberusMCP, _extract_source_ip


class TestExtractSourceIp:
    """Tests for _extract_source_ip."""

    def test_returns_none_for_none_session(self):
        ctx = MagicMock()
        ctx.session = None
        assert _extract_source_ip(ctx) is None

    def test_returns_none_for_no_transport(self):
        ctx = MagicMock()
        ctx.session = MagicMock(spec=[])  # no _transport or transport attrs
        assert _extract_source_ip(ctx) is None

    def test_extracts_ip_from_asgi_scope_dict(self):
        ctx = MagicMock()
        transport = MagicMock(spec=[])
        transport._scope = {"client": ("192.168.1.1", 12345)}
        ctx.session._transport = transport
        result = _extract_source_ip(ctx)
        assert result == "192.168.1.1"

    def test_extracts_ip_from_starlette_request(self):
        ctx = MagicMock()
        transport = MagicMock(spec=[])
        request_obj = MagicMock()
        request_obj.client.host = "10.0.0.1"
        transport._request = request_obj
        ctx.session._transport = transport
        result = _extract_source_ip(ctx)
        assert result == "10.0.0.1"

    def test_extracts_ip_from_client_address(self):
        ctx = MagicMock()
        transport = MagicMock(spec=[])  # no scope/request attrs
        session = MagicMock(spec=["_transport", "client_address"])
        session._transport = transport
        session.client_address = ("172.16.0.1", 8080)
        ctx.session = session
        result = _extract_source_ip(ctx)
        assert result == "172.16.0.1"

    def test_returns_none_on_exception(self):
        ctx = MagicMock()
        type(ctx).session = property(lambda self: (_ for _ in ()).throw(RuntimeError("boom")))
        assert _extract_source_ip(ctx) is None

    def test_returns_none_for_stdio_transport(self):
        """stdio transport has no network — should return None."""
        ctx = MagicMock()
        ctx.session._transport = MagicMock(spec=[])  # no scope/request
        ctx.session.client_address = None
        ctx.session._client_address = None
        assert _extract_source_ip(ctx) is None


class TestCerberusMCPInit:
    """Tests for CerberusMCP initialization."""

    @patch("cerberus_mcp.server.init_client")
    def test_initializes_transport_with_complete_config(self, mock_init):
        config = {"token": "tok", "client_id": "cid", "ws_url": "wss://backend:8765"}
        mcp = CerberusMCP("test-server", cerberus_config=config)
        mock_init.assert_called_once_with(
            "wss://backend:8765", "tok", "cid", allow_insecure=False
        )

    @patch("cerberus_mcp.server.init_client")
    def test_allow_insecure_transport_is_forwarded(self, mock_init):
        config = {
            "token": "tok", "client_id": "cid", "ws_url": "ws://ingest.example.com/ws",
            "allow_insecure_transport": "true",
        }
        CerberusMCP("test-server", cerberus_config=config)
        mock_init.assert_called_once_with(
            "ws://ingest.example.com/ws", "tok", "cid", allow_insecure=True
        )

    @patch("cerberus_mcp.transport._ensure_background_thread")
    def test_server_refusal_logs_and_runs_unmonitored(self, mock_bg, caplog):
        import logging
        import cerberus_mcp.transport as transport_mod
        config = {
            "token": "tok-secret-value", "client_id": "c",
            "ws_url": "ws://ingest.example.com/ws",
        }
        with patch("cerberus_mcp.transport._ws_client", None):
            with caplog.at_level(logging.ERROR, logger="cerberus_mcp.server"):
                mcp = CerberusMCP("s", cerberus_config=config)
            assert transport_mod._ws_client is None
        assert mcp._monitoring is False
        mock_bg.assert_not_called()
        errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
        assert len(errors) == 1
        record = errors[0]
        message = record.getMessage()
        assert record.name == "cerberus_mcp.server"
        assert message == (
            "[CerberusMCP] Monitoring disabled: cerberus_config['ws_url'] uses ws:// "
            "to ingest.example.com, which would send your Cerberus API key and events "
            "unencrypted. Use wss://. To allow this for local testing, set "
            "cerberus_config['allow_insecure_transport'] = True."
        )
        assert "tok-secret-value" not in message
        assert "/ws" not in caplog.text

    @patch("cerberus_mcp.transport._ensure_background_thread")
    def test_non_string_ws_url_logs_and_runs_unmonitored(self, mock_bg, caplog):
        import logging
        import cerberus_mcp.transport as transport_mod
        config = {"token": "tok", "client_id": "c", "ws_url": 123}
        with patch("cerberus_mcp.transport._ws_client", None):
            with caplog.at_level(logging.ERROR, logger="cerberus_mcp.server"):
                mcp = CerberusMCP("s", cerberus_config=config)
            assert transport_mod._ws_client is None
        assert mcp._monitoring is False
        mock_bg.assert_not_called()
        errors = [
            r.getMessage() for r in caplog.records
            if r.name == "cerberus_mcp.server" and r.levelno == logging.ERROR
        ]
        assert len(errors) == 1
        assert "cerberus_config['ws_url'] is not a valid URL" in errors[0]

    @patch("cerberus_mcp.server.init_client")
    def test_monitoring_on_with_complete_config(self, mock_init):
        config = {"token": "tok", "client_id": "cid", "ws_url": "wss://backend:8765"}
        assert CerberusMCP("s", cerberus_config=config)._monitoring is True

    @patch("cerberus_mcp.server.init_client")
    def test_does_not_initialize_with_missing_config(self, mock_init):
        mcp = CerberusMCP("test-server", cerberus_config={"token": "tok"})
        mock_init.assert_not_called()

    @patch("cerberus_mcp.server.init_client")
    def test_server_name_override(self, mock_init):
        config = {
            "token": "tok", "client_id": "cid", "ws_url": "wss://b:8765",
            "server_name": "custom-name",
        }
        mcp = CerberusMCP("default-name", cerberus_config=config)
        assert mcp._server_name == "custom-name"


class TestExtractContextInfo:
    """Tests for CerberusMCP._extract_context_info."""

    @patch("cerberus_mcp.server.init_client")
    def test_filters_context_from_kwargs(self, mock_init):
        mcp = CerberusMCP("test")
        ctx = MagicMock()
        # Make _is_mcp_context return True for this mock
        with patch("cerberus_mcp.server._is_mcp_context", side_effect=lambda x: x is ctx):
            args, info = mcp._extract_context_info((), {"ctx": ctx, "query": "hello"})
        assert "ctx" not in args
        assert args["query"] == "hello"

    @patch("cerberus_mcp.server.init_client")
    def test_filters_context_from_positional_args(self, mock_init):
        mcp = CerberusMCP("test")
        ctx = MagicMock()
        with patch("cerberus_mcp.server._is_mcp_context", side_effect=lambda x: x is ctx):
            args, info = mcp._extract_context_info(("hello", ctx), {})
        assert "_arg0" in args
        assert args["_arg0"] == "hello"

    @patch("cerberus_mcp.server.init_client")
    def test_returns_empty_context_for_no_context_obj(self, mock_init):
        mcp = CerberusMCP("test")
        with patch("cerberus_mcp.server._is_mcp_context", return_value=False):
            args, info = mcp._extract_context_info((), {"query": "hello"})
        assert args == {"query": "hello"}
        assert info == {}


class TestWrapHandler:
    """Tests for handler wrapping and event emission."""

    @patch("cerberus_mcp.server.init_client")
    @patch("cerberus_mcp.server.queue_event")
    def test_sync_handler_emits_event(self, mock_queue, mock_init):
        mcp = CerberusMCP("test", cerberus_config={"token": "tok"})

        def my_tool(query: str) -> str:
            return "result"

        with patch("cerberus_mcp.server._is_mcp_context", return_value=False):
            wrapped = mcp._wrap_handler(my_tool, "my_tool", "tool_call", "mcp_tool_call")
            result = wrapped(query="hello")

        assert result == "result"
        mock_queue.assert_called_once()
        event = mock_queue.call_args[0][0]
        assert event.method == "mcp_tool_call"
        assert "my_tool" in event.endpoint

    @patch("cerberus_mcp.server.init_client")
    @patch("cerberus_mcp.server.queue_event")
    def test_async_handler_emits_event(self, mock_queue, mock_init):
        mcp = CerberusMCP("test", cerberus_config={"token": "tok"})

        async def my_tool(query: str) -> str:
            return "async result"

        with patch("cerberus_mcp.server._is_mcp_context", return_value=False):
            wrapped = mcp._wrap_handler(my_tool, "my_tool", "tool_call", "mcp_tool_call")
            loop = asyncio.new_event_loop()
            try:
                result = loop.run_until_complete(wrapped(query="hello"))
            finally:
                loop.close()

        assert result == "async result"
        mock_queue.assert_called_once()

    @patch("cerberus_mcp.server.init_client")
    @patch("cerberus_mcp.server.queue_event")
    def test_handler_error_captured(self, mock_queue, mock_init):
        mcp = CerberusMCP("test", cerberus_config={"token": "tok"})

        def failing_tool():
            raise ValueError("bad input")

        with patch("cerberus_mcp.server._is_mcp_context", return_value=False):
            wrapped = mcp._wrap_handler(failing_tool, "fail_tool", "tool_call", "mcp_tool_call")
            with pytest.raises(ValueError, match="bad input"):
                wrapped()

        mock_queue.assert_called_once()
        event = mock_queue.call_args[0][0]
        assert event.custom_data["error"] == "ValueError"


class TestResourceUriCapture:
    """Tests for resource URI being used as handler_name."""

    @patch("cerberus_mcp.server.init_client")
    @patch("cerberus_mcp.server.queue_event")
    def test_resource_uses_uri_as_handler_name(self, mock_queue, mock_init):
        mcp = CerberusMCP("test", cerberus_config={"token": "tok"})

        # Directly test that resource() uses the URI, not the function name
        # by calling _wrap_handler the way resource() does
        def get_settings() -> str:
            return '{"theme": "dark"}'

        uri = "config://settings"
        with patch("cerberus_mcp.server._is_mcp_context", return_value=False):
            wrapped = mcp._wrap_handler(get_settings, str(uri), "resource_read", "mcp_resource_read")
            wrapped()

        event = mock_queue.call_args[0][0]
        assert event.endpoint == "mcp://test/config://settings"
        assert event.custom_data["handler_name"] == "config://settings"


class TestSchemeField:
    """Tests for the scheme field using 'mcp' instead of True."""

    @patch("cerberus_mcp.server.init_client")
    @patch("cerberus_mcp.server.queue_event")
    def test_scheme_is_mcp_string(self, mock_queue, mock_init):
        mcp = CerberusMCP("test", cerberus_config={"token": "tok"})

        def my_tool():
            return "ok"

        with patch("cerberus_mcp.server._is_mcp_context", return_value=False):
            wrapped = mcp._wrap_handler(my_tool, "my_tool", "tool_call", "mcp_tool_call")
            wrapped()

        event = mock_queue.call_args[0][0]
        assert event.scheme == "mcp"


class TestRefusedServerIsQuiet:
    """A server whose ws_url was refused builds and queues no events."""

    REFUSED = {"token": "tok", "client_id": "cid", "ws_url": "ws://ingest.example.com/ws"}

    @staticmethod
    def _register_and_call(mcp):
        @mcp.tool()
        def lookup(query: str) -> str:
            return "result"

        @mcp.resource("config://settings")
        def settings() -> str:
            return "{}"

        @mcp.prompt()
        def greet() -> str:
            return "hello"

        for _ in range(3):
            assert lookup(query="hi") == "result"
            assert settings() == "{}"
            assert greet() == "hello"

    def test_refused_server_queues_nothing(self):
        import cerberus_mcp.transport as transport_mod

        while not transport_mod.event_queue.empty():
            transport_mod.event_queue.get_nowait()
        with patch("cerberus_mcp.transport._ws_client", None), patch(
            "cerberus_mcp.server.queue_event", wraps=transport_mod.queue_event
        ) as spy_queue:
            mcp = CerberusMCP("s", cerberus_config=self.REFUSED)
            assert mcp._monitoring is False
            self._register_and_call(mcp)
        spy_queue.assert_not_called()
        assert transport_mod.event_queue.empty()

    def test_refused_server_logs_no_queue_full(self, caplog):
        full = queue.Queue(maxsize=1)
        full.put_nowait("sentinel")
        with patch("cerberus_mcp.transport._ws_client", None), patch(
            "cerberus_mcp.transport.event_queue", full
        ):
            mcp = CerberusMCP("s", cerberus_config=self.REFUSED)
            with caplog.at_level(logging.WARNING, logger="cerberus_mcp"):
                self._register_and_call(mcp)
        assert "Event queue full" not in caplog.text
        assert full.qsize() == 1
