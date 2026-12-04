"""
End-to-end tests for replay mode (`mitmdump --mode replay --server-replay FILE`).

A replay proxy only serves responses from a local recording. It must never
resolve hostnames, open upstream connections, or forward any data.
"""

import asyncio
import ssl
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import h2.connection
import h2.events
import pytest

from .test_proxyserver import _wait_for_connection_closes
from mitmproxy import io
from mitmproxy.addons.next_layer import NextLayer
from mitmproxy.addons.proxyserver import Proxyserver
from mitmproxy.addons.serverplayback import ServerPlayback
from mitmproxy.addons.tlsconfig import TlsConfig
from mitmproxy.connection import Address
from mitmproxy.test import taddons
from mitmproxy.test import tflow


class UpstreamGuard:
    """Records all attempts to connect to an upstream server."""

    def __init__(self):
        self.attempts: list = []

    def server_connect(self, data):
        self.attempts.append(data.server.address)


class ReplayProxy:
    """A running replay proxy plus test helpers."""

    def __init__(self, ps: Proxyserver, guard: UpstreamGuard, ca_file: str):
        self.ps = ps
        self.guard = guard
        self.ca_file = ca_file

    @property
    def addr(self) -> Address:
        return self.ps.servers["replay@127.0.0.1:0"].listen_addrs[0]

    async def connect(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        return await asyncio.open_connection(*self.addr)

    async def connect_tls(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        alpn: list[str] | None = None,
    ) -> None:
        """Start TLS with the proxy over an established CONNECT tunnel."""
        ssl_ctx = ssl.create_default_context(cafile=self.ca_file)
        if alpn is not None:
            ssl_ctx.set_alpn_protocols(alpn)
        loop = asyncio.get_running_loop()
        transport = writer.transport
        protocol = transport.get_protocol()
        assert protocol is not None
        new_transport = await loop.start_tls(
            transport,
            protocol,
            ssl_ctx,
            server_hostname="example.com",
        )
        # The protocol re-uses the existing reader, but the writer
        # still points to the old (cleartext) transport.
        writer._transport = new_transport


@asynccontextmanager
async def run_replay_proxy(
    tdata, tmp_path, **options
) -> AsyncGenerator[ReplayProxy, None]:
    ps = Proxyserver()
    nl = NextLayer()
    sp = ServerPlayback()
    tls = TlsConfig()
    guard = UpstreamGuard()
    opts = dict(
        mode=["replay@127.0.0.1:0"],
        server_replay=[tdata.path("mitmproxy/data/dumpfile-7.mitm")],
        confdir=str(tmp_path),
        # Replay mode must stay local even with these options enabled.
        connection_strategy="eager",
        upstream_cert=True,
    )
    opts.update(options)
    with taddons.context(ps, nl, sp, tls, guard) as tctx:
        tctx.configure(ps, **opts)
        assert await ps.setup_servers()
        ps.running()
        try:
            yield ReplayProxy(ps, guard, str(tmp_path / "mitmproxy-ca.pem"))
        finally:
            tctx.configure(ps, server=False)
            if ps.servers.is_updating:
                async with ps.servers._lock:
                    pass  # wait until shutdown is finished.
            await _wait_for_connection_closes(ps)


@pytest.fixture
async def replay_proxy(tmp_path, tdata) -> AsyncGenerator[ReplayProxy, None]:
    async with run_replay_proxy(tdata, tmp_path) as proxy:
        yield proxy


async def read_response_head(reader: asyncio.StreamReader) -> bytes:
    return await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)


async def read_response_body(reader: asyncio.StreamReader, head: bytes) -> bytes:
    headers = head.decode(errors="replace").lower()
    length = int(
        next(
            line.split(":", 1)[1]
            for line in headers.split("\r\n")
            if line.startswith("content-length:")
        )
    )
    return await asyncio.wait_for(reader.readexactly(length), 5)


async def get(replay_proxy: ReplayProxy, url: bytes = b"http://example.com/") -> bytes:
    """Do a plaintext HTTP GET through the replay proxy and return the response head."""
    reader, writer = await replay_proxy.connect()
    writer.write(
        b"GET " + url + b" HTTP/1.1\r\nHost: " + url.split(b"/")[2] + b"\r\n\r\n"
    )
    head = await read_response_head(reader)
    await read_response_body(reader, head)
    writer.close()
    await writer.wait_closed()
    return head


async def test_replay_plaintext_http(replay_proxy: ReplayProxy):
    """Plaintext HTTP requests are replayed from the recording."""
    reader, writer = await replay_proxy.connect()
    writer.write(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
    head = await read_response_head(reader)
    assert head.startswith(b"HTTP/1.1 200 OK")
    assert b"content-length: 1256" in head.lower()
    body = await read_response_body(reader, head)
    assert b"<title>Example Domain</title>" in body
    writer.close()
    await writer.wait_closed()

    assert not replay_proxy.guard.attempts


async def test_replay_no_match_is_502(replay_proxy: ReplayProxy):
    """Requests without a recorded response get a 502, even with server_replay_extra=forward."""
    reader, writer = await replay_proxy.connect()
    writer.write(
        b"GET http://not.recorded.example/ HTTP/1.1\r\nHost: not.recorded.example\r\n\r\n"
    )
    head = await read_response_head(reader)
    assert head.startswith(b"HTTP/1.1 502 Bad Gateway")
    writer.close()
    await writer.wait_closed()

    assert not replay_proxy.guard.attempts


async def test_replay_entries_are_consumed(replay_proxy: ReplayProxy):
    """Without server_replay_reuse, each recorded response is replayed only once."""
    assert (await get(replay_proxy)).startswith(b"HTTP/1.1 200 OK")
    assert (await get(replay_proxy)).startswith(b"HTTP/1.1 502 Bad Gateway")
    assert not replay_proxy.guard.attempts


async def test_replay_entries_not_returned_on_disconnect(replay_proxy: ReplayProxy):
    """A consumed entry is not returned when the client disconnects early."""
    reader, writer = await replay_proxy.connect()
    writer.write(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
    head = await read_response_head(reader)
    assert head.startswith(b"HTTP/1.1 200 OK")
    # disconnect without reading the response body...
    writer.close()
    await writer.wait_closed()
    # ...the entry is not returned to the replay list.
    assert (await get(replay_proxy)).startswith(b"HTTP/1.1 502 Bad Gateway")
    assert not replay_proxy.guard.attempts


async def test_replay_entries_not_shared_between_parallel_requests(
    replay_proxy: ReplayProxy,
):
    """Two parallel requests must not be served the same recorded response."""
    first, second = await asyncio.gather(get(replay_proxy), get(replay_proxy))
    statuses = sorted([first, second])
    assert statuses[0].startswith(b"HTTP/1.1 200 OK")
    assert statuses[1].startswith(b"HTTP/1.1 502 Bad Gateway")
    assert not replay_proxy.guard.attempts


async def test_replay_reuse(tmp_path, tdata):
    """With server_replay_reuse, recorded responses can be replayed multiple times."""
    async with run_replay_proxy(
        tdata, tmp_path, server_replay_reuse=True
    ) as replay_proxy:
        assert (await get(replay_proxy)).startswith(b"HTTP/1.1 200 OK")
        assert (await get(replay_proxy)).startswith(b"HTTP/1.1 200 OK")
        assert not replay_proxy.guard.attempts


async def test_replay_upgrade_is_501(replay_proxy: ReplayProxy):
    """Upgrade requests cannot be replayed and get a 501."""
    reader, writer = await replay_proxy.connect()
    writer.write(
        b"GET http://example.com/ HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Connection: upgrade\r\n"
        b"Upgrade: websocket\r\n"
        b"Sec-WebSocket-Version: 13\r\n"
        b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )
    head = await read_response_head(reader)
    assert head.startswith(b"HTTP/1.1 501")
    writer.close()
    await writer.wait_closed()

    assert not replay_proxy.guard.attempts


async def test_replay_connect_tls_http1(replay_proxy: ReplayProxy):
    """CONNECT establishes a tunnel, TLS is done locally, and HTTPS requests are replayed."""
    reader, writer = await replay_proxy.connect()
    writer.write(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
    assert (await read_response_head(reader)).startswith(
        b"HTTP/1.1 200 Connection established"
    )

    await replay_proxy.connect_tls(reader, writer, alpn=["http/1.1"])
    writer.write(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    head = await read_response_head(reader)
    assert head.startswith(b"HTTP/1.1 200 OK")
    body = await read_response_body(reader, head)
    assert b"<title>Example Domain</title>" in body
    writer.close()
    await writer.wait_closed()

    assert not replay_proxy.guard.attempts


async def test_replay_connect_tls_http2(replay_proxy: ReplayProxy):
    """HTTP/2 requests within the CONNECT tunnel are replayed as well."""
    reader, writer = await replay_proxy.connect()
    writer.write(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
    assert (await read_response_head(reader)).startswith(
        b"HTTP/1.1 200 Connection established"
    )

    await replay_proxy.connect_tls(reader, writer, alpn=["h2"])
    ssl_object = writer.transport.get_extra_info("ssl_object")
    assert ssl_object.selected_alpn_protocol() == "h2"

    conn = h2.connection.H2Connection()
    conn.initiate_connection()
    conn.send_headers(
        1,
        [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
        ],
        end_stream=True,
    )
    writer.write(conn.data_to_send())

    status = None
    body = b""
    ended = False
    while not ended:
        data = await asyncio.wait_for(reader.read(65535), 5)
        assert data, "connection closed unexpectedly"
        for event in conn.receive_data(data):
            if isinstance(event, h2.events.ResponseReceived):
                status = dict(event.headers)[b":status"]
            elif isinstance(event, h2.events.DataReceived):
                body += event.data
                conn.acknowledge_received_data(
                    event.flow_controlled_length, event.stream_id
                )
            elif isinstance(event, h2.events.StreamEnded):
                ended = True
        writer.write(conn.data_to_send())
    assert status == b"200"
    assert b"<title>Example Domain</title>" in body
    writer.close()
    await writer.wait_closed()

    assert not replay_proxy.guard.attempts


async def test_replay_tunnel_rejects_non_tls(replay_proxy: ReplayProxy):
    """Non-TLS data within a CONNECT tunnel gets the connection closed."""
    reader, writer = await replay_proxy.connect()
    writer.write(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
    assert (await read_response_head(reader)).startswith(
        b"HTTP/1.1 200 Connection established"
    )

    writer.write(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    # The proxy must close the connection without sending anything.
    assert await asyncio.wait_for(reader.read(), 5) == b""

    assert not replay_proxy.guard.attempts


async def test_replay_tls_rejects_non_http(replay_proxy: ReplayProxy):
    """Non-HTTP data within the TLS session gets the connection closed."""
    reader, writer = await replay_proxy.connect()
    writer.write(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
    assert (await read_response_head(reader)).startswith(
        b"HTTP/1.1 200 Connection established"
    )

    await replay_proxy.connect_tls(reader, writer, alpn=None)
    writer.write(b"\x00\x01\x02\x03not-http")
    assert await asyncio.wait_for(reader.read(), 5) == b""

    assert not replay_proxy.guard.attempts


async def test_replay_request_body_is_consumed_before_matching(tmp_path, tdata):
    """Request bodies are consumed in full before matching, even in small chunks
    and beyond the streaming threshold."""
    recorded = tflow.tflow(resp=True)
    recorded.request.method = "POST"
    recorded.request.url = "http://example.com/upload"
    recorded.request.content = b"a" * 2048
    recorded.response.content = b"thanks!"
    flow_file = tmp_path / "flows"
    with open(flow_file, "wb") as f:
        w = io.FlowWriter(f)
        w.add(recorded)

    async with run_replay_proxy(
        tdata,
        tmp_path,
        server_replay=[str(flow_file)],
        stream_large_bodies="1k",
    ) as replay_proxy:
        reader, writer = await replay_proxy.connect()
        writer.write(
            b"POST http://example.com/upload HTTP/1.1\r\n"
            b"Host: example.com\r\n"
            b"Content-Length: 2048\r\n\r\n"
        )
        # trickle the body in small chunks
        for i in range(0, 2048, 128):
            writer.write(b"a" * 128)
            await asyncio.sleep(0)
        head = await read_response_head(reader)
        assert head.startswith(b"HTTP/1.1 200 OK")
        assert await read_response_body(reader, head) == b"thanks!"

        # the entry is consumed now, a second identical request gets a 502.
        writer.write(
            b"POST http://example.com/upload HTTP/1.1\r\n"
            b"Host: example.com\r\n"
            b"Content-Length: 2048\r\n\r\n" + b"a" * 2048
        )
        head = await read_response_head(reader)
        assert head.startswith(b"HTTP/1.1 502 Bad Gateway")
        writer.close()
        await writer.wait_closed()

        assert not replay_proxy.guard.attempts


async def test_replay_request_body_size_limit(tmp_path, tdata):
    """Oversized request bodies get a 413 and do not consume a replay entry."""
    recorded = tflow.tflow(resp=True)
    recorded.request.method = "POST"
    recorded.request.url = "http://example.com/upload"
    recorded.request.content = b"a" * 64
    flow_file = tmp_path / "flows"
    with open(flow_file, "wb") as f:
        w = io.FlowWriter(f)
        w.add(recorded)

    async with run_replay_proxy(
        tdata,
        tmp_path,
        server_replay=[str(flow_file)],
        body_size_limit="1k",
    ) as replay_proxy:
        reader, writer = await replay_proxy.connect()
        writer.write(
            b"POST http://example.com/upload HTTP/1.1\r\n"
            b"Host: example.com\r\n"
            b"Content-Length: 2048\r\n\r\n"
        )
        head = await read_response_head(reader)
        assert head.startswith(b"HTTP/1.1 413 Payload Too Large")
        writer.close()
        await writer.wait_closed()

        # the 413 did not consume the replay entry.
        reader, writer = await replay_proxy.connect()
        writer.write(
            b"POST http://example.com/upload HTTP/1.1\r\n"
            b"Host: example.com\r\n"
            b"Content-Length: 64\r\n\r\n" + b"a" * 64
        )
        head = await read_response_head(reader)
        assert head.startswith(b"HTTP/1.1 200 OK")
        writer.close()
        await writer.wait_closed()

        assert not replay_proxy.guard.attempts
