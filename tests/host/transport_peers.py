"""Disposable loopback SSH endpoints. No shell, system configuration or saved keys."""

import asyncio
import hashlib
import sys
import tempfile
from contextlib import AsyncExitStack

import asyncssh
from asyncssh.constants import MSG_NEWKEYS, MSG_USERAUTH_REQUEST

LOOPBACK = "127.0.0.1"
NOISE = b"!" * (3 * 1024 * 1024)


def payload(tag):
    # Stream identifier and absolute word index, big endian. No repeated blocks.
    return b"".join(((tag << 24) | word).to_bytes(4, "big") for word in range(65536))


async def main(client):
    exchanges = [0] * 4
    requests = [0] * 4
    attempts = []
    public_keys = []
    silent_connections = 0
    half_closed = asyncio.Event()
    auth = []
    authorized = []
    commands = []
    forwards = []
    ready = asyncio.Event()
    failures = []

    class Peer(asyncssh.SSHServer):
        def __init__(self, index):
            self.index = index

        def connection_made(self, conn):
            # Observe only packet types before AsyncSSH dispatches async auth callbacks.
            def observe(kind, _sequence, _packet, _note=""):
                if kind == MSG_NEWKEYS:
                    exchanges[self.index] += 1
                elif kind == MSG_USERAUTH_REQUEST:
                    requests[self.index] += 1

            conn.log_received_packet = observe

        def begin_auth(self, username):
            auth.append((self.index, username))
            return True

        def public_key_auth_supported(self):
            return True

        def validate_public_key(self, username, key):
            attempts.append((self.index, key))
            return self.index < 2 and username == "tester" and key == public_keys[self.index]

        def auth_completed(self):
            authorized.append(self.index)

        def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
            forwards.append((self.index, dest_host, dest_port))
            if self.index == 1 and dest_host == LOOPBACK and dest_port == half_port:
                return pending_open  # No OPEN confirmation before client cancellation.
            return self.index == 0 and dest_host == LOOPBACK and dest_port in (echo_port, half_port)

    async def process(index, proc):
        commands.append((index, proc.command))
        if proc.command == "hermes gateway tickets --serve --json":
            if index == 0:
                proc.channel.get_connection().abort()
            else:
                await proc.stdin.read()
            return
        try:
            if proc.command != "hc connect" or proc.get_terminal_type() is not None:
                raise ValueError("unexpected command or PTY")
            # Neither exec can complete unless both connections are being serviced.
            if {i for i, cmd in commands if cmd == "hc connect"} == {0, 1}:
                ready.set()
            await ready.wait()
            expected = payload(65 + index)
            proc.stdout.write(bytes([65 + index]))
            proc.stderr.write(NOISE)
            await proc.stderr.drain()
            if await proc.stdin.read() != expected:
                raise ValueError("lost, duplicated, or reordered stdin")
            for start in range(0, len(expected), 1709):
                proc.stdout.write(expected[start : start + 1709])
            proc.exit(0)
        except Exception as exc:
            failures.append(exc)
            proc.exit(1)

    async def echo(reader, writer):
        try:
            await ready.wait()
            expected = payload(ord("F"))
            if await reader.read() != expected:
                raise ValueError("corrupt direct-tcpip stream")
            writer.write(b"F" + expected)
            await writer.drain()
        except Exception as exc:
            failures.append(exc)
        finally:
            writer.close()
            await writer.wait_closed()

    async def half_close(reader, writer):
        writer.write_eof()
        if await reader.read() != b"after EOF":
            failures.append(ValueError("write lost after remote EOF"))
        writer.close()
        await writer.wait_closed()
        half_closed.set()

    async def silent(reader, writer):
        # Accept TCP and withhold the SSH banner until the client's own deadline.
        nonlocal silent_connections
        silent_connections += 1
        await reader.read()
        writer.close()
        await writer.wait_closed()

    async with AsyncExitStack() as stack:
        pending_open = asyncio.get_running_loop().create_future()
        stack.callback(pending_open.cancel)

        async def listen(handler):
            server = await stack.enter_async_context(await asyncio.start_server(handler, LOOPBACK, 0))
            return server.sockets[0].getsockname()[1]

        echo_port = await listen(echo)
        silent_port = await listen(silent)
        half_port = await listen(half_close)
        args = [str(echo_port), str(silent_port)]
        for index in range(4):
            host = asyncssh.generate_private_key("ssh-ed25519")
            listener = await stack.enter_async_context(
                await asyncssh.create_server(
                    lambda i=index: Peer(i),
                    LOOPBACK,
                    0,
                    config=None,
                    gss_host=None,
                    server_host_keys=[host],
                    process_factory=lambda proc, i=index: process(i, proc),
                    encoding=None,
                    window=8192,
                    max_pktsize=4096,
                    rekey_bytes=256 * 1024,
                    agent_forwarding=False,
                    x11_forwarding=False,
                )
            )
            pin = bytearray(hashlib.sha256(host.public_data).digest())
            if index == 2:
                pin[-1] ^= 1
            args.extend((str(listener.get_port()), pin.hex()))

        home = stack.enter_context(tempfile.TemporaryDirectory())
        child = await asyncio.create_subprocess_exec(
            client,
            *args,
            str(half_port),
            env={"HOME": home, "UBSAN_OPTIONS": "halt_on_error=1"},
            stdout=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.PIPE,
        )
        try:
            for _ in range(2):
                line = await child.stdout.readline()
                if not line.startswith(b"ssh-ed25519 "):
                    raise ValueError("missing enrolled public key")
                public_keys.append(asyncssh.import_public_key(line))
            if public_keys[0] == public_keys[1]:
                raise ValueError("shared host identity")
            child.stdin.write(b"+\n")
            await child.stdin.drain()
            if await asyncio.wait_for(child.wait(), 18):
                raise RuntimeError(f"transport client failed ({child.returncode})")
        finally:
            if child.returncode is None:
                child.kill()
                await child.wait()
        await asyncio.wait_for(half_closed.wait(), 2)
        if failures:
            raise failures[0]
        if silent_connections != 1 or requests != [1, 1, 0, 1]:
            raise ValueError(f"unexpected connections/auth requests: {silent_connections}, {requests}")
        if (3, public_keys[1]) not in attempts:
            raise ValueError("rejected peer never saw the enrolled key")
        if sorted(auth) != [(0, "tester"), (1, "tester"), (3, "tester")] or sorted(authorized) != [0, 1]:
            raise ValueError(f"pin mismatch reached auth, unexpected identity or repeated login: {auth}")
        expected_commands = [(i, cmd) for i in (0, 1) for cmd in ("hc connect", "hermes gateway tickets --serve --json")]
        if sorted(commands) != expected_commands:
            raise ValueError(f"unexpected or replayed exec: {commands}")
        if forwards != [(i, LOOPBACK, port) for i in (0, 1) for port in (echo_port, half_port)]:
            raise ValueError(f"unexpected forwarding: {forwards}")
        if min(exchanges[:2]) < 2 or exchanges[2:] != [1, 1]:
            raise ValueError(f"missing initial exchange or per-host rekey: {exchanges}")
        print(f"Pin mismatch: zero auth; two concurrent logins; rekeys: {exchanges[0] - 1}, {exchanges[1] - 1}")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
