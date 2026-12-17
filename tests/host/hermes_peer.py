"""Loopback only. SSH commands are assertions, never executed or interpolated."""
import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import struct
import subprocess
import sys
import tempfile

import asyncssh


def inventory():
    root = os.environ.get("HERMES_TEST_ROOT")
    if not root:
        rows = [dict(id=f"case-{i:02d}", session_id=f"case-{i:02d}", title="Fixture", running=False) for i in range(36)]
        return [dict(scope="stored", sessions=rows[:32], next_cursor="second"),
                dict(scope="stored", sessions=rows[32:], next_cursor=None)]
    root = Path(root).resolve()
    with tempfile.TemporaryDirectory(prefix="ar-hm-") as tmp:
        home = str(Path(tmp).resolve())
        env = {"HOME": home, "TMPDIR": home, "HERMES_HOME": home, "XDG_CONFIG_HOME": home,
               "XDG_CACHE_HOME": home, "XDG_STATE_HOME": home, "PATH": "/usr/bin:/bin"}
        cmd = [root / "venv/bin/python", "-I", "-B", Path(__file__).with_name("hermes_inventory.py"), root]
        if sys.platform == "darwin":
            # Never permit the optional offline oracle to write outside the
            # disposable home, read the account or contact a provider.
            policy = f'''(version 1)(allow default)(deny network*)
                (deny file-write*)(allow file-write* (subpath {json.dumps(home)}) (literal "/dev/null"))
                (deny file-read* (subpath {json.dumps(str(Path.home() / '.hermes'))}))
                (allow file-read* (subpath {json.dumps(str(root))}) (subpath {json.dumps(str(root.parent / 'tools'))}))
                (deny file-read* (regex #"/[.]env($|[.])"))'''
            cmd = ["/usr/bin/sandbox-exec", "-p", policy, *cmd]
        result = subprocess.check_output(cmd, env=env, cwd=home, timeout=16)
        print("Using installed Hermes session authority in an empty temporary home")
        return json.loads(result)


def frame(data, op=0x81):
    size = len(data)
    return (bytes([op, size]) if size < 126 else bytes([op, 126]) + size.to_bytes(2, "big")) + data


async def request(reader):
    op, length = await reader.readexactly(2)
    if op != 0x81 or not length & 128:
        raise ValueError("unmasked or unexpected client frame")
    length &= 127
    if length == 126:
        length = int.from_bytes(await reader.readexactly(2), "big")
    if length == 127 or length > 4096:
        raise ValueError("unexpected request size")
    mask = await reader.readexactly(4)
    body = await reader.readexactly(length)
    return json.loads(bytes(value ^ mask[i % 4] for i, value in enumerate(body)))


async def idle_line(reader):
    # The client deliberately drops its SSH socket at lock, loss and exit.
    # Only an idle read may see EOF this way; never mask a failed write,
    # malformed request or missing required exchange.
    try:
        return await reader.readline()
    except (ConnectionError, asyncssh.ConnectionLost):
        return b""


async def core(proc, emit):
    terminal = dict(address="t7", created_ms=1234, name="Build report", state="live", keep=False,
                    reported=True, argv=["/lab/agent"], foreground=dict(pid=82, argv=["/lab/agent"]),
                    status=dict(app="probe", state="idle"), turn=7, pid=82)
    answers = {
        "events.subscribe": dict(seq=1, terminals=[]),
        "terminal.list": dict(terminals=[terminal]),
        "terminal.get": terminal,
        "terminal.read": dict(text="Disposable output", complete=True),
    }
    answers["hello"] = dict(core=dict(id="local"), generation=1, framed=False,
                           methods=[*answers, "terminal.send", "terminal.interrupt"])
    while True:
        line = await idle_line(proc.stdin)
        if not line:
            return
        req = json.loads(line)
        if req["method"] in {"terminal.send", "terminal.interrupt"}:
            raise ValueError("dictation must not mutate a terminal")
        emit(dict(jsonrpc="2.0", id=req["id"], result=answers[req["method"]]))


async def main(client, pages, desk=False):
    host = asyncssh.generate_private_key("ssh-ed25519")
    public = None
    issued, redeemed, commands, errors = [], [], [], []
    audio_tickets, audio_redeemed, audio_complete = set(), set(), set()
    protocol = "hermes-gateway-v1"
    probe, attach, serve = ("hermes gateway tickets --probe --json", "hermes gateway attach --json",
                            "hermes gateway tickets --serve --json")

    class Peer(asyncssh.SSHServer):
        def begin_auth(self, username):
            return True

        def public_key_auth_supported(self):
            return True

        def validate_public_key(self, username, key):
            return username == "tester" and key == public

        def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
            return dest_host == "127.0.0.1" and dest_port == port

    async def process(proc):
        def emit(obj):
            proc.stdout.write(json.dumps(obj).encode() + b"\n")
        try:
            commands.append(proc.command)
            if proc.get_terminal_type() is not None:
                raise ValueError("no PTY allowed")
            if desk and proc.command == "hc connect":
                await core(proc, emit)
            elif proc.command == probe:
                emit(dict(protocol=1, purposes=["native-http", "interactive"]))
            elif proc.command == attach:
                emit(dict(state="ready", protocol=protocol, endpoint=endpoint,
                          url=f"ws://127.0.0.1:{port}/api/ws", ticket=secrets.token_urlsafe(24)))
            elif proc.command == serve:
                emit(dict(type="hello", protocol=1, endpoint=endpoint))
                line = await idle_line(proc.stdin) if desk else await proc.stdin.readline()
                if not line and desk:  # Lock may close the command before the request.
                    proc.exit(0)
                    return
                req = json.loads(line)
                token = secrets.token_urlsafe(24)
                if req == {"purpose": "interactive", "id": 1}:
                    issued.append(token)
                elif req == {"purpose": "native-http", "id": 1, "profile": "default"}:
                    audio_tickets.add(token)
                else:
                    raise ValueError("unexpected ticket purpose or profile")
                emit(dict(id=1, ok=True, ticket=token, expires_in=30))
                if await idle_line(proc.stdin):
                    raise ValueError("unexpected additional ticket request")
            else:
                raise ValueError("command not allowed")
            proc.exit(0)
        except Exception as exc:
            errors.append(type(exc).__name__)
            proc.exit(1)

    async def gateway(reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            path, *lines = head.decode("ascii").split("\r\n")
            headers = {}
            for line in filter(None, lines):
                name, value = line.split(": ", 1)
                name = name.lower()
                if name in headers:
                    raise ValueError("duplicate header")
                headers[name] = value
            if "origin" in headers or headers["host"] != f"127.0.0.1:{port}":
                raise ValueError("invalid loopback destination")
            if path == "POST /api/audio/transcribe?profile=default HTTP/1.1":
                token = headers.get("x-hermes-gateway-ticket")
                if token not in audio_tickets or token in audio_redeemed or len(redeemed) < 2:
                    raise ValueError("invalid audio scope or ticket reuse")
                audio_redeemed.add(token)
                length = int(headers["content-length"])
                if (length > 45000 or headers["content-type"] != "application/json"
                        or "transfer-encoding" in headers or "authorization" in headers):
                    raise ValueError("invalid audio request")
                data = json.loads(await reader.readexactly(length))
                prefix = "data:audio/wav;base64,"
                if (set(data) != {"data_url", "mime_type"} or data["mime_type"] != "audio/wav"
                        or not data["data_url"].startswith(prefix)):
                    raise ValueError("invalid data URL")
                wav = base64.b64decode(data["data_url"][len(prefix):], validate=True)
                canonical = struct.pack("<4sI8sIHHIIHH4sI", b"RIFF", 32036, b"WAVEfmt ", 16,
                                        1, 1, 16000, 32000, 2, 16, b"data", 32000)
                if len(wav) != 32044 or not wav.startswith(canonical):
                    raise ValueError("invalid WAV")
                if not desk and wav[44:] != b"\x01\x02\x03\x04" + bytes(31994) + b"\x7f\x80":
                    raise ValueError("wrong PCM data")
                audio_complete.add(token)
                body = json.dumps(dict(ok=True, transcript="Approve once" if desk else "Review sample draft",
                                       provider="fixture")).encode()
                writer.write(f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n"
                             "Connection: close\r\n\r\n".encode())
                await writer.drain()
                writer.write(body)
                await writer.drain()
                return
            if path != "GET /api/ws HTTP/1.1":
                raise ValueError("unexpected route")
            if issued[-1] in redeemed or headers["sec-websocket-protocol"] != f"{protocol}, hermes-gateway-ticket.{issued[-1]}":
                raise ValueError("ticket scope or reuse")
            redeemed.append(issued[-1])
            if len(redeemed) == 1:
                writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
            nonce = headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            accept = base64.b64encode(hashlib.sha1(nonce.encode()).digest()).decode()
            writer.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                          f"Sec-WebSocket-Protocol: {protocol}\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").encode())
            writer.write(frame(b'{"jsonrpc":"2.0","method":"event","params":{"type":"gateway.ready","payload":{"session_authority":true}}}'))
            await writer.drain()
            cursor = None
            for method, result in [("client.capabilities", {"server_requests": ["approval"]}),
                                   ("profiles.list", {"profiles": [{"name": "default", "path": "/lab"}]}),
                                   ("runtime.describe", dict(profile_id="/lab", instance_id="fixture", authority_epoch=1,
                                                             capabilities=["event-replay-v1", "session-transcript-v1",
                                                                           "durable-admission-v1"])),
                                   ("session.list", dict(scope="live", sessions=[])), *[("session.list", p) for p in pages]]:
                req = await request(reader)
                params = req["params"]
                if req["method"] != method:
                    raise ValueError("unexpected RPC method")
                if method == "session.list":
                    if (params["profile"] != "default" or not params["include_hidden"] or params["scope"] != result["scope"]
                            or params.get("cursor") != cursor):
                        raise ValueError("unexpected picker parameters")
                    cursor = result.get("next_cursor")
                data = json.dumps(dict(jsonrpc="2.0", id=req["id"], result=result)).encode()
                writer.write(frame(data[:7], 1) + frame(data[7:], 0x80))
                await writer.drain()
            if desk and len(redeemed) == 2:
                req = await request(reader)
                if req["method"] != "session.transcript" or req["params"]["session_id"] != "case-01":
                    raise ValueError("wrong dashboard target")
                result = dict(session_id="case-01", rows=[dict(role="agent", text="Pinned transcript")],
                              reset=False, next_cursor=None)
                writer.write(frame(json.dumps(dict(jsonrpc="2.0", id=req["id"], result=result)).encode()))
                await writer.drain()
            try:
                await reader.read()
            except ConnectionError:
                pass  # All required WebSocket exchanges completed before teardown.
        except Exception as exc:
            errors.append(type(exc).__name__)
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(gateway, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        endpoint = dict(instance_id="fixture", authority_epoch=1, profile_id="/lab", runtime_protocol=1,
                        api_origin=f"http://127.0.0.1:{port}")
        async with asyncssh.create_server(Peer, "127.0.0.1", 0, config=None, gss_host=None, server_host_keys=[host],
                                          process_factory=process, encoding=None, agent_forwarding=False, x11_forwarding=False) as listener:
            app = await asyncio.create_subprocess_exec(client, str(listener.get_port()), hashlib.sha256(host.public_data).hexdigest(),
                                                       stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                                                       env={"UBSAN_OPTIONS": "halt_on_error=1"})
            try:
                public = asyncssh.import_public_key(await app.stdout.readline())
                app.stdin.write(b"+\n")
                await app.stdin.drain()
                failed = await asyncio.wait_for(app.wait(), 16)
                if desk:
                    # Idle lock closes private channels and may refresh them on the same SSH connections.
                    valid = commands.count("hc connect") >= 2 and len(redeemed) >= 2 and len(audio_complete) == 1
                else:
                    valid = (commands == [probe, attach, serve]*2 + [serve] and len(redeemed) == 2
                             and len(audio_complete) == 1 and audio_complete == audio_redeemed == audio_tickets)
                if failed or not valid or errors:
                    raise RuntimeError(f"SSH fixture failed: commands={len(commands)} dials={len(redeemed)} errors={errors}")
                print((await app.stdout.read()).decode().strip())
            finally:
                if app.returncode is None:
                    app.kill()
                    await app.wait()


if __name__ == "__main__":
    desk = sys.argv[2:] == ["--desk"]
    if desk:
        os.environ.pop("HERMES_TEST_ROOT", None)
    asyncio.run(main(sys.argv[1], inventory(), desk))
