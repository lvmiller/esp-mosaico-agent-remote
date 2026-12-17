"""Two authenticated, non-PTY hc connect streams, never the operator's Core."""

import asyncio
from contextlib import asynccontextmanager
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import asyncssh


@asynccontextmanager
async def scratch_core(client, hc, root):
    # hc sessions share config by default. Isolate state, templates, sockets and
    # HOME, and do not pass the caller's terminal identity, agent or login env.
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(root),
        "TMPDIR": str(root),
        "XDG_CONFIG_HOME": str(root / "config"),
        "XDG_RUNTIME_DIR": str(root),
        "XDG_STATE_HOME": str(root / "state"),
        "HC_SESSION": "ar" + secrets.token_hex(6),
        "HC_SOCKET": str(root / "core.sock"),
    }

    def core(*args):
        return json.loads(subprocess.check_output([hc, *args], cwd=root, env=env, timeout=8))

    lab = SimpleNamespace(enrolled=None, connection=None, sends=0, channels=0, core=core)

    class Peer(asyncssh.SSHServer):
        def connection_made(self, conn):
            lab.connection = conn

        def begin_auth(self, username):
            return True

        def public_key_auth_supported(self):
            return True

        def validate_public_key(self, username, key):
            return username == "probe" and key == lab.enrolled

    async def relay(src, dst):
        while data := await src.read(4096):
            dst.write(data)
            await dst.drain()

    async def reap(child):
        child.stdin.close()
        try:
            await asyncio.wait_for(child.wait(), 2)
        except asyncio.TimeoutError:
            if child.returncode is None:
                child.kill()
            await child.wait()

    async def requests(src, dst):
        async for line in src:
            if json.loads(line)["method"] == "terminal.send":
                lab.sends += 1
            dst.write(line)
            await dst.drain()

    async def channel(proc):
        if proc.command != "hc connect" or proc.get_terminal_type() is not None or len(children) >= 2:
            proc.exit(1)
            return
        # Never evaluate the peer-supplied command, even in this disposable account.
        child = await asyncio.create_subprocess_exec(
            hc, "connect", env=env, cwd=root, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE
        )
        children.append(child)
        lab.channels += 1
        tasks = [asyncio.create_task(requests(proc.stdin, child.stdin)), asyncio.create_task(relay(child.stdout, proc.stdout))]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        except (asyncssh.ConnectionLost, BrokenPipeError, ConnectionResetError):
            pass  # The two-host test deliberately removes a live transport.
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            proc.exit(0)

    children = []
    host = asyncssh.generate_private_key("ssh-ed25519")
    probe = root / "probe"
    probe.symlink_to(client)
    templates = root / "config" / "herdr-core" / "templates"
    templates.mkdir(parents=True)
    (templates / "lab-check.md").write_text(f"---\ncommand: {probe}\n---\ncheck launch\n", encoding="ascii")
    socket = Path(env["HC_SOCKET"])
    try:
        identity = core("server", "start", "--json")["core"]["id"]
        if not socket.is_socket() or core("ls", "--json")["terminals"]:
            raise RuntimeError("expected empty scratch Core")
        async with asyncssh.create_server(
            Peer, "127.0.0.1", 0, config=None, gss_host=None, server_host_keys=[host], process_factory=channel,
            encoding=None, agent_forwarding=False, x11_forwarding=False,
        ) as listener:
            lab.args = (str(listener.get_port()), hashlib.sha256(host.public_data).hexdigest(), identity, probe)
            yield lab
    finally:
        try:
            if socket.is_socket():
                if not core("server", "stop", "--json").get("stopped") or socket.is_socket():
                    raise RuntimeError("scratch Core did not shut down")
        finally:
            await asyncio.gather(*(reap(child) for child in children))


@asynccontextmanager
async def enrolled_client(executable, root, *labs):
    args = [value for lab in labs for value in lab.args]
    app = await asyncio.create_subprocess_exec(
        executable, *args, env={"HOME": str(root), "UBSAN_OPTIONS": "halt_on_error=1"}, cwd=root,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
    )
    try:
        for lab in labs:
            lab.enrolled = asyncssh.import_public_key(await asyncio.wait_for(app.stdout.readline(), 5))
        if len({lab.enrolled.public_data for lab in labs}) != len(labs):
            raise RuntimeError("device identities must differ across hosts")
        app.stdin.write(b"+")
        await app.stdin.drain()
        yield app
    finally:
        if app.returncode is None:
            app.kill()
            await app.wait()


async def exercise(client, hc, root):
    async with scratch_core(client, hc, root) as lab, enrolled_client(client, root, lab) as app:
        if await asyncio.wait_for(app.stdout.readline(), 6) != b"subscribed\n":
            raise RuntimeError("missing initial template inventory")
        lab.core("run", "--bg", "--no-notify", "--name", "sample", "--", str(lab.args[3]))
        if await asyncio.wait_for(app.stdout.readline(), 20) != b"launch confirmed\n" or await app.wait():
            raise RuntimeError("missing confirmed Core action")
        if len(lab.core("ls", "--json")["terminals"]) != 2:
            raise RuntimeError("expected the sample and exactly one launch")
        if lab.channels != 2:
            raise RuntimeError("unexpected number of Core channels")
    print("Isolated Core: pinned SSH, events, output, reply, observed interrupt, one template launch, shutdown")


async def two_hosts(probe, hc, root, driver):
    first, second = root / "first", root / "second"
    first.mkdir()
    second.mkdir()
    async with scratch_core(probe, hc, first) as a, scratch_core(probe, hc, second) as b:
        if a.args[2] == b.args[2]:
            raise RuntimeError("expected independent Core identities")
        for lab in (a, b):
            lab.core("run", "--bg", "--no-notify", "--name", "sample", "--", str(lab.args[3]))
        async with enrolled_client(driver, root, a, b) as app:
            if await asyncio.wait_for(app.stdout.readline(), 12) != b"drop first\n":
                raise RuntimeError("first host did not reach review")
            a.connection.abort()
            await a.connection.wait_closed()
            app.stdin.write(b"+")
            await app.stdin.drain()
            if await asyncio.wait_for(app.wait(), 12):
                raise RuntimeError("dashboard did not finish the surviving reply")
            if (a.sends, b.sends) != (0, 1):
                raise RuntimeError(f"unexpected delivery counts: {a.sends}, {b.sends}")
            for lab, expected in ((a, "idle"), (b, "working")):
                row, = lab.core("ls", "--json")["terminals"]
                # hc ls flattens the status object returned by terminal.list.
                if row["status"] != expected:
                    raise RuntimeError(f"expected {expected} after reply, got {row['status']}")
            print((await app.stdout.read()).decode().strip())


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ar-hc-", dir="/tmp") as directory:
        args = (os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), Path(directory))
        if len(sys.argv) == 4:
            asyncio.run(two_hosts(*args, os.path.abspath(sys.argv[3])))
        else:
            asyncio.run(exercise(*args))
