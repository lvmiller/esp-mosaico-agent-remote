# SPDX-License-Identifier: Apache-2.0
import asyncio
from contextlib import AsyncExitStack
import hashlib
import socket
import sys
import tempfile

import asyncssh


async def main(executable):
    loopback = '127.0.0.1'
    host = asyncssh.generate_private_key('ssh-ed25519')
    unknown = asyncssh.generate_private_key('ssh-ed25519')
    authenticated = []

    class Peer(asyncssh.SSHServer):
        def __init__(self, trusted):
            self.trusted = trusted

        def begin_auth(self, username):
            authenticated.append((self.trusted, username))
            return True

        def public_key_auth_supported(self):
            return True

        def validate_public_key(self, username, key):
            return username == 'tester' and key == public

    async def process(proc):
        proc.stdout.write(b'ready')
        await proc.stdin.read()

    async def invalid(_reader, writer):
        writer.write(b'SSH-1.0-invalid\r\n')
        await writer.drain()
        writer.close()

    async with AsyncExitStack() as stack:
        async def listen(key):
            return await stack.enter_async_context(await asyncssh.create_server(
                lambda: Peer(key is host), loopback, 0, config=None, gss_host=None, server_host_keys=[key],
                process_factory=process, encoding=None, agent_forwarding=False, x11_forwarding=False))

        listener = await listen(host)
        changed = await listen(unknown)
        bad = await stack.enter_async_context(await asyncio.start_server(invalid, loopback, 0))
        unused = stack.enter_context(socket.socket())
        unused.bind((loopback, 0))
        home = stack.enter_context(tempfile.TemporaryDirectory())
        child = await asyncio.create_subprocess_exec(
            executable, str(listener.get_port()), hashlib.sha256(host.public_data).hexdigest(),
            str(unused.getsockname()[1]), str(bad.sockets[0].getsockname()[1]), str(changed.get_port()),
            env={'HOME': home, 'UBSAN_OPTIONS': 'halt_on_error=1'}, stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE)
        try:
            assert child.stdout is not None and child.stdin is not None
            public = asyncssh.import_public_key(await child.stdout.readline())
            child.stdin.write(b'+')
            await child.stdin.drain()
            if await child.wait() or authenticated != [(True, 'tester')] * 3:
                raise AssertionError('unexpected authentication or VPN route failure')
        finally:
            if child.returncode is None:
                child.kill()
                await child.wait()


asyncio.run(main(sys.argv[1]))
