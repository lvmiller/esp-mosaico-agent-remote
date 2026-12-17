"""Check the device's two-round overlap proof against isolated SSH peers."""
import asyncio
import hashlib
import os
import sys
import tempfile

import asyncssh


async def trial(executable, mode):
    with tempfile.TemporaryDirectory() as home:
        client = await asyncio.create_subprocess_exec(executable, env={**os.environ, 'HOME': home},
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
        auth = [False, False]
        first = [asyncio.Event(), asyncio.Event()]
        completed = [False, False]
        listeners = []

        def peer(i):
            async def exchange(reader, writer):
                try:
                    one = await reader.readline()
                    if not one.startswith(b'one:') or len(one) != 37:
                        return
                    first[i].set()
                    await asyncio.wait_for(first[1-i].wait(), 3)
                    if i == 1 and mode == 'drop':
                        return
                    prefix = (b'mac:', b'linux:')[i]
                    extra = prefix + b'two:' + one[4:] if i == 1 and mode == 'early' else b''
                    writer.write(prefix + one + extra)
                    two = await reader.readline()
                    if not two.startswith(b'two:') or len(two) != 37 or two[4:] == one[4:]:
                        return
                    if i == 1 and mode == 'replay':
                        writer.write(prefix + b'two:' + one[4:])
                        return
                    writer.write(prefix + two)
                    if i == 1 and mode == 'premature':
                        return
                    completed[i] = await reader.read(1) == b''
                    if completed[i]:
                        writer.write(prefix + b'end\n')
                finally:
                    writer.close()

            async def execute(process):
                if i == 1 and process.command == 'hc connect':
                    await exchange(process.stdin, process.stdout)
                else:
                    process.exit(1)

            class Peer(asyncssh.SSHServer):
                def public_key_auth_supported(self):
                    return True

                def validate_public_key(self, username, key):
                    auth[i] = True
                    return username == 'probe' and key == keys[i]

                def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
                    return exchange if not i and (dest_host, dest_port) == ('127.0.0.1', 48123) else False

            return Peer, execute

        try:
            keys = [asyncssh.import_public_key(await asyncio.wait_for(client.stdout.readline(), 3))
                    for _ in range(2)]
            assert keys[0] != keys[1]
            pins = []
            for i in range(2):
                server = asyncssh.generate_private_key('ssh-ed25519')
                cls, execute = peer(i)
                listener = await asyncssh.create_server(cls, '127.0.0.1', 0, server_host_keys=[server],
                                                       process_factory=execute, encoding=None)
                listeners.append(listener)
                pin = hashlib.sha256(server.public_data).hexdigest()
                if mode == 'mismatch' and i == 0:
                    pin = '00' * 32
                pins.append(pin)
                port = listeners[0].get_port() if mode == 'same_port' else listener.get_port()
                pin = pins[0] if mode == 'same_pin' else pin
                client.stdin.write(f'{port} {pin}\n'.encode())
            output, _ = await asyncio.wait_for(client.communicate(), 8)
            if mode == 'good':
                assert client.returncode == 0 and output == b'passed 2 2 0\n', output
                assert all(auth) and all(completed), (auth, completed)
            elif mode in ('same_port', 'same_pin'):
                assert client.returncode == 1 and not any(auth) and output == b'target 0 0 0\n', output
            elif mode == 'mismatch':
                assert client.returncode == 1 and not auth[0] and output.startswith(b'login '), output
            else:
                assert client.returncode == 1 and all(auth) and all(e.is_set() for e in first), output
                assert output.startswith((b'protocol ', b'stream ')), output
        finally:
            if client.returncode is None:
                client.kill()
                await client.wait()
            for listener in listeners:
                listener.close()
                await listener.wait_closed()


async def main():
    for mode in ('good', 'replay', 'mismatch', 'drop', 'early', 'premature', 'same_port', 'same_pin'):
        await trial(sys.argv[1], mode)
        print(f'network: {mode} ok')


if __name__ == '__main__':
    asyncio.run(main())
