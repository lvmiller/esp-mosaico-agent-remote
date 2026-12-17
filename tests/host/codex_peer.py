"""Only pinned loopback SSH and synthetic app-server messages. No login files, shell or real provider."""
import asyncio
import hashlib
import json
import sys

import asyncssh


async def serve(proc, events):
    assert proc.command == 'codex app-server --listen stdio://' and proc.get_terminal_type() is None
    proc.stderr.write('stderr should never be on screen\n')
    work = '/lab/mosaico'
    model = 'fixture-two'
    thread = dict(id='thread-a', cwd=work, model=model, modelProvider='openai', ephemeral=True, cliVersion='0.153.4',
                  canAcceptDirectInput=True, status=dict(type='idle'), turns=[])
    turn = dict(id='turn-a', items=[], status='inProgress', error=None)

    def emit(**fields):
        proc.stdout.write(json.dumps(fields) + '\n')

    async for line in proc.stdin:
        message = json.loads(line)
        assert 'jsonrpc' not in message
        method = message['method']
        args = message.get('params', {})
        events.append(method)
        if method == 'initialize':
            assert args['capabilities']['experimentalApi'] is True
            result = dict(userAgent='mosaico/0.153.4 (Linux; arm64) unknown (mosaico; 1.4.2)',
                          platformFamily='unix', platformOs='linux')
        elif method == 'initialized':
            assert 'id' not in message
            continue
        elif method == 'account/read':
            assert args['refreshToken'] is False
            result = dict(account=dict(type='apiKey'), requiresOpenaiAuth=True)
        elif method == 'model/list':
            result = dict(data=[dict(id='opaque-'+name, model='fixture-'+name, displayName='Same label',
                                     hidden=False, isDefault=False) for name in ['one', 'two']], nextCursor=None)
        elif method == 'thread/start':
            assert args['model'] == model and args['modelProvider'] == 'openai' and not args['allowProviderModelFallback']
            assert args['ephemeral'] and args['approvalPolicy'] == 'never' and args['cwd'] == work
            assert args['runtimeWorkspaceRoots'] == args['environments'] == []
            profile = args['permissions']
            assert args['config']['permissions'][profile] == {'network': {'enabled': False},
                                                           'filesystem': {work: 'read'}}
            result = dict(thread=thread, model=model, modelProvider='openai', approvalPolicy='never', cwd=work,
                          runtimeWorkspaceRoots=[], activePermissionProfile=dict(id=profile, extends=None),
                          sandbox=dict(type='readOnly', networkAccess=False), instructionSources=[], serviceTier=None)
        elif method == 'mcpServerStatus/list':
            assert args['threadId'] == thread['id']
            result = dict(data=[], nextCursor=None)
        elif method == 'turn/start':
            run = events.count('turn/start')
            assert events.count('account/read') == 3 * run and events.count('mcpServerStatus/list') == run
            assert args['threadId'] == thread['id'] and args['model'] == model and args['approvalPolicy'] == 'never'
            assert args['environments'] == []
            assert [(a['type'], a['text']) for a in args['input']] == [('text', 'Show the test summary')]
            result = dict(turn=turn)
        elif method == 'turn/interrupt':
            assert args == dict(threadId='thread-a', turnId='turn-a')
            result = {}
        else:
            raise ValueError('Unexpected method: ' + method)
        if method == 'turn/interrupt':
            proc.stdout.write('"}}\n')  # Finish the deliberately fragmented delta below.
        emit(id=message['id'], result=result)
        if method == 'thread/start':
            emit(method='thread/started', params=dict(thread=thread))
        if method == 'turn/start':
            emit(method='turn/started', params=dict(threadId='thread-a', turn=turn))
            if run == 2:
                emit(method='model/rerouted', params=dict(threadId='thread-a', turnId='turn-a', fromModel=model, toModel='other'))
                return
            if run == 3:
                turn.update(status='completed', items=[dict(type='agentMessage', id='msg', text='Final answer')])
                emit(method='turn/completed', params=dict(threadId='thread-a', turn=turn))
                proc.exit(0)
                return
            for target, delta in [('other', 'unrelated'), ('thread-a', 'Partial '), ('thread-a', 'answer')]:
                emit(method='item/agentMessage/delta', params=dict(threadId=target, turnId='turn-a', itemId='msg', delta=delta))
            # A scoped stop must reach the host even between fragments of stdout.
            proc.stdout.write('{"method":"item/agentMessage/delta","params":{"threadId":"thread-a",'
                              '"turnId":"turn-a","itemId":"msg","delta":"')
        if method == 'turn/interrupt':
            turn['status'] = 'interrupted'
            emit(method='turn/completed', params=dict(threadId='thread-a', turn=turn))
            proc.exit(0)
            return


async def main(client):
    host = asyncssh.generate_private_key('ssh-ed25519')
    public = None
    events = []
    errors = []

    class Peer(asyncssh.SSHServer):
        def begin_auth(self, username):
            return True

        def public_key_auth_supported(self):
            return True

        def validate_public_key(self, username, key):
            return username == 'tester' and key == public

    async def process(proc):
        try:
            await serve(proc, events)
        except (asyncssh.ConnectionLost, BrokenPipeError):
            pass
        except Exception as exc:
            errors.append(exc)
            proc.exit(1)

    async with asyncssh.create_server(Peer, '127.0.0.1', 0, config=None, gss_host=None, server_host_keys=[host],
                                      process_factory=process, agent_forwarding=False, x11_forwarding=False) as listener:
        app = await asyncio.create_subprocess_exec(client, str(listener.get_port()), hashlib.sha256(host.public_data).hexdigest(),
                                                   stdout=asyncio.subprocess.PIPE, stdin=asyncio.subprocess.PIPE,
                                                   env={'UBSAN_OPTIONS': 'halt_on_error=1'})
        public = asyncssh.import_public_key(await app.stdout.readline())
        app.stdin.write(b'+')
        out, _ = await app.communicate()
        print(out.decode(), end='')
        if errors:
            raise errors[0]
        assert app.returncode == 0, events
        assert events[:4] == ['initialize', 'initialized', 'account/read', 'model/list']
        assert events.count('thread/start') == events.count('turn/start') == 3
        assert events.count('turn/interrupt') == 1


if __name__ == '__main__':
    asyncio.run(main(sys.argv[1]))
