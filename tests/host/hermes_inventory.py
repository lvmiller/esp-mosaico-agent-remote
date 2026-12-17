"""Optional offline oracle: generate real session.list pages in a fresh test store."""
import asyncio
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace


async def pages(root):
    home = Path.cwd().resolve()
    if os.environ.get("HERMES_HOME") != str(home) or home != Path.home().resolve() or any(home.iterdir()):
        raise RuntimeError("inventory requires a private empty test home")
    sys.path.insert(0, root)
    from hermes_constants import get_hermes_home
    if get_hermes_home().resolve() != home:
        raise RuntimeError("unexpected Hermes home")
    from gateway.config import GatewayConfig
    from gateway.session import SessionStore
    from gateway.session_authority import initialize_session_authority
    from gateway.session_controls import AuthorityConnection
    from tests.fixtures.storage_seed import seed_messages, seed_session

    store = SessionStore(home / "sessions", GatewayConfig())
    db = store.persistence
    connection = None
    try:
        allowed = {f"case-{n:02d}" for n in range(36)}
        for sid in sorted(allowed | {"not-offered"}):
            seed_session(db, sid, "cli", title=sid, model="test", cwd=str(home),
                         hidden=sid == "case-10", profile_name=None if sid in allowed else "unserved")
            seed_messages(db, sid, {"role": "user", "content": "disposable"})
            db.sessions.end(sid, "cli_exit")
        runner = SimpleNamespace(session_store=store, adapters={}, _draining=False, _cached_agent_for=lambda route: None)
        runner._adapter_for_source = lambda source: runner.adapters.get(source.platform)
        authority = await initialize_session_authority(runner, profile_id=str(home), instance_id="fixture")
        connection = AuthorityConnection(authority, object(), {"provider": "local", "user_id": "fixture",
                                         "profile_id": str(home), "instance_id": "fixture"})
        result, cursor = [], None
        while True:
            params = {"scope": "stored", "limit": 32, "picker": True, "include_hidden": True}
            if cursor:
                params["cursor"] = cursor
            reply = await connection.dispatch({"jsonrpc": "2.0", "id": 1, "method": "session.list", "params": params})
            page = reply["result"]
            result.append(page)
            cursor = page["next_cursor"]
            if cursor is None:
                break
            if len(result) >= 3:
                raise RuntimeError("unexpected page count")
        ids = [row["id"] for page in result for row in page["sessions"]]
        if set(ids) != allowed or len(ids) != len(allowed):
            raise RuntimeError("Hermes inventory disagrees with fixture")
        return result
    finally:
        if connection:
            await connection.close()
        store.close_all_db_handles()


if __name__ == "__main__":
    print(json.dumps(asyncio.run(pages(sys.argv[1])), separators=(",", ":")))
