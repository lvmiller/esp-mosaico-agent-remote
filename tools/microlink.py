"""Fetch once, then stage verified MicroLink sources offline for the S31 link probe."""

import argparse
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

import yaml

ROOT = Path(__file__).resolve().parents[1]
PORT = ROOT / 'tests/microlink'
COMMIT = 'b454b160c47c33d2c59f0230964bfbda0a409945'
PINS = {
    'microlink.zip': (
        'https://components.espressif.com/api/downloads/?object_type=component&object_id=858c8fd6-f538-410d-aa3e-0882c9c51208',
        'e2b7a468de79202fee443bb400189ca07eca7651238594b20259d25384a9ba26'),
    'upstream.zip': (
        f'https://codeload.github.com/CamM2325/microlink/zip/{COMMIT}',
        '3b902875196272b259a1a38d94d019ef56ae8487ae280d2b5df48783b8b89e71'),
    'cjson.zip': (
        'https://components-file.espressif.com/components/espressif/cjson/1.7.19~2/espressif__cjson-v1.7.19_2.zip',
        '2e13f18fa612d85eeec4001dee87b246beac64cf019bc28d4c4e2e1910adc7f1'),
}


def archive(path, fetch):
    url, digest = PINS[path.name]
    if fetch and not path.exists():
        data = subprocess.check_output(['curl', '-q', '-fsSL', '--proto', '=https', '--proto-redir', '=https',
                                        '--connect-timeout', '10', '--max-time', '90', url])
    else:
        if not path.is_file():
            raise SystemExit(f'Missing {path}; run python3 tools/microlink.py --fetch first')
        data = path.read_bytes()
    if sha256(data).hexdigest() != digest:
        raise SystemExit(f'{path}: SHA-256 mismatch; review the upstream artifact before changing pins')
    if fetch and not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as output:
            output.write(data)
    return ZipFile(BytesIO(data))


def files(package, prefix):
    return {entry.filename[len(prefix):]: package.read(entry) for entry in package.infolist()
            if entry.filename.startswith(prefix) and not entry.is_dir()}


def replace_once(data, old, new):
    if data.count(old) != 1:
        raise SystemExit(f'Unexpected MicroLink patch context: {old!r}')
    return data.replace(old, new)


def replace_span(data, first, following, replacement=b''):
    """Replace a section of the already digest-checked CRLF source, excluding following."""
    if data.count(first) != 1 or data.count(following) != 1 or data.index(first) >= data.index(following):
        raise SystemExit(f'Unexpected MicroLink section: {first!r}')
    return data[:data.index(first)] + replacement + data[data.index(following):]


def vault_port(ml):
    # No fallback provider: init must borrow an identity from the vault worker.
    header = replace_span(ml['include/microlink.h'], b'/**\r\n * @brief Factory reset',
                          b'/**\r\n * @brief Initialize MicroLink')
    ml['include/microlink.h'] = replace_once(header, b'} microlink_config_t;',
        b'    const uint8_t (*vault_keys)[32]; /* init only; machine, WG, DISCO */\r\n} microlink_config_t;')
    client = replace_span(ml['src/microlink.c'], b'/* NVS keys */', b'static void *cjson_psram_malloc',
                          b'#include "crypto.h"\r\n\r\n')
    client = replace_span(client, b' * Factory Reset\r\n', b' * Task Lifecycle\r\n')
    client = replace_span(client, b'/* Contexts allocated and not yet freed', b'uint32_t ml_tasks_alive(')
    client = replace_span(client, b'    /* Clear keys from memory */', b'    ESP_LOGI(TAG, "Destroyed");',
                          b'    crypto_zero(ml, sizeof(*ml));\r\n    free(ml);\r\n')
    client = replace_once(client, b'    if (!config) {',
                          b'    if (!config || !config->vault_keys || config->auth_key) {')
    client = replace_once(client, b'    ml->config = *config;',
                          b'    ml->config = *config;\r\n    ml->config.vault_keys = NULL;')
    imports = []
    for index, key in enumerate(('machine', 'wg', 'disco')):
        imports.append(f'    memcpy(ml->{key}_private_key, config->vault_keys[{index}], 32);')
        imports.append(f'    if (x25519_base(ml->{key}_public_key, ml->{key}_private_key, 1) != 0) {{')
        imports.extend(('        crypto_zero(ml, sizeof(*ml));', '        free(ml);', '        return NULL;', '    }'))
    ml['src/microlink.c'] = replace_span(client, b'    /* Apply Kconfig priority peer',
                                         b'    /* Create event group */', ('\r\n'.join(imports) + '\r\n\r\n').encode())

    # Keep the live WireGuard table and endpoint updates. Do not build a flash
    # cache, restore peers before registration, or write on peer changes.
    del ml['src/ml_peer_nvs.c']
    ml['CMakeLists.txt'] = replace_once(ml['CMakeLists.txt'], b'    "src/ml_peer_nvs.c"\r\n', b'')
    wg = ml['src/ml_wg_mgr.c']
    wg = replace_span(wg, b'            if (merge_endpoints(e, update)) persist = true;',
                      b'            ESP_LOGD(TAG, "Refreshed peer', b'            merge_endpoints(e, update);\r\n')
    wg = replace_once(wg, b'            bool persist = false;\r\n', b'')
    wg = wg.replace(b'                persist = true;\r\n', b'')
    wg = replace_span(wg, b'    /* Persist to NVS for fast boot', b'    /* Send CallMeMaybe to trigger')
    wg = replace_once(wg, b'    ml_peer_nvs_remove(p->public_key);\r\n', b'')
    wg = replace_span(wg, b'    /* One flash write for everything', b'    while (xQueueReceive(ml->peer_update_queue,')
    wg = replace_once(wg, b'    ml_peer_nvs_batch_end();\r\n', b'')
    ml['src/ml_wg_mgr.c'] = replace_span(wg, b'    /* Load cached peers from NVS',
                                          b'    /* Wait for registration OR shutdown')


def tls_port(ml):
    # Guard DNS, TCP, BIO I/O (including retries), and the transition from
    # handshake to application data. The original bundle and hostname checks stay.
    for name in ('ml_coord', 'ml_coord_tls', 'ml_derp'):
        path = f'src/{name}.c'
        code = b'#include "vpn_clock.h"\r\n' + ml[path]
        if name != 'ml_coord_tls':
            loop = b'while (!(xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST)) {'
            code = replace_once(code, loop, loop + b'''
        if (!vpn_clock_ready()) {
            xEventGroupSetBits(ml->events, ML_EVT_SHUTDOWN_REQUEST);
            break;
        }'''.replace(b'\n', b'\r\n'))
            code = replace_once(code, b'if (ml_connect(sock, res->ai_addr, res->ai_addrlen) < 0)',
                                b'if (!vpn_clock_ready() || ml_connect(sock, res->ai_addr, res->ai_addrlen) < 0)')
        if name == 'ml_coord':
            entry = b'static int do_tcp_connect(microlink_t *ml) {'
            code = replace_once(code, entry, entry + b'\r\n    if (!vpn_clock_ready()) return -1;')
            for point in (b'xEventGroupSetBits(ml->events, ML_EVT_COORD_REGISTERED);',
                          b'/* Start streaming long-poll', b'state = COORD_LONG_POLL;'):
                code = replace_once(code, b'            ' + point,
                    b'            if (!vpn_clock_ready() || ml_shutdown_requested(ml)) break;\r\n            ' + point)
            code = replace_once(code, b'    /* Cleanup */\r\n    coord_close_conn(ml);',
                b'    xEventGroupClearBits(ml->events, ML_EVT_COORD_REGISTERED);\r\n'
                b'    ml->state = vpn_clock_ready() ? ML_STATE_IDLE : ML_STATE_ERROR;\r\n    coord_close_conn(ml);')
        else:
            prefix = 'coord' if name == 'ml_coord_tls' else 'ml_derp'
            for op, const, error in [('recv', '', 'RECV'), ('send', 'const ', 'SEND')]:
                signature = f'static int {prefix}_bio_{op}(void *ctx, {const}unsigned char *buf, size_t len) {{'.encode()
                code = replace_once(code, signature, signature +
                                    f'\r\n    if (!vpn_clock_ready()) return MBEDTLS_ERR_NET_{error}_FAILED;'.encode())
            code = b'#include "vpn_tls.h"\r\n' + code
            for op, count in zip(('handshake', 'read', 'write'), (1, 1, 1) if name == 'ml_coord_tls' else (1, 4, 2)):
                api = f'mbedtls_ssl_{op}('.encode()
                if code.count(api) != count:
                    raise SystemExit(f'Unexpected {name} TLS {op} calls')
                code = code.replace(api, f'vpn_tls_{op}('.encode())
            if name == 'ml_derp':
                entry = b'esp_err_t ml_derp_connect(microlink_t *ml) {'
                code = replace_once(code, entry, entry + b'\r\n    if (!vpn_clock_ready()) return ESP_ERR_INVALID_STATE;')
                marker = b'    ml->derp.connected = true;'
                code = replace_once(code, marker,
                    b'    if (!vpn_clock_ready() || ml_shutdown_requested(ml)) {\r\n'
                    b'        derp_tls_abort(ml, sock);\r\n        return ESP_ERR_INVALID_STATE;\r\n    }\r\n' + marker)
        ml[path] = code


def peer_port(ml, wg):
    # A successful queue submission is not a successful handshake request.
    # Correlate the WG task's reply without keeping a pointer to a closed route.
    header = b'#include "vpn_request.h"\r\n' + ml['include/microlink_internal.h']
    field = b'    uint32_t netmap_gen;        /* full-netmap generation (0 = delta update) */'
    header = replace_once(header, field, field + b'\r\n    unsigned vpn_cookie;')
    field = b'    uint32_t wg_session_up_ip[ML_MAX_PEERS];'
    header = replace_once(header, field, field + b'\r\n    vpn_request_t vpn_handshake;')
    api = b'esp_err_t ml_wg_mgr_post_request(microlink_t *ml, int action, uint32_t vpn_ip)'
    tagged = b'esp_err_t vpn_post_request(microlink_t *ml, int action, uint32_t vpn_ip, unsigned cookie)'
    ml['include/microlink_internal.h'] = replace_once(header, api + b';', api + b';\r\n' + tagged + b';')
    wg = replace_once(wg, api + b' {', api + b' {\r\n    return vpn_post_request(ml, action, vpn_ip, 0);\r\n}\r\n\r\n'
                      + tagged + b' {')
    wg = replace_once(wg, b'    req->action = action;', b'    req->vpn_cookie = cookie;\r\n    req->action = action;')
    wg = replace_span(wg, b'        case ML_PEER_REQ_HANDSHAKE:', b'        case ML_PEER_REQ_CMM_ALL:', b'''        case ML_PEER_REQ_HANDSHAKE: {
            unsigned id = update->vpn_cookie;
            vpn_request_t *q = &ml->vpn_handshake;
            if (id && atomic_load(&q->reply) != id) break;
            bool ok = wg_mgr_trigger_handshake(ml, update->vpn_ip) == ESP_OK;
            if (ok) wg_mgr_send_cmm(ml, update->vpn_ip);
            if (id) vpn_request_complete(q, id, ok);
            break;
        }
'''.replace(b'\n', b'\r\n'))
    for indent, peer in ((12, 'e'), (8, 'p')):
        remove = b' ' * indent + f'wireguardif_remove_peer((struct netif *)ml->wg_netif, (u8_t){peer}->wg_peer_index);'.encode()
        wg = replace_once(wg, remove, b' ' * indent +
                          b'__atomic_store_n(&ml->wg_session_up_ip[idx], 0, __ATOMIC_RELEASE);\r\n' + remove)
    return wg


def network_port(ml):
    # No unbound TCP entry point, STUN resolver, optional management service,
    # or router in the component. Disabling enable_stun alone has no effect in 2.3.0.
    cmake = ml['CMakeLists.txt']
    # Keep ml_routes.c: the packet filter needs both containment functions.
    for stem in ('ml_tcp', 'ml_stun', 'ml_config_httpd', 'ml_ota', 'ml_nat66'):
        path = f'src/{stem}.c'
        if stem != 'ml_nat66':  # named by the separate upstream host harness
            del ml[path]
        cmake = replace_once(cmake, f'    "{path}"\r\n'.encode(), b'')
    for dep in ('esp_http_server', 'app_update'):
        cmake = replace_once(cmake, f'    {dep}\r\n'.encode(), b'')
    ml['CMakeLists.txt'] = replace_once(cmake, b'set(SRCS\r\n',
        b'set(SRCS\r\n    "src/vpn_clock.c"\r\n    "src/vpn_netif.c"\r\n')
    for name in ('vpn_clock.c', 'vpn_clock.h', 'vpn_netif.c', 'vpn_netif.h', 'vpn_tls.h', 'vpn_request.h'):
        ml['src/' + name] = (PORT / name).read_bytes()

    client = replace_span(ml['src/microlink.c'], b'    /* Advertised subnet routes / exit node */',
                          b'    ml->state = ML_STATE_IDLE;\r\n    ml->coord_sock = -1;',
                          b'    if (config->advertise_routes) { free(ml); return NULL; }\r\n')
    client = replace_span(client, b'        ml_config_httpd_deinit(', b'        ml->config_httpd = NULL;')
    client = replace_once(client, b'    if (ml->config_httpd) {\r\n        ml->config_httpd = NULL;\r\n    }\r\n', b'')
    client = replace_span(client, b'    /* Start HTTP config server', b'    ESP_LOGI(TAG, "All tasks started");')
    client = replace_span(client, b"    /* The config UI's handlers", b"    /* coord's reconnect backoff")
    client = replace_span(client, b'    /* First boot of an OTA-updated firmware:', b'    ml->state = ML_STATE_WIFI_WAIT;')
    client = replace_once(client, b', ml->stun_rx_queue };', b' };')
    client = replace_once(client, b'!ml->stun_rx_queue || ', b'')
    ml['src/microlink.c'] = b''.join(line for line in client.splitlines(keepends=True)
                                      if b'stun_rx_queue' not in line)

    coord = replace_once(ml['src/ml_coord.c'], b'    COORD_STUN_PROBE,\r\n', b'')
    if coord.count(b'state = COORD_STUN_PROBE;') != 2:
        raise SystemExit('Unexpected initial or reconnect path')
    coord = coord.replace(b'state = COORD_STUN_PROBE;', b'state = COORD_DNS_RESOLVE;')
    coord = replace_span(coord, b'        case COORD_STUN_PROBE:', b'        case COORD_DNS_RESOLVE:')
    coord = replace_span(coord, b'                /* Check for STUN response in queue',
                         b'                /* Periodic DERP NotePreferred')
    coord = replace_span(coord, b'        if (ml->stun_nat_checked)', b'        cJSON_AddItemToObject(hostinfo, "NetInfo"')
    coord = replace_span(coord, b'    if (ml->route_count > 0 || ml->route6_count > 0)',
                         b'    cJSON_AddItemToObject(root, "Hostinfo", hostinfo);')
    coord = replace_span(coord, b'    /* PPP endpoint (cellular)', b'    if (count > 0) {\r\n        ESP_LOGI(TAG, "MapRequest')
    coord = replace_once(coord, b'    if (ml->stun_public_ip == 0 && !ml->stun_has_ipv6) {\r\n'
                         b'        ESP_LOGD(TAG, "No STUN endpoints yet, skipping endpoint update");\r\n'
                         b'        return 0;  /* Nothing to send */\r\n    }\r\n', b'')
    coord = replace_span(coord, b'            /* Send initial endpoint update if STUN',
                         b'            /* Send initial HTTP/2 PING', b'            do_send_endpoint_update(ml, &noise);\r\n')
    ml['src/ml_coord.c'] = replace_once(coord, b'            ml_ota_confirm();\r\n', b'')

    io = replace_span(ml['src/ml_net_io.c'], b'    case PKT_STUN:', b'    case PKT_DISCO:',
                      b'    case PKT_STUN: free(data); break;\r\n')
    io = replace_span(io, b'        /* Add STUN socket (IPv4)', b'        if (max_fd < 0)')
    ml['src/ml_net_io.c'] = replace_span(io, b'        /* Process STUN socket (IPv4)',
        b'    ESP_LOGI(TAG, "Net I/O task exiting");', b'    }\r\n')
    ml['src/ml_zerocopy.c'] = replace_span(ml['src/ml_zerocopy.c'], b'    } else if (is_stun) {',
        b'    } else if (len >= 4 && ml->wg_netif)', b'    } else if (is_stun) {\r\n        pbuf_free(p);\r\n')

    wg = b'#include "vpn_netif.h"\r\n' + peer_port(ml, ml['src/ml_wg_mgr.c'])
    wg = replace_span(wg, b'    /* 2. STUN public endpoint', b'    if (ep_count == 0) {')
    wg = replace_span(wg, b'        /* After STUN completes, broadcast', b'        /* Process DISCO packets */')
    wg = replace_once(wg, b'    bool stun_cmm_sent = false;  /* One-shot: send CMMs after first STUN result */\r\n', b'')
    wg = replace_once(wg, b'    bool napt_failed;', b'    void *owner;\r\n    bool collision;\r\n    bool napt_failed;')
    wg = replace_once(wg, b'wg_netif_up_ctx_t ctx = { .netif = netif,',
                      b'wg_netif_up_ctx_t ctx = { .owner = ml, .netif = netif,')
    wg = replace_once(wg, b'    ctx->netif->next = netif_list;',
        b'    if (!vpn_netif_claim(ctx->netif, ctx->owner)) {\r\n'
        b'        ctx->collision = true;\r\n        xSemaphoreGive(ctx->done);\r\n        return;\r\n    }\r\n'
        b'    ctx->netif->next = netif_list;')
    wg = replace_once(wg, b'        if (ctx.napt_failed) {',
        b'        if (ctx.collision) {\r\n            wg_free_unlinked_device(netif);\r\n'
        b'            free(netif);\r\n            return ESP_FAIL;\r\n        }\r\n        if (ctx.napt_failed) {')
    wg = replace_once(wg, b'    netif_set_down((struct netif *)arg);',
                      b'    vpn_netif_release(arg);\r\n    netif_set_down((struct netif *)arg);')
    ml['src/ml_wg_mgr.c'] = replace_once(wg, b'    netif_remove(netif);',
                                        b'    vpn_netif_release(netif);\r\n    netif_remove(netif);')
    tls_port(ml)


def port_sources(archives, fetch):
    with archive(archives / 'microlink.zip', fetch) as package, archive(archives / 'upstream.zip', fetch) as upstream:
        ml = files(package, 'microlink/')
        base = f'microlink-{COMMIT}/'
        source = files(upstream, base + 'components/microlink/')
        tests = files(upstream, base + 'test/host/')
        if upstream.comment != COMMIT.encode() or ml.keys() != source.keys():
            raise SystemExit('Unexpected MicroLink commit or component file list')
        for name, data in ml.items():
            # The registry reserializes the manifest without comments.
            if data != source[name] and (name != 'idf_component.yml' or
                                        yaml.safe_load(data) != yaml.safe_load(source[name])):
                raise SystemExit(f'Registry and upstream disagree: {name}')
    with archive(archives / 'cjson.zip', fetch) as package:
        cjson = files(package, '')

    vault_port(ml)
    network_port(ml)
    ml['src/ml_hostname.h'] = (PORT / 'ml_hostname.h').read_bytes()
    wg = replace_once(ml['src/ml_wg_mgr.c'], b'#include <string.h>', b'#include <string.h>\r\n#include "ml_hostname.h"')
    ml['src/ml_wg_mgr.c'] = replace_once(wg,
        b"strncpy(p->hostname, update->hostname, sizeof(p->hostname) - 1);\r\n"
        b"    p->hostname[sizeof(p->hostname) - 1] = '\\0';",
        b'ml_copy_hostname(p->hostname, sizeof(p->hostname), update->hostname);')

    staged = {f'components/microlink/{name}': data for name, data in ml.items()}
    staged.update({f'components/espressif__cjson/{name}': data for name, data in cjson.items()})
    staged.update({f'test/host/{name}': data for name, data in tests.items()})
    for name in ('CMakeLists.txt', 'idf_component.yml', 'vpn_session.h', 'vpn_session.c', 'vpn_device.c',
                 'vpn_route.h', 'vpn_route.c'):
        staged[f'components/microlink_port/{name}'] = (PORT / name).read_bytes()
    # A new component manifest makes the IDF solver re-resolve even unrelated packages.
    constraints = [f"{name}=={item['version']}\n" for name, item in locked().items()
                   if item['source']['type'] == 'service']
    staged['constraints.txt'] = ''.join(constraints).encode()
    return staged


def stage(directory, expected):
    if directory.is_symlink():
        raise SystemExit(f'Refusing symlink: {directory}')
    if directory.exists():
        for path in directory.rglob('*'):
            if path.is_symlink() or (not path.is_dir() and path.relative_to(directory).as_posix() not in expected):
                raise SystemExit(f'Unexpected staged input: {path}')
        for name, data in expected.items():
            path = directory / name
            if not path.is_file() or path.read_bytes() != data:
                raise SystemExit(f'Changed staged input: {path}; use a fresh build directory')
        return
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=directory.parent) as temp:
        for name, data in expected.items():
            if Path(name).is_absolute() or '..' in Path(name).parts:
                raise SystemExit(f'Invalid archive path: {name}')
            path = Path(temp) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        Path(temp).rename(directory)


def locked():
    return yaml.safe_load((ROOT / 'dependencies.lock').read_bytes())['dependencies']


def verify_lock(path, *, pending_kconfig=False):
    actual = yaml.safe_load(path.read_bytes())['dependencies']
    for name, expected in locked().items():
        # On the first discovery pass IDF omits optional UI packages until
        # Kconfig is known. Every selected package must match even on that pass.
        if pending_kconfig and name not in actual and expected['source']['type'] == 'service':
            continue
        item = actual.pop(name, None)
        if item and item['source']['type'] == expected['source']['type'] == 'local':
            # Identical relative strings in two different lock directories
            # name different components. Compare canonical locations instead.
            item['source']['path'] = (path.parent / item['source']['path']).resolve()
            expected['source']['path'] = (ROOT / expected['source']['path']).resolve()
        if item != expected:
            raise SystemExit(f'Dependency drift: {name}')
    for name, component, version in [('camm2325/microlink', 'microlink', '2.3.0'),
                                     ('espressif/cjson', 'espressif__cjson', '1.7.19~2')]:
        item = actual.pop(name, None)
        target = path.parent / 'stage-a/components' / component
        if (not item or item['version'] != version or item['source']['type'] != 'local'
                or (path.parent / item['source']['path']).resolve() != target.resolve()):
            raise SystemExit(f'Expected pinned local component: {name}')
    if actual:
        raise SystemExit(f'Unexpected dependencies: {sorted(actual)}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archives', type=Path, default=ROOT / '.cache/microlink')
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--fetch', action='store_true', help='Download missing pinned archives without building')
    action.add_argument('--stage', type=Path, help='Prepare or verify an isolated tree offline')
    action.add_argument('--verify-lock', type=Path, help='Check the resolved IDF graph against the project lock')
    args = parser.parse_args()
    if args.verify_lock:
        verify_lock(args.verify_lock)
    else:
        sources = port_sources(args.archives, args.fetch)
        if args.stage:
            stage(args.stage, sources)
        print(f'MicroLink 2.3.0 ({COMMIT}) and espressif/cjson 1.7.19~2 verified')


if __name__ == '__main__':
    main()
