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


def live_code(code, offline=None):
    out = b'#ifdef AGENT_REMOTE_MICROLINK_LIVE\r\n' + code.strip(b'\n').replace(b'\n', b'\r\n') + b'\r\n'
    if offline is not None:
        out += b'#else\r\n' + offline
    return out + b'#endif\r\n'


def live_alternative(data, first, following, code):
    # Keep offline source byte-for-byte inside the other preprocessor branch.
    if data.count(first) != 1 or data.count(following) != 1 or data.index(first) >= data.index(following):
        raise SystemExit(f'Unexpected live MicroLink section: {first!r} to {following!r}')
    return replace_span(data, first, following, live_code(code, data[data.index(first):data.index(following)]))


def live_port(ml):
    header = ml['include/microlink_internal.h']
    anchor = b'#include "vpn_request.h"\r\n'
    header = replace_once(header, anchor, anchor + live_code(b'#include "vpn_live_control.h"'))
    anchor = b'    } lp;\r\n'
    header = replace_once(header, anchor, live_code(b'        bool vpn_http_ok;') + anchor)
    anchor = b'    vpn_request_t vpn_handshake;\r\n'
    header = replace_once(header, anchor, anchor + live_code(b'''
    vpn_control_t vpn_control;
    bool vpn_map_dropped;
    struct {
        uint32_t ip;
        uint8_t key[32];
    } vpn_wg_view[ML_MAX_PEERS];
'''))
    anchor = b'/* ml_coord_tls.c (CONFIG_ML_CTRL_TLS) */'
    ml['include/microlink_internal.h'] = replace_once(header, anchor, live_code(b'''
bool vpn_live_wg_match(const microlink_t *ml, uint32_t ip, const uint8_t key[32]);
''') + anchor)
    ml['include/vpn_live_control.h'] = (PORT / 'vpn_live_control.h').read_bytes()

    # The only exposed QR channel in the live image is the owner gate.
    header = ml['include/microlink.h']
    api = b'esp_err_t microlink_get_auth_url(microlink_t *ml, char *buf, size_t buf_len);\r\n'
    ml['include/microlink.h'] = replace_once(header, api,
        b'#ifndef AGENT_REMOTE_MICROLINK_LIVE\r\n' + api + b'#endif\r\n')

    coord = ml['src/ml_coord.c']
    # Live registration is decoded only on a completed stream-1 HTTP success.
    # On authorized registration the initial authenticated netmap supplies Node
    # metadata; never salvage a JSON substring from an error response.
    first = b'/* ml->auth_url is written by the coord task'
    following = b'/* The IPv6 entry of a node'
    coord = live_alternative(coord, first, following, b'''
#if !defined(CONFIG_ML_CTRL_TLS) || !defined(CONFIG_ML_CTRL_TLS_VERIFY_CERT)
#error Live MicroLink requires authenticated control TLS
#endif

static int live_registration(microlink_t *ml, const char *body, size_t len) {
    switch (ml->vpn_control.registration(ml->vpn_control.owner, ml->vpn_control.ticket,
                                        body, len, ml->auth_url)) {
    case VPN_CONTROL_APPROVED: return 0;
    case VPN_CONTROL_LOGIN: return ML_REG_NEEDS_LOGIN;
    case VPN_CONTROL_PENDING: return ML_REG_PENDING;
    default: return ML_REG_AUTH_FAILED;
    }
}

static void live_control_lost(microlink_t *ml) {
    ml->vpn_control.lost(ml->vpn_control.owner, ml->vpn_control.ticket);
    xEventGroupClearBits(ml->events, ML_EVT_COORD_REGISTERED);
}
''')
    anchor = (b'    char *json_str = cJSON_PrintUnformatted(root);\r\n'
              b'    cJSON_Delete(root);\r\n    if (!json_str) return -1;\r\n\r\n'
              b'    size_t json_len = strlen(json_str);\r\n    ESP_LOGI(TAG, "RegisterRequest:')
    serializer, rest = anchor.split(b'\r\n', 1)
    coord = replace_once(coord, anchor, live_code(b'''
    /* Avoid unerasable intermediate copies from cJSON's growing printer. */
    enum { REGISTER_CAPACITY = 8192 };
    cJSON *secret = cJSON_GetObjectItemCaseSensitive(root, "Followup");
    char *json_str = ml_psram_malloc(REGISTER_CAPACITY);
    if (json_str && ((followup && !cJSON_IsString(secret)) ||
                     !cJSON_PrintPreallocated(root, json_str, REGISTER_CAPACITY, false))) {
        vpn_live_erase(json_str, REGISTER_CAPACITY);
        free(json_str);
        json_str = NULL;
    }
    if (cJSON_IsString(secret)) vpn_live_erase(secret->valuestring, strlen(secret->valuestring));
''', serializer + b'\r\n') + rest)

    # Make clearing the transient plaintext happen on both success and failure.
    coord = live_alternative(coord, b'    /* Build HTTP/2 HEADERS + DATA frames */',
        b'    int64_t t_reg_sent = esp_timer_get_time();', b'''
    uint8_t *h2_buf = ml_psram_malloc(json_len + 512);
    int h2_pos = -1;
    if (h2_buf) {
        int h = ml_h2_build_headers_frame(h2_buf, json_len + 512, "POST", "/machine/register",
                                          CTRL_HOST(ml), "application/json", 1, false);
        if (h > 0) {
            int n = ml_h2_build_data_frame(h2_buf + h, json_len + 512 - h,
                                          (uint8_t *)json_str, json_len, 1, true);
            if (n > 0 && noise_send(ml, noise, h2_buf, h + n) >= 0) h2_pos = h + n;
        }
        vpn_live_erase(h2_buf, json_len + 512);
        free(h2_buf);
    }
    vpn_live_erase(json_str, REGISTER_CAPACITY);
    free(json_str);
    if (h2_pos < 0) return -1;
''')
    anchor = b'    bool got_register_end = false;\r\n'
    coord = replace_once(coord, anchor, anchor + live_code(b'    bool overflow = false;'))
    anchor = b'            h2_resp_len += frame_len;\r\n        }\r\n        free(frame_buf);\r\n'
    coord = replace_once(coord, anchor, b'            h2_resp_len += frame_len;\r\n        }\r\n' +
        live_code(b'''        else overflow = true;
        vpn_live_erase(frame_buf, 4096);
''') + b'        free(frame_buf);\r\n' + live_code(b'        if (overflow) break;'))
    coord = live_alternative(coord, b'    /* Parse H2 frames from accumulated buffer */',
        b'\r\n/* ============================================================================\r\n * State: FETCH_PEERS',
        b'''
    bool status = false, ended = false, fatal = overflow;
    size_t off = 0;
    while (!fatal && off + 9 <= h2_resp_len) {
        const uint8_t *f = h2_resp + off;
        size_t n = ((size_t)f[0] << 16) | ((size_t)f[1] << 8) | f[2];
        if (n > h2_resp_len - off - 9) break;
        uint32_t stream = ((uint32_t)(f[5] & 0x7f) << 24) |
                          ((uint32_t)f[6] << 16) | ((uint32_t)f[7] << 8) | f[8];
        if (f[3] == 7 || (stream == 1 && (ended || f[3] == 3))) fatal = true;
        if (stream == 1 && !fatal) {
            if (f[3] == 1) {
                if (status || !vpn_h2_success(f + 9, n, f[4])) fatal = true;
                status = true;
            } else if (f[3] == 0) {
                if (!status || (f[4] & 8) || n > 8192 - resp_total) fatal = true;
                else {
                    memcpy(resp_buf + resp_total, f + 9, n);
                    resp_total += n;
                }
            } else if (f[3] == 9) fatal = true;
            if ((f[3] == 0 || f[3] == 1) && (f[4] & 1)) ended = true;
        }
        off += n + 9;
    }
    int result = -1;
    if (fatal || (ended && (!got_register_end || !status || !resp_total)) ||
        (!ended && resp_total)) {
        result = live_registration(ml, NULL, 0);
    } else if (ended) {
        uint8_t wu[13];
        int size = ml_h2_build_window_update(wu, sizeof wu, 0, (uint32_t)resp_total);
        result = live_registration(ml, (const char *)resp_buf, resp_total);
        noise_send(ml, noise, wu, size);
    } else if (followup) {
        result = ML_REG_PENDING; // an interrupted long-held Followup; not approval
    }
    vpn_live_erase(resp_buf, resp_total);
    vpn_live_erase(h2_resp, h2_resp_len);
    free(resp_buf);
    free(h2_resp);
    return result;
}
''')

    # Publish the authenticated map before downstream peer updates can change
    # forwarding. An incomplete delivery retires the snapshot and restarts
    # from a full map; no subsequent delta can repair a missing update.
    for old, new in (
        (b'                    free(done);\r\n                }\r\n            }',
         b'                    free(done);\r\n                    dropped_any = true;\r\n                }\r\n'
         b'            } else dropped_any = true;'),
        (b'            if (!update) continue;\r\n\r\n            update->action = ML_PEER_REMOVE;',
         b'            if (!update) { dropped_any = true; continue; }\r\n\r\n'
         b'            update->action = ML_PEER_REMOVE;'),
        (b'                free(update);\r\n            }\r\n        }\r\n    }\r\n\r\n    /* Handle PeersChangedPatch',
         b'                free(update);\r\n                dropped_any = true;\r\n'
         b'            }\r\n        }\r\n    }\r\n\r\n    /* Handle PeersChangedPatch'),
        (b'                        free(update);\r\n                    }\r\n                }',
         b'                        free(update);\r\n                        dropped_any = true;\r\n'
         b'                    }\r\n                } else dropped_any = true;'),
    ):
        coord = replace_once(coord, old, new)
    anchor = b'static void parse_peers_from_map_response(microlink_t *ml, cJSON *root) {'
    coord = replace_once(coord, anchor, live_code(b'''
#define VPN_MAP_DROP(ml) do { dropped_any = true; (ml)->vpn_map_dropped = true; live_control_lost(ml); } while (0)
''', b'#define VPN_MAP_DROP(ml) (dropped_any = true)\r\n') + anchor)
    old = b'dropped_any = true;'
    if coord.count(old) != 10:  # nine drop sites and the live macro
        raise SystemExit('Unexpected MicroLink peer map drop sites')
    start = coord.index(anchor)
    coord = coord[:start] + coord[start:].replace(old, b'VPN_MAP_DROP(ml);')
    anchor = b'/* Add Endpoints + EndpointTypes arrays'
    coord = replace_once(coord, anchor, b'#undef VPN_MAP_DROP\r\n\r\n' + anchor)

    for root, initial in (('update_json', False), ('map_json', True)):
        marker = ('    log_map_health(' + root + ');\r\n').encode()
        if initial:
            marker += b'    parse_self_node_from_map(ml, map_json);\r\n'
        early = 'return -1;' if initial else 'return false;'
        coord = replace_once(coord, marker, live_code(f'''
    if (!ml->vpn_control.map(ml->vpn_control.owner, ml->vpn_control.ticket, {root},
                             {str(initial).lower()})) {{
        cJSON_Delete({root});
        {early}
    }}
    ml->vpn_map_dropped = false;
'''.encode()) + marker)
    anchor = b'    cJSON_Delete(update_json);\r\n}\r\n'
    coord = replace_once(coord, anchor, b'    cJSON_Delete(update_json);\r\n' +
        live_code(b'    return !ml->vpn_map_dropped;', b'    return true;\r\n') + b'}\r\n')
    coord = replace_once(coord, b'static void lp_handle_message(', b'static bool lp_handle_message(')
    coord = replace_once(coord, b'''    cJSON *update_json = cJSON_ParseWithLength(json, len);\r
    if (!update_json) {\r
        ESP_LOGW(TAG, "Long-poll message: JSON parse failed (%u bytes)", (unsigned)len);\r
        return;\r
    }''', b'''
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    cJSON *update_json = vpn_control_json(json, len);
    if (!update_json) return false;
#else
    cJSON *update_json = cJSON_ParseWithLength(json, len);
    if (!update_json) {
        ESP_LOGW(TAG, "Long-poll message: JSON parse failed (%u bytes)", (unsigned)len);
        return true;
    }
#endif'''.strip(b'\n').replace(b'\n', b'\r\n'))
    coord = replace_once(coord, b'            lp_handle_message(ml, (const char *)(m + 4), mlen);',
        b'            if (!lp_handle_message(ml, (const char *)(m + 4), mlen)) return -1;')
    anchor = b'    cJSON *map_json = cJSON_ParseWithLength((const char *)ml->coord_st.lp.msg + msg_off, msg_len);\r\n'
    coord = replace_once(coord, anchor, live_code(
        b'    cJSON *map_json = vpn_control_json((const char *)ml->coord_st.lp.msg + msg_off, msg_len);', anchor))
    anchor = b'    /* Updates that arrived complete behind the netmap apply on top of it. */'
    coord = replace_once(coord, anchor, live_code(b'''
    if (ml->vpn_map_dropped) return -1;
    if (stream_closed) ml->vpn_control.closing(ml->vpn_control.owner, ml->vpn_control.ticket);
''') + anchor)
    anchor = b'        if (f_type == 0x00) {  /* DATA */\r\n'
    coord = replace_once(coord, anchor, live_code(b'''
        if (f_stream == 5 && f_type == 0x01 && !ml->coord_st.lp.vpn_http_ok) {
            if (!vpn_map_headers(&ml->vpn_control, payload, f_len, f_flags, ml->auth_url)) return -1;
            ml->coord_st.lp.vpn_http_ok = true;
        }
        if (f_stream == 5 && f_type == 0x00 &&
            (!ml->coord_st.lp.vpn_http_ok || (f_flags & 8))) return -1;
''') + anchor)
    anchor = b'    /* Replenish HTTP/2 flow control (connection + stream level). */'
    coord = replace_once(coord, anchor, live_code(b'''
    if (h2.stream5_closed) ml->vpn_control.closing(ml->vpn_control.owner, ml->vpn_control.ticket);
''') + anchor)
    anchor = b'        if (sel <= 0) return 0;  /* No data available or error */'
    coord = replace_once(coord, anchor, live_code(b'        if (sel < 0) return -1;') + anchor)
    first = b'        /* Message completion check: 4-byte length prefix at the start.'
    following = b'        uint64_t now = ml_get_time_ms();\r\n        if (!msg_complete'
    coord = live_alternative(coord, first, following, b'''
        size_t have = ml->coord_st.lp.msg_len;
        if (have >= 4) {
            const uint8_t *mb = ml->coord_st.lp.msg;
            msg_len = (size_t)mb[0] | ((size_t)mb[1] << 8) |
                      ((size_t)mb[2] << 16) | ((size_t)mb[3] << 24);
            if (!msg_len || msg_len > ML_JSON_BUFFER_SIZE) return -1;
            msg_off = 4;
            msg_complete = have - msg_off >= msg_len;
        }
''')
    # A forward declaration keeps the loss notification at the common close path.
    point = b'static void coord_close_conn(microlink_t *ml) {\r\n'
    coord = replace_once(coord, point, live_code(b'static void live_control_lost(microlink_t *ml);') +
        point + live_code(b'    live_control_lost(ml);'))
    anchor = b'        /* Check for commands (non-blocking) */'
    coord = replace_once(coord, anchor, live_code(b'''
        if (!ml->vpn_control.tick(ml->vpn_control.owner, ml->vpn_control.ticket)) break;
''') + anchor)
    anchor = b'            ml->state = ML_STATE_CONNECTED;\r\n'
    coord = replace_once(coord, anchor, anchor + live_code(b'''
            ml->vpn_control.ready(ml->vpn_control.owner, ml->vpn_control.ticket);
'''))
    anchor = b'        case COORD_RECONNECTING:\r\n'
    coord = replace_once(coord, anchor, anchor + live_code(b'            live_control_lost(ml);'))
    for anchor in (b'                    ESP_LOGW(TAG, "Control plane watchdog timeout");',
                   b'                        ESP_LOGW(TAG, "H2 PING send failed, reconnecting");',
                   b'                    ESP_LOGW(TAG, "Long-poll connection lost");',
                   b'                state = COORD_RECONNECTING;\r\n                break;\r\n'
                   b'            case ML_CMD_UPDATE_ENDPOINTS:'):
        indent = anchor[:len(anchor) - len(anchor.lstrip())]
        coord = replace_once(coord, anchor, live_code(indent + b'live_control_lost(ml);') + anchor)
    anchor = b'    memset(&noise, 0, sizeof(noise));\r\n    /* Free this instance'
    coord = replace_once(coord, anchor, live_code(b'''
    vpn_live_erase(ml->auth_url, sizeof ml->auth_url);
    ml->vpn_control.end(ml->vpn_control.owner, ml->vpn_control.ticket);
''') + anchor)

    # Old and new upstream messages contain unsanitized server-controlled
    # strings and byte dumps. Disable that logging at compile time in live
    # coordinator, relay and peer sources, irrespective of IDF log settings.
    no_private_logs = live_code(b'#undef LOG_LOCAL_LEVEL\n#define LOG_LOCAL_LEVEL 0')
    ml['src/ml_coord.c'] = no_private_logs + coord
    for name in ('ml_derp', 'ml_coord_tls', 'ml_wg_mgr'):
        ml[f'src/{name}.c'] = no_private_logs + ml[f'src/{name}.c']

    # An authenticated map can lead the WG queue. Never dial into an old WG
    # peer merely because it still occupies the chosen IP during a rotation.
    wg = ml['src/ml_wg_mgr.c']
    anchor = b'static void process_peer_updates(microlink_t *ml) {'
    wg = replace_once(wg, anchor, live_code(b'''
bool vpn_live_wg_match(const microlink_t *ml, uint32_t ip, const uint8_t key[32]) {
    bool matched = false;
    taskENTER_CRITICAL(&vpn_wg_view_lock);
    for (int i = 0; i < ML_MAX_PEERS; i++) {
        if (ml->vpn_wg_view[i].ip == ip) {
            if (matched || memcmp(ml->vpn_wg_view[i].key, key, 32) != 0) {
                matched = false;
                break;
            }
            matched = true;
        }
    }
    taskEXIT_CRITICAL(&vpn_wg_view_lock);
    return matched;
}

''') + anchor)
    anchor = b'static void remove_peer_idx(microlink_t *ml, int idx);'
    wg = replace_once(wg, anchor, live_code(b'''
static portMUX_TYPE vpn_wg_view_lock = portMUX_INITIALIZER_UNLOCKED;

static void vpn_wg_publish(microlink_t *ml, int idx) {
    const ml_peer_t *p = &ml->peers[idx];
    if (p->wg_peer_index < 0) return;
    taskENTER_CRITICAL(&vpn_wg_view_lock);
    ml->vpn_wg_view[idx].ip = p->vpn_ip;
    memcpy(ml->vpn_wg_view[idx].key, p->public_key, 32);
    taskEXIT_CRITICAL(&vpn_wg_view_lock);
}

static void vpn_wg_forget(microlink_t *ml, int idx) {
    taskENTER_CRITICAL(&vpn_wg_view_lock);
    ml->vpn_wg_view[idx].ip = 0;
    taskEXIT_CRITICAL(&vpn_wg_view_lock);
}
''') + anchor)
    for anchor in (b'            __atomic_store_n(&ml->wg_session_up_ip[idx], 0, __ATOMIC_RELEASE);',
                   b'        __atomic_store_n(&ml->wg_session_up_ip[idx], 0, __ATOMIC_RELEASE);\r\n'
                   b'        wireguardif_remove_peer((struct netif *)ml->wg_netif, (u8_t)p->wg_peer_index);'):
        wg = replace_once(wg, anchor, live_code(b'        vpn_wg_forget(ml, idx);') + anchor)
    anchor = b'    /* Notify app via callback */\r\n    if (ml->peer_cb) {'
    wg = replace_once(wg, anchor, live_code(b'    vpn_wg_publish(ml, idx);') + anchor)
    anchor = b'    /* Shutdown WireGuard interface */'
    wg = replace_once(wg, anchor, live_code(b'''
    taskENTER_CRITICAL(&vpn_wg_view_lock);
    memset(ml->vpn_wg_view, 0, sizeof ml->vpn_wg_view);
    taskEXIT_CRITICAL(&vpn_wg_view_lock);
''') + anchor)
    ml['src/ml_wg_mgr.c'] = wg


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
    live_port(ml)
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
                 'vpn_route.h', 'vpn_route.c', 'vpn_live.h', 'vpn_live.c', 'vpn_live_private.h'):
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
