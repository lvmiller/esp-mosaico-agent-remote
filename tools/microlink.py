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
    ml['src/ml_hostname.h'] = (PORT / 'ml_hostname.h').read_bytes()
    wg = replace_once(ml['src/ml_wg_mgr.c'], b'#include <string.h>', b'#include <string.h>\r\n#include "ml_hostname.h"')
    ml['src/ml_wg_mgr.c'] = replace_once(wg,
        b"strncpy(p->hostname, update->hostname, sizeof(p->hostname) - 1);\r\n"
        b"    p->hostname[sizeof(p->hostname) - 1] = '\\0';",
        b'ml_copy_hostname(p->hostname, sizeof(p->hostname), update->hostname);')

    staged = {f'components/microlink/{name}': data for name, data in ml.items()}
    staged.update({f'components/espressif__cjson/{name}': data for name, data in cjson.items()})
    staged.update({f'test/host/{name}': data for name, data in tests.items()})
    for name in ('CMakeLists.txt', 'idf_component.yml', 'vpn_session.h', 'vpn_session.c', 'vpn_device.c'):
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
