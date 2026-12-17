# SPDX-License-Identifier: Apache-2.0
# /// script
# requires-python = ">=3.10"
# dependencies = ["segno==1.6.6"]
# ///
"""Display an Agent Remote pairing QR locally. Never contact an SSH server."""
import argparse
import base64
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess


def pairing_text(host: str, port: int, user: str, public: str, core: str = '') -> str:
    try:
        ip = ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError:
        labels = host.split('.')
        if (len(host) > 45 or not all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?', part)
                                      for part in labels) or labels[-1].isdigit()
                or all(re.fullmatch(r'(?:0[xX][a-fA-F0-9]*|[0-9]+)', part) for part in labels)):
            raise ValueError('Use a computer name (up to 45 characters) or IPv4 address') from None
    else:
        if ip.packed[0] == 0 or ip.packed[0] >= 224:
            raise ValueError('Expected a unicast IPv4 address')
    if not 1 <= port <= 65535 or not re.fullmatch(r'(?!-)[a-zA-Z0-9._-]{1,20}', user):
        raise ValueError('Invalid SSH port or username')
    if core and not re.fullmatch(r'[a-f0-9]{32}', core):
        raise ValueError('Expected a 32-character lowercase Herdr Core ID')
    fields = public.split()
    if len(public.splitlines()) != 1 or len(fields) < 2 or fields[0] != 'ssh-ed25519':
        raise ValueError('Expected one OpenSSH Ed25519 host public key')
    data = base64.b64decode(fields[1], validate=True)
    if len(data) != 51 or not data.startswith(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'):
        raise ValueError('Invalid Ed25519 public key')
    pin = hashlib.sha256(data).hexdigest()
    return f'MOSAICO1|{host}|{port}|{user}|{pin}|{core}'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', help='Computer name, name.local, local DNS name or IPv4')
    parser.add_argument('--user', required=True, help='Dedicated SSH account')
    parser.add_argument('--port', type=int, default=22)
    parser.add_argument('--host-key', type=Path, default=Path('/etc/ssh/ssh_host_ed25519_key.pub'))
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--herdr', action='store_true', help='Include the current local hc Core ID')
    group.add_argument('--core-id', default='', help='Explicit trusted Core ID instead of asking hc')
    parser.add_argument('-o', '--output', type=Path, help='Create a new PNG instead of printing a terminal QR')
    args = parser.parse_args()
    try:
        import segno
    except ImportError:
        parser.error('Run with uv run --script tools/pair_host.py or install segno==1.6.6')
    try:
        if args.host_key.suffix != '.pub' or not args.host_key.is_file() or args.host_key.stat().st_size > 4096:
            raise ValueError('Supply a trusted SSH server Ed25519 .pub file with --host-key')
        public = args.host_key.read_text(encoding='utf-8')
        core = args.core_id
        if args.herdr:
            raw = subprocess.check_output(['hc', 'server', 'status', '--json'], timeout=5)
            core = json.loads(raw)['core']['id']
            if not isinstance(core, str) or not core:
                raise ValueError('No local Herdr Core ID')
        payload = pairing_text(args.host, args.port, args.user, public, core)
        qr = segno.make_qr(payload, error='m', mode='byte', boost_error=False)
        print(f'{args.user}@{args.host}:{args.port}\nHost SHA-256: {payload.split("|")[4]}')
        if core:
            print(f'Herdr Core: {core}')
        if args.output:
            with args.output.open('xb') as stream:
                qr.save(stream, kind='png', scale=12, border=4)
            print(f'Open {args.output} on the trusted computer and scan it from Hosts.')
        else:
            qr.terminal(compact=True, border=4)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    main()
