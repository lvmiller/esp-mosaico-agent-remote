"""Build a typed network target from public lab data, never credentials."""
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import re
import sys


def definition(config):
    if not isinstance(config, dict) or set(config) != {'address', 'ports', 'pins'}:
        raise ValueError
    address, ports, pins = config['address'], config['ports'], config['pins']
    if not isinstance(address, str) or not any(IPv4Address(address) in IPv4Network(net)
            for net in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        raise ValueError
    if not isinstance(ports, list) or len(ports) != 2 or ports[0] == ports[1] or not all(
            type(port) is int and 49152 <= port <= 65535 for port in ports):
        raise ValueError
    if not isinstance(pins, list) or len(pins) != 2 or not all(
            isinstance(pin, str) and re.fullmatch('[0-9a-f]{64}', pin) for pin in pins) or pins[0] == pins[1]:
        raise ValueError
    digests = ', '.join('{' + ','.join(map(str, bytes.fromhex(pin))) + '}' for pin in pins)
    return ('static const net_target_t target = {\n'
            f'    .address = "{address}", .ports = {{{ports[0]}, {ports[1]}}}, .pins = {{{digests}}}\n'
            '};\n')


if __name__ == '__main__':
    try:
        code = definition(json.loads(Path(sys.argv[1]).read_text()))
    except (OSError, ValueError):
        sys.exit('Expected a private IPv4 address, distinct dynamic ports and SHA-256 pins for two test peers')
    Path(sys.argv[2]).write_text(code)
