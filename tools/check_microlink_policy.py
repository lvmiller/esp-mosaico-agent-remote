# SPDX-License-Identifier: Apache-2.0
"""Check a complete, isolated, literal IPv4/TCP grants policy from stdin. No network."""
import argparse
import ipaddress
import json
import sys

TAILNET = ipaddress.IPv4Network('100.64.0.0/10')


def require(condition):
    if not condition:
        raise ValueError


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def address(text):
    require(isinstance(text, str))
    ip = ipaddress.IPv4Address(text)
    require(ip in TAILNET and ip not in (TAILNET.network_address, TAILNET.broadcast_address)
            and text != '100.100.100.100')
    return text


def endpoint(text):
    require(isinstance(text, str))
    host, _, port = text.partition(':')
    require(1 <= int(port) <= 65535 and str(int(port)) == port)
    return address(host), port


def check(policy, src, intended):
    # Reject unknown constructs rather than silently dropping an overlapping ACL,
    # selector, app capability, or legacy grant. Compare against independent intent.
    require(isinstance(policy, dict) and policy.keys() == {'grants', 'tests'})
    require(isinstance(policy['grants'], list) and isinstance(policy['tests'], list) and len(policy['tests']) == 1)
    expected = {endpoint(item) for item in intended}
    require(expected and address(src) not in {host for host, _ in expected})
    effective = set()
    for grant in policy['grants']:
        require(isinstance(grant, dict) and grant.keys() == {'src', 'dst', 'ip'} and grant['src'] == [src])
        require(isinstance(grant['dst'], list) and grant['dst'] and isinstance(grant['ip'], list) and grant['ip'])
        for dst in grant['dst']:
            for service in grant['ip']:
                require(isinstance(service, str) and service.startswith('tcp:'))
                target = address(dst), service[4:]
                require(target not in effective)
                effective.add(target)
    require(effective == expected)
    test = policy['tests'][0]
    require(isinstance(test, dict) and test.keys() == {'src', 'proto', 'accept', 'deny'})
    require(test['src'] == src and test['proto'] == 'tcp')
    require(isinstance(test['accept'], list) and isinstance(test['deny'], list))
    require({endpoint(item) for item in test['accept']} == effective)
    deny = {endpoint(item) for item in test['deny']}
    hosts = {host for host, _ in expected}
    denied_hosts = {host for host, _ in deny}
    require(not deny & effective and hosts <= denied_hosts and denied_hosts - hosts - {src})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source')
    parser.add_argument('allow', nargs='+', metavar='IP:PORT')
    args = parser.parse_args()
    try:
        check(json.load(sys.stdin, object_pairs_hook=unique), args.source, args.allow)
    except (ValueError, RecursionError):
        sys.exit('Policy differs from intended access, lacks denial tests, or uses unsupported syntax.')
    print('Offline policy matches the requested TCP endpoints. No live policy checked or changed.')
