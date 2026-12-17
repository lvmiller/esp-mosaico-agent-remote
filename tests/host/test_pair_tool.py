# SPDX-License-Identifier: Apache-2.0
import base64
import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
from pair_host import pairing_text


class Pairing(unittest.TestCase):
    blob = b'\0\0\0\x0bssh-ed25519\0\0\0\x20' + bytes(range(32))
    public = 'ssh-ed25519 ' + base64.b64encode(blob).decode() + ' test host'

    def test_wire(self):
        pin = hashlib.sha256(self.blob).hexdigest()
        for name in ['TEST-HOST', 'TEST-HOST.local', 'lab.lan', '192.0.2.194', 'a'*45]:
            for core in ['', '1234abcd'*4]:
                self.assertEqual(pairing_text(name, 22, 'guest', self.public, core),
                                 f'MOSAICO1|{name}|22|guest|{pin}|{core}')

    def test_reject_ambiguous_fields(self):
        for idx, values in enumerate([['127.1', 'bad..local', '0.0.0.0', 'bad|name', '-no', 'a'*46, '1.2.3.999'],
                                      [0, 65536], ['-name', 'a|b', 'x'*21],
                                      ['ssh-ed25519 AAAA', 'ssh-rsa invalid', self.public+'\n'+self.public],
                                      ['abc', 'z'*32, '0'*31+'\n']]):
            for value in values:
                args = ['mac', 22, 'lab', self.public, '']
                args[idx] = value
                with self.subTest(field=idx, value=value), self.assertRaises(ValueError):
                    pairing_text(*args)


if __name__ == '__main__':
    unittest.main()
