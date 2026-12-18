# SPDX-License-Identifier: Apache-2.0
"""Public DER fixtures only. Neither signing key leaves this process."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

now = datetime.now(timezone.utc)
day = timedelta(days=1)
issuer = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'Test issuer')])
key = ec.generate_private_key(ec.SECP256R1())
leaf = ec.generate_private_key(ec.SECP256R1())


def certificate(path, signer, start, end, ca=False):
    subject = issuer if ca else x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'coord.test')])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key((key if ca else leaf).public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now + start * day).not_valid_after(now + end * day)
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if not ca:
        cert = cert.add_extension(x509.SubjectAlternativeName([
            x509.DNSName('coord.test'), x509.DNSName('relay.test')]), critical=False)
    path.write_bytes(cert.sign(signer, hashes.SHA256()).public_bytes(serialization.Encoding.DER))


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    certificate(root / 'ca.der', key, -4, 4, ca=True)
    certificate(root / 'valid.der', key, -1, 1)
    certificate(root / 'expired.der', key, -2, -1)
    certificate(root / 'future.der', key, 1, 2)
    certificate(root / 'foreign.der', ec.generate_private_key(ec.SECP256R1()), -1, 1)
    subprocess.run([Path(sys.argv[1]).resolve()], cwd=root, check=True)
