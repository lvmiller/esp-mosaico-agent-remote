import json
import subprocess
import sys
import tempfile
from pathlib import Path

compiler = Path(__file__).resolve().parents[1] / 'network' / 'configure.py'
sample = dict(address='192.168.4.15', ports=[51500, 51501], pins=['ad' * 32, 'bc' * 32])
with tempfile.TemporaryDirectory() as tmp:
    source, output = Path(tmp) / 'peers.json', Path(tmp) / 'target.h'
    for override in ({'address': '127.0.0.1'}, {'address': 'example.org'}, {'address': '8.8.8.8'},
                     {'address': '224.0.0.251'}, {'address': '10.1.1.1\"'}, {'ports': [22, 51501]},
                     {'ports': [60000, 60000]}, {'ports': [60000, 65536]}, {'pins': ['be' * 32] * 2},
                     {'pins': ['be' * 32, 'short']}, {'password': 'unexpected'}, {}):
        source.write_text(json.dumps(sample | override))
        p = subprocess.run([sys.executable, compiler, source, output], capture_output=True)
        if override:
            assert p.returncode != 0 and not output.exists(), override
        else:
            assert p.returncode == 0 and output.is_file(), p.stderr
