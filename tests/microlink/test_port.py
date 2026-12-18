"""Run in the activated IDF environment after tools/microlink.py --fetch."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / 'tools/microlink.py'


class TestPort(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.archives = self.work / 'archives'
        self.archives.mkdir()
        for name in ('microlink.zip', 'upstream.zip', 'cjson.zip'):
            shutil.copyfile(ROOT / '.cache/microlink' / name, self.archives / name)
        self.output = self.work / 'stage-a'

    def stage(self, error=None):
        result = subprocess.run([sys.executable, TOOL, '--archives', self.archives, '--stage', self.output],
                                text=True, capture_output=True)
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_or_changed_archive_never_stages_sources(self):
        for archive in sorted(self.archives.glob('*.zip')):
            data = archive.read_bytes()
            archive.write_bytes(data + b'drift')
            self.stage('SHA-256')
            self.assertFalse(self.output.exists())
            archive.write_bytes(data)
        (self.archives / 'microlink.zip').unlink()
        self.stage('microlink.zip')
        self.assertFalse(self.output.exists())

    def test_reconfigure_checks_the_actual_build_inputs(self):
        self.stage()
        self.stage()
        source = self.output / 'components/microlink/src/ml_peer_nvs.c'
        source.write_bytes(b'changed')
        self.stage('ml_peer_nvs.c')
        self.assertEqual(source.read_bytes(), b'changed')

    def test_extra_component_input_is_rejected(self):
        self.stage()
        (self.output / 'components/espressif__cjson/Kconfig.projbuild').touch()
        self.stage('Kconfig.projbuild')

    def reject_lock(self, lock, dependency):
        generated = self.work / 'dependencies.lock'
        generated.write_text(yaml.safe_dump(lock))
        result = subprocess.run([sys.executable, TOOL, '--verify-lock', generated], text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(dependency, result.stderr)

    def test_relative_paths_are_resolved_from_each_lock(self):
        lock = yaml.safe_load((ROOT / 'dependencies.lock').read_bytes())
        self.reject_lock(lock, 'esp-mosaico-bsp')

    def test_same_version_different_registry_content_is_rejected(self):
        lock = yaml.safe_load((ROOT / 'dependencies.lock').read_bytes())
        for item in lock['dependencies'].values():
            if item['source']['type'] == 'local':
                item['source']['path'] = str((ROOT / item['source']['path']).resolve())
        lock['dependencies']['espressif/usb']['component_hash'] = '0' * 64
        self.reject_lock(lock, 'espressif/usb')


if __name__ == '__main__':
    unittest.main()
