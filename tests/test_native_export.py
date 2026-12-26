"""Opt-in smoke checks for a locally built Blutter binary and matching AOT fixture."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.environ.get('BLUTTER_TEST_EXE'), 'set BLUTTER_TEST_EXE to a local Blutter build')
class NativeExportTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.output = self.root / 'out'
        self.exe = Path(os.environ['BLUTTER_TEST_EXE']).resolve(strict=True)

    def export(self, source):
        return subprocess.run([str(self.exe), '-i', str(source), '-o', str(self.output)],
                              cwd=self.root, capture_output=True, timeout=600)

    def test_missing_input(self):
        result = self.export(self.root / 'missing.so')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b'exception:', result.stderr)

    def test_preserves_nonempty_directory(self):
        self.output.mkdir()
        previous = self.output / 'pp.txt'
        previous.write_bytes(b'prior export')
        result = self.export(self.root / 'missing.so')
        self.assertEqual(result.returncode, 1)
        self.assertIn(b'not empty', result.stderr)
        self.assertEqual(previous.read_bytes(), b'prior export')

    @unittest.skipUnless(os.environ.get('BLUTTER_TEST_LIBAPP'), 'set BLUTTER_TEST_LIBAPP to a matching libapp.so')
    def test_generated_files(self):
        source = Path(os.environ['BLUTTER_TEST_LIBAPP']).resolve(strict=True)
        result = self.export(source)
        self.assertEqual(result.returncode, 0, result.stderr)
        for file in ('pp.txt', 'objs.txt', 'blutter_frida.js'):
            self.assertTrue((self.output / file).is_file(), file)
        self.assertTrue((self.output / 'asm').is_dir())
        digest = hashlib.sha256()
        with source.open('rb') as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                digest.update(chunk)
        identity = '# BLUTTER_INPUT ' + digest.hexdigest()
        folder = self.output / 'ida_script'
        script = (folder / 'addNames.py').read_text(encoding='ascii')
        self.assertEqual(script.splitlines()[0], identity)
        self.assertNotIn('\n# BLUTTER_DATA\n', script)
        compile(script, 'addNames.py', 'exec')
        with (folder / 'ida_dart_struct.h').open(encoding='ascii') as header:
            self.assertEqual(header.readline().strip(), '//' + identity)
            markers = [line.strip() for line in header if line.startswith(('//# ', '//#OPERANDS', '//#END'))]
            self.assertEqual(markers, ['//# BLUTTER_DATA', '//#OPERANDS', '//#END'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
