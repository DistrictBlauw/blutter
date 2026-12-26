"""Offline checks: load only the named scripts; never invoke build tools or HTTP."""
import importlib.util
import io
import os
import zipfile
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name + '.py'))
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    return script


vm = load_script('dartvm_fetch_build')
with patch.dict(sys.modules, dartvm_fetch_build=vm):
    blutter = load_script('blutter')


class BuildIdentityTests(unittest.TestCase):
    def test_configuration_separates_sdk_library_and_executable(self):
        variants = [
            ('3.4.2', 'android', 'arm64', True, 'a' * 32),
            ('3.4.2', 'android', 'arm64', False, 'a' * 32),
            ('3.4.2', 'android', 'arm64', True, 'b' * 32),
            ('3.4.2', 'android', 'arm64', True, None),
            ('3.4.3', 'android', 'arm64', True, 'a' * 32),
            ('3.4.2', 'ios', 'arm64', True, 'a' * 32),
            ('3.4.2', 'android', 'x64', True, 'a' * 32),
        ]
        names, binaries = set(), set()
        with tempfile.TemporaryDirectory() as tmp, patch.object(vm, 'SDK_DIR', tmp), \
                patch.object(vm.subprocess, 'run') as run:
            for args in variants:
                info = vm.DartLibInfo(*args)
                sdk = Path(tmp, info.lib_name)
                (sdk / 'runtime/vm').mkdir(parents=True)
                (sdk / 'runtime/vm/version.cc').touch()
                self.assertEqual(Path(vm.checkout_dart(info)), sdk)
                names.add(info.lib_name)
                job = blutter.BlutterInput('app', info, tmp, False, False, False)
                binaries.add(job.blutter_file)
                self.assertEqual(job.blutter_name, 'blutter_' + info.lib_name)
            run.assert_not_called()
        self.assertEqual(len(names), len(variants))
        self.assertEqual(len(binaries), len(variants))
        self.assertEqual(vm.DartLibInfo('3.4.2', 'android', 'arm64').lib_name,
                         vm.DartLibInfo(*variants[3]).lib_name)

    def test_generated_package_matches_consumer(self):
        info = vm.DartLibInfo('3.4.2', 'android', 'arm64', False, 'a' * 32)
        with tempfile.TemporaryDirectory() as tmp, patch.object(vm.subprocess, 'run') as run, \
                patch.object(blutter, 'PKG_INC_DIR', tmp), patch.object(blutter.platform, 'system', return_value='Windows'):
            sdk = Path(tmp, info.lib_name)
            (sdk / 'runtime/tools').mkdir(parents=True)
            (sdk / 'runtime/tools/run_clang_tidy.dart').write_text('-std=c++20')
            vm.cmake_dart(info, str(sdk))
            template = (sdk / 'CMakeLists.txt').read_text()
            self.assertIn(f'project({info.lib_name})', template)
            self.assertIn('set(DART_VERSION "3.4.2")', template)
            self.assertIn('set(LIBNAME "${PROJECT_NAME}")', template)
            self.assertIn('DESTINATION lib/cmake/${LIBNAME}', template)
            self.assertIn('INSTALL_INTERFACE:include/${PROJECT_NAME}', template)
            configure = run.call_args_list[1].args[0]
            self.assertIn(os.path.join(vm.BUILD_DIR, info.lib_name), configure)
            self.assertIn('-DCOMPRESSED_PTRS=0', configure)
            (sdk / 'vm').mkdir()
            for header in ('class_id', 'class_table', 'stub_code_list', 'object_store', 'object'):
                (sdk / 'vm' / (header + '.h')).write_bytes(b'V(RecordType)')
            job = blutter.BlutterInput('app', info, tmp, False, False, True)
            run.reset_mock()
            blutter.cmake_blutter(job)
            consumer = run.call_args_list[0].args[0]
            self.assertIn('-DDARTLIB=' + info.lib_name, consumer)
            self.assertIn('-DNAME_SUFFIX=_no-analysis', consumer)
            self.assertIn('-DHAS_RECORD_TYPE=1', consumer)
            self.assertIn(os.path.join(blutter.BUILD_DIR, job.blutter_name), consumer)


with patch.dict(sys.modules, {'elftools.elf.elffile': Mock(), 'requests': Mock()}):
    extract = load_script('extract_dart_info')


class SnapshotOffsetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.app = Path(tmp.name, 'libapp.so')
        self.header = bytes(20) + b'b' * 32 + b' product compressed-pointers\0'
        self.app.write_bytes(bytes(96) + self.header)
        elf = Mock()
        factory = patch.object(extract, 'ELFFile', return_value=elf)
        factory.start()
        self.addCleanup(factory.stop)
        self.elf = elf
        self.symbol = {'st_value': 0x400060, 'st_size': len(self.header)}
        elf.get_section_by_name.return_value.get_symbol_by_name.return_value = [self.symbol]

    def test_non_identity_mapping(self):
        self.elf.address_offsets.return_value = iter([96])
        self.assertEqual(extract.extract_snapshot_hash_flags(self.app),
                         ('b' * 32, ['product', 'compressed-pointers']))
        self.elf.address_offsets.assert_called_once_with(0x400060, len(self.header))

    def test_not_file_backed(self):
        self.elf.address_offsets.return_value = iter([])
        with self.assertRaisesRegex(ValueError, 'PT_LOAD'):
            extract.extract_snapshot_hash_flags(self.app)

    def test_flags_cannot_extend_beyond_symbol(self):
        self.symbol['st_size'] -= 1
        self.elf.address_offsets.return_value = iter([96])
        with self.assertRaisesRegex(ValueError, 'unterminated'):
            extract.extract_snapshot_hash_flags(self.app)

    def test_missing_symbol(self):
        self.elf.get_section_by_name.return_value.get_symbol_by_name.return_value = None
        with self.assertRaisesRegex(ValueError, '_kDartVmSnapshotData'):
            extract.extract_snapshot_hash_flags(self.app)


class VersionTests(unittest.TestCase):
    def setUp(self):
        elf = Mock()
        elf.header.e_machine = 'EM_AARCH64'
        self.section = elf.get_section_by_name.return_value
        for target in (patch.object(extract, 'ELFFile', return_value=elf),
                       patch.object(extract, 'extract_snapshot_hash_flags', return_value=('a' * 32, [])),
                       patch.object(extract.requests, 'RequestException', OSError)):
            target.start()
            self.addCleanup(target.stop)

    def test_local_version_without_hashes(self):
        self.section.data.return_value = b'\0something (stable)\0' + b'3.11.0 (stable)\0'
        with patch.object(extract, 'get_dart_commit') as fetch:
            self.assertEqual(extract.extract_dart_info('unused', __file__)[0], '3.11.0')
            fetch.assert_not_called()

    def test_fallback_and_failure(self):
        self.section.data.return_value = b'\0' + b'a' * 40 + b'\0' + b'b' * 40 + b'\0'
        with patch.object(extract, 'get_dart_commit', side_effect=[OSError('offline'), (None, '3.9.1')]):
            self.assertEqual(extract.extract_dart_info('unused', __file__)[0], '3.9.1')
        self.section.data.return_value = b'\0'
        with self.assertRaisesRegex(ValueError, '--dart-version'):
            extract.extract_dart_info('unused', __file__)

    def test_chunked_sdk_metadata(self):
        fp = io.BytesIO()
        with zipfile.ZipFile(fp, 'w') as archive:
            archive.writestr('other', bytes(8192))
            archive.writestr('dart-sdk/revision', 'revision')
            archive.writestr('dart-sdk/version', '3.11.0\n', zipfile.ZIP_DEFLATED)
        with patch.object(extract.requests, 'get') as get:
            response = get.return_value.__enter__.return_value
            response.iter_content.return_value = (fp.getvalue()[:4096], fp.getvalue()[4096:])
            self.assertEqual(extract.get_dart_commit('mock'), ('revision', '3.11.0'))
            self.assertIn('timeout', get.call_args.kwargs)


if __name__ == '__main__':
    unittest.main()
