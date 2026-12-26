"""Run with python -I tests/test_ida_import.py (IDA 9.5 idalib for integration tests)."""
import hashlib
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch
import runpy
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = (ROOT / 'scripts/ida_import.py').read_text(encoding='utf-8')
EA = 0x401000
OFFSET = 0x1000
THREAD = ['pad0', 'pad1', 'pad2', 'sample']
POOL = ['pad0', 'pad1', 'Obj_0x10', 'Obj_0x18', 'Obj_0x20']
COMMENT = "String: 中文 ''' \\n\n#END"


def definition(name, fields):
    body = ''.join(f'\tlong long {field};\n' for field in fields)
    return f'typedef struct {name} {{\n{body}}} {name};\n'


def fixture(folder, delta):
    # NOP padding, LDR X0,[X27,#16]; LDR X1,[X26,#24]; MOV X2,X27; RET.
    code = struct.pack('<I', 0xd503201f) * (delta // 4)
    code += struct.pack('<4I', 0xf9400b60, 0xf9400f41, 0xaa1b03e2, 0xd65f03c0)
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    elf = struct.pack('<16sHHIQQQIHHHHHH', ident, 2, 183, 1, EA + delta, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    ph = struct.pack('<IIQQQQQQ', 1, 5, OFFSET, EA, EA, len(code), len(code), 0x1000)
    binary = folder / 'sample.elf'
    binary.write_bytes((elf + ph).ljust(OFFSET, b'\0') + code)
    output = folder / 'ida_script'
    output.mkdir()
    header = definition('DartThread', THREAD) + definition('DartObjectPool', POOL)
    (output / 'ida_dart_struct.h').write_text(header, encoding='ascii')
    ep = OFFSET + delta
    records = [f'#F {ep} 16 demo$ui_Card::build_{ep:x}', f'#C 16 {COMMENT.encode().hex()}',
               '#C 24 616263', '#OPERANDS', f'#R {ep} 1 X27 16 600b40f9',
               f'#R {ep+4} 1 X26 24 410f40f9', f'#R {ep+8} 1 X27 16 e2031baa',
               f'#R {ep+12} 1 X27 16 c0035fd6', f'#R {ep+16} 1 X27 16 600b40f9',
               f'#R {ep+4} 1 X27 24 410f40f9', f'#R {ep+4} 1 X27 16 600b40f9', '#END']
    (output / 'addNames.py').write_text(TEMPLATE + '\n# BLUTTER_DATA\n' + '\n'.join(records) + '\n', encoding='utf-8')
    moved = output.rename(folder / 'moved export')
    return binary, moved / 'addNames.py'


class GeneratorTest(unittest.TestCase):
    def test_payload_and_records(self):
        source = (ROOT / 'blutter/src/DartDumper.cpp').read_text(encoding='utf-8')
        self.assertIn('const auto payload = dartFn->PayloadAddress();', source)
        self.assertIn('app.base() + payload), dartFn->PayloadSize(), payload)', source)
        self.assertIn('symbol(ep, dartFn->Size(), fullName)', source)
        self.assertIn('op.type != ARM64_OP_MEM', source)
        self.assertNotIn(')IDAPY"', TEMPLATE)
        with tempfile.TemporaryDirectory() as d:
            _, script = fixture(Path(d), 4)
            compile(script.read_bytes(), str(script), 'exec')


try:
    import idapro
except ImportError:
    idapro = None


@unittest.skipUnless(idapro, 'requires IDA 9.5 idalib')
class ImportTest(unittest.TestCase):
    def database(self, delta=0):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        binary, script = fixture(Path(temp.name), delta)
        self.assertEqual(idapro.open_database(str(binary), True), 0)
        self.addCleanup(idapro.close_database, False)
        importer = runpy.run_path(str(script))['Importer']
        return importer(script)

    def check_entry(self, delta):
        imp = self.database(delta)
        import ida_bytes, ida_funcs, ida_name, idc
        ea = EA + delta
        # The ELF loader marks 'start' as a user name. Simulate an unnamed function.
        self.assertTrue(ida_name.set_name(ea, ''))
        imp.run()
        self.assertEqual(ida_name.get_name(ea), f'demo$ui_Card::build_{OFFSET+delta:x}')
        info = ida_funcs.func_entry_info_t()
        self.assertTrue(ida_funcs.get_func_entry_info(info, ea))
        self.assertEqual((info.start_ea, info.end_ea), (ea, ea + 16))
        self.assertIn('DartObjectPool.Obj_0x10', idc.generate_disasm_line(ea, 0))
        self.assertIn('DartThread.sample', idc.generate_disasm_line(ea + 4, 0))
        for addr in (ea + 8, ea + 12):
            self.assertFalse(ida_bytes.is_stroff(ida_bytes.get_flags(addr), 1))
        self.assertEqual(imp.stats['operand.applied'], 2)
        self.assertEqual(imp.stats['operand.unmapped'], 1)
        self.assertEqual(imp.stats['operand.mismatch'], 3)
        self.assertEqual(imp.stats['operand.invalid'], 1)
        sid = idc.get_struc_id('DartObjectPool')
        self.assertEqual(idc.get_member_cmt(sid, 16), COMMENT)
        self.assertTrue(idc.set_member_cmt(sid, 16, 'manual', 1))
        self.assertTrue(idc.set_member_cmt(sid, 24, '', 1))
        self.assertTrue(ida_name.set_name(ea, 'manual_name'))
        again = type(imp)(imp.script)
        again.run()
        self.assertEqual(again.stats['operand.existing'], 2)
        self.assertEqual(idc.get_member_cmt(sid, 16), 'manual')
        self.assertEqual(idc.get_member_cmt(sid, 24), 'abc')
        self.assertEqual(ida_name.get_name(ea), 'manual_name')

    def test_batch_boundaries(self):
        imp = self.database()
        import ida_auto
        expected = [line for line in imp.script.read_bytes().decode('utf-8').splitlines(True)
                    if line.startswith(('#F ', '#C ', '#R '))]
        for size in (1, 2, 3, 5, 10, 11):
            with self.subTest(size=size):
                job = type(imp)(imp.script, batch_size=size, interval_ms=17)
                seen = []
                with patch.object(job, 'apply', side_effect=seen.append), patch('time.sleep') as sleep, \
                        patch.object(ida_auto, 'auto_wait', return_value=True) as wait, redirect_stdout(StringIO()):
                    job.run()
                self.assertEqual(seen, expected)
                self.assertEqual((job.processed, job.total), (10, 10))
                self.assertEqual(wait.call_count, 2)
                self.assertEqual(sleep.call_count, 9 // size)
                self.assertTrue(all(call.args == (0.017,) for call in sleep.call_args_list))
        for kwargs in ({'batch_size': 0}, {'interval_ms': -1}, {'progress_ms': 0},
                       {'gui_budget_ms': 0}, {'gui_budget_ms': True}, {'gui_budget_ms': 2**31}):
            with self.assertRaises(ValueError):
                type(imp)(imp.script, **kwargs)

    def test_large_stream(self):
        imp = self.database()
        count = 100003
        with imp.script.open('w', encoding='utf-8', newline='\n') as out:
            out.write(TEMPLATE + '\n# BLUTTER_DATA\n')
            for i in range(count):
                out.write(f'#F {i} 0 item_{i}\n')
            out.write('#OPERANDS\n#END\n')
        job = type(imp)(imp.script, batch_size=257, interval_ms=0)
        next_id = 0

        def verify(offset, size, name):
            nonlocal next_id
            self.assertEqual((offset, size, name), (next_id, 0, f'item_{next_id}'))
            next_id += 1

        job.symbol = verify  # exercise streaming and parsing, not 100k IDB writes
        with redirect_stdout(StringIO()):
            batches = sum(1 for _ in job.batches(False))
        self.assertEqual(batches, (count - 1) // 257)
        self.assertEqual((next_id, job.processed, job.succeeded), (count, count, count))

    def test_progress_and_empty_data(self):
        imp = self.database()
        job = type(imp)(imp.script, batch_size=3, interval_ms=0, progress_ms=1000)
        output = StringIO()
        now = [0.0]
        # Use the real record handlers and an artificial clock, not real delays.
        apply = job.apply

        def advance(line):
            now[0] += 0.25
            apply(line)

        with patch('time.monotonic', side_effect=lambda: now[0]), redirect_stdout(output):
            with patch.object(job, 'apply', side_effect=advance):
                job.run()
        logs = [line for line in output.getvalue().splitlines()
                if line.startswith('Blutter: ') and '/' in line]
        self.assertEqual(logs, ['Blutter: 0/10 (0.00%)', 'Blutter: 4/10 (40.00%)',
                                'Blutter: 8/10 (80.00%)', 'Blutter: 10/10 (100.00%)'])
        self.assertIn('elapsed=2.50s', output.getvalue())
        imp.script.write_text(TEMPLATE + '\n# BLUTTER_DATA\n#OPERANDS\n#END\n', encoding='ascii')
        with redirect_stdout(StringIO()) as log:
            job.run()
        self.assertEqual((job.total, job.succeeded, job.failed, job.skipped), (0, 0, 0, 0))
        self.assertIn('0/0 (100.00%)', log.getvalue())

    def test_configurable_gui_budget(self):
        imp = self.database()
        job = type(imp)(imp.script, gui_budget_ms=5, batch_size=500)
        now = [0.0]
        apply = job.apply

        def slow_record(line):
            apply(line)
            now[0] += 0.003

        with patch('time.monotonic', side_effect=lambda: now[0]), patch.object(job, 'apply', side_effect=slow_record):
            batches = job.batches(True)
            self.assertEqual([job.processed for _ in batches], [2, 4, 6, 8])
            self.assertEqual(job.processed, 10)

    def test_gui_timer(self):
        imp = self.database()
        import ida_kernwin
        gui = runpy.run_path(str(imp.script))['GuiImport']
        job = type(imp)(imp.script, batch_size=3, interval_ms=7)
        timer = gui(job)
        with patch.object(ida_kernwin, 'register_timer', return_value=object()), \
                patch.object(ida_kernwin, 'unregister_timer') as cancel, patch('time.sleep') as sleep, \
                patch('time.monotonic', return_value=0):
            timer.start()
            with self.assertRaisesRegex(RuntimeError, 'already running'):
                gui(imp).start()
            self.assertEqual([timer.tick() for _ in range(4)], [7, 7, 7, -1])
            self.assertEqual((job.processed, job.succeeded, job.failed, job.skipped), (10, 4, 5, 1))
            self.assertNotIn('_blutter_import', vars(ida_kernwin))
            stopped = gui(type(imp)(imp.script, batch_size=1))
            stopped.start()
            stopped.tick()
            stopped.database_closed()
            cancel.assert_called_once()
            self.assertIsNone(stopped.steps.gi_frame)
            self.assertEqual(stopped.importer.processed, 1)
            self.assertNotIn('_blutter_import', vars(ida_kernwin))
            sleep.assert_not_called()

    def test_same_entry(self):
        self.check_entry(0)

    def test_entry_plus_4(self):
        self.check_entry(4)

    def test_entry_plus_16(self):
        self.check_entry(16)

    def test_input_identity_before_writes(self):
        imp = self.database()
        import idc, ida_name
        original = ida_name.get_name(EA)
        data = imp.script.read_text(encoding='utf-8')
        binary = imp.script.parent.parent / 'sample.elf'
        for payload in (b'other input', binary.read_bytes()):
            digest = hashlib.sha256(payload).hexdigest()
            imp.script.write_text(f'# BLUTTER_INPUT {digest}\n' + data, encoding='utf-8')
            if payload == b'other input':
                with self.assertRaisesRegex(ValueError, 'SHA-256'):
                    imp.run()
                self.assertEqual(idc.get_struc_id('DartThread'), idc.BADADDR)
                self.assertEqual(ida_name.get_name(EA), original)
            else:
                imp.run()
                self.assertEqual(imp.processed, 10)

    def test_header_stream_and_snapshot(self):
        imp = self.database(4)
        import idc
        binary = imp.script.parent.parent / 'sample.elf'
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        header = imp.script.with_name('ida_dart_struct.h')
        declarations = header.read_text(encoding='ascii')
        block = imp.script.read_text(encoding='utf-8').split('\n# BLUTTER_DATA\n')[1]
        identity = f'# BLUTTER_INPUT {digest}\n'
        imp.script.write_text(identity + TEMPLATE, encoding='ascii')
        records = ''.join('//' + line for line in block.splitlines(True))
        contents = '//' + identity + declarations + '//# BLUTTER_DATA\n' + records
        header.write_text(contents.replace(digest, '0' * 64), encoding='ascii')
        with self.assertRaisesRegex(ValueError, 'Mismatched'):
            imp.run()
        self.assertEqual(idc.get_struc_id('DartThread'), idc.BADADDR)
        header.write_text(contents, encoding='ascii')
        job = type(imp)(imp.script, batch_size=1)
        steps = job.batches(False)
        next(steps)
        header.write_text(contents.replace('616263', '646566'), encoding='ascii')
        self.assertEqual(sum(1 for _ in steps), 8)
        self.assertEqual(job.processed, 10)
        self.assertEqual(idc.get_member_cmt(job.types['X27'][0], 24), 'abc')
        self.assertIn('DartObjectPool.Obj_0x10', idc.generate_disasm_line(EA + 4, 0))

    def test_bad_record_before_writes(self):
        imp = self.database()
        import idc
        source = imp.script.read_text(encoding='utf-8')
        for record in ('#R 4100 1 X27 16 0Z', '#R - 1 X27 16 600b40f9',
                       '#R 4100 1 X99 16 600b40f9', '#F 0 0 late', '#OPERANDS'):
            imp.script.write_text(source.replace('\n#END\n', '\n' + record + '\n#END\n'), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Record'):
                imp.run()
            self.assertEqual(imp.processed, 0)
            self.assertEqual(idc.get_struc_id('DartThread'), idc.BADADDR)

    def test_partial_import(self):
        imp = self.database()
        import idc
        self.assertEqual(idc.parse_decls(definition('DartThread', THREAD), 0), 0)
        runpy.run_path(str(imp.script), run_name='__main__')
        self.assertNotEqual(idc.get_struc_id('DartObjectPool'), idc.BADADDR)

    def test_legacy_pool(self):
        imp = self.database()
        import idc
        old = POOL[:2] + POOL[2:][::-1]
        self.assertEqual(idc.parse_decls(definition('DartObjectPool', old), 0), 0)
        sid = idc.import_type(-1, 'DartObjectPool')
        self.assertTrue(idc.op_stroff(EA, 1, sid, 0))
        self.assertIn('Obj_0x20', idc.generate_disasm_line(EA, 0))
        imp.run()
        self.assertIn('Obj_0x10', idc.generate_disasm_line(EA, 0))
        self.assertEqual(idc.get_member_name(sid, 16), 'Obj_0x20')
        new_sid = imp.types['X27'][0]
        self.assertNotEqual(sid, new_sid)
        self.assertEqual(idc.get_member_name(new_sid, 16), 'Obj_0x10')
        again = type(imp)(imp.script)
        again.run()
        self.assertEqual(again.types['X27'][0], new_sid)

    def test_conflicts_and_decode_failure(self):
        imp = self.database()
        import ida_bytes, ida_name, ida_ua, idc
        imp.load_types()
        original = ida_name.get_name(EA)
        imp.symbol(OFFSET, 8, 'wrong_size')
        self.assertEqual(imp.stats['function.conflict'], 1)
        self.assertEqual(ida_name.get_name(EA), original)
        self.assertEqual(imp.stats['name.protected'], 1)
        with patch.object(ida_ua, 'decode_insn', return_value=0):
            imp.operand(OFFSET, 1, 'X27', 16, bytes.fromhex('600b40f9'))
        self.assertEqual(imp.stats['operand.invalid'], 1)
        self.assertFalse(ida_bytes.is_stroff(ida_bytes.get_flags(EA), 1))
        self.assertTrue(idc.op_stroff(EA, 1, imp.types['X26'][0], 0))
        imp.operand(OFFSET, 1, 'X27', 16, bytes.fromhex('600b40f9'))
        self.assertEqual(imp.stats['operand.protected'], 1)

    def test_short_export(self):
        imp = self.database()
        import idc
        imp.script.write_text(TEMPLATE + '\n# BLUTTER_DATA\n#OPERANDS\n', encoding='ascii')
        with self.assertRaisesRegex(ValueError, 'Incomplete'):
            imp.run()
        self.assertEqual(idc.get_struc_id('DartThread'), idc.BADADDR)

    def test_header_failure(self):
        imp = self.database()
        import ida_name
        original = ida_name.get_name(EA)
        header = imp.script.with_name('ida_dart_struct.h')
        header.write_text('incomplete', encoding='ascii')
        with self.assertRaises(ValueError):
            imp.run()
        header.unlink()
        with self.assertRaises(FileNotFoundError):
            imp.run()
        self.assertEqual(ida_name.get_name(EA), original)


if __name__ == '__main__':
    unittest.main(verbosity=2)
