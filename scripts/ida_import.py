"""Blutter importer. New exports stream records from the companion C header."""
from collections import Counter
from pathlib import Path
import re
import tempfile
import time
import traceback
import zlib

import ida_auto
import ida_bytes
import ida_funcs
import ida_idp
import ida_kernwin
import ida_loader
import ida_name
import ida_nalt
import ida_typeinf
import ida_ua
import idc


# Settings for addNames.py. Zero delay still yields to the GUI event loop.
BATCH_SIZE = 500          # maximum records per batch
BATCH_INTERVAL_MS = 10    # pause between batches
PROGRESS_INTERVAL_MS = 1000
GUI_BUDGET_MS = 40        # yield earlier if IDA calls are slow


class Importer:
    def __init__(self, script, batch_size=BATCH_SIZE, interval_ms=BATCH_INTERVAL_MS,
                 progress_ms=PROGRESS_INTERVAL_MS, gui_budget_ms=GUI_BUDGET_MS):
        for key, value, minimum in (('batch_size', batch_size, 1), ('interval_ms', interval_ms, 0),
                                    ('progress_ms', progress_ms, 1), ('gui_budget_ms', gui_budget_ms, 1)):
            if type(value) is not int or not minimum <= value <= 2147483647:
                raise ValueError(f'{key} must be an integer in [{minimum}, 2147483647]')
        self.batch_size = batch_size
        self.interval_ms = interval_ms
        self.progress_ms = progress_ms
        self.gui_budget_ms = gui_budget_ms
        self.script = Path(script).resolve()
        self.stats = Counter()
        self.types = {}
        self.legacy_pool = None
        self.insn = ida_ua.insn_t()
        self.cancelled = False

    def mapped(self, offset):
        # Blutter subtracts the base of its raw file mapping, not the IDA image base.
        if 0 <= offset < (1 << 63):
            ea = ida_loader.get_fileregion_ea(offset)
            if (ea != idc.BADADDR and ida_loader.get_fileregion_offset(ea) == offset
                    and ida_bytes.is_loaded(ea)):
                return ea
        return None

    @staticmethod
    def layout(tid, names):
        tif = ida_typeinf.tinfo_t()
        fields = ida_typeinf.udt_type_data_t()
        if (tid == idc.BADADDR or not tif.get_type_by_tid(tid) or not tif.is_struct()
                or tif.get_size() != 8 * len(names) or not tif.get_udt_details(fields)
                or len(fields) != len(names)):
            return False
        # udt_type_data_t stores bits; idc.set_member_cmt takes bytes.
        for i, field in enumerate(fields):
            if field.offset != 64 * i or field.size != 64 or field.name != names[i]:
                return False
        return True

    def ensure_type(self, name, body, names):
        suffix = f'_blutter_{zlib.crc32(body.encode()):08x}'
        for candidate in (name, name + suffix):
            tid = ida_typeinf.get_named_type_tid(candidate)
            if tid != idc.BADADDR:
                if self.layout(tid, names):
                    self.stats['type.existing'] += 1
                    return tid
                if candidate == 'DartObjectPool' and self.layout(tid, names[:2] + names[:1:-1]):
                    self.legacy_pool = tid
                self.stats['type.conflict'] += 1
                print(f'Preserving incompatible type {candidate}')
                continue
            decl = f'typedef struct {candidate} {{\n{body}}} {candidate};'
            if idc.parse_decls(decl, 0):
                raise RuntimeError(f'Cannot parse {candidate}')
            tid = idc.import_type(-1, candidate)
            if not self.layout(tid, names):
                raise RuntimeError(f'Invalid imported layout: {candidate}')
            self.stats['type.created'] += 1
            return tid
        raise RuntimeError(f'No compatible type name available for {name}')

    def load_types(self, text=None):
        if text is None:
            text = self.script.with_name('ida_dart_struct.h').read_text(encoding='utf-8')
        pending = []
        for reg, name in (('X26', 'DartThread'), ('X27', 'DartObjectPool')):
            start, end = 'typedef struct ' + name + ' {\n', '} ' + name + ';\n'
            body, sep, text = text[len(start):].partition(end) if text.startswith(start) else ('', '', '')
            if not sep or not re.fullmatch(r'(?:\tlong long [a-zA-Z_]\w*;\n)+', body, re.ASCII):
                raise ValueError(f'Invalid definition for {name}')
            names = re.findall(r'long long (\w+);', body)
            if len(set(names)) != len(names):
                raise ValueError(f'Duplicate member in {name}')
            pending.append((reg, name, body, names))
        if text.strip():
            raise ValueError('Unexpected data after DartObjectPool')
        for reg, name, body, names in pending:
            tid = self.ensure_type(name, body, names)
            # Retain one byte per field: padding, named field, or commentable pool object.
            kinds = bytes(0 if field.startswith('pad') else 2 if field == f'Obj_{8*i:#x}' else 1
                          for i, field in enumerate(names))
            self.types[reg] = (tid, kinds)

    def comment(self, offset, value):
        tid, kinds = self.types['X27']
        if offset % 8 or not 16 <= offset < len(kinds) * 8 or kinds[offset // 8] != 2:
            self.stats['comment.invalid'] += 1
        elif current := idc.get_member_cmt(tid, offset):
            self.stats['comment.existing' if current == value else 'comment.protected'] += 1
        elif idc.set_member_cmt(tid, offset, value, 1):
            self.stats['comment.added'] += 1
        else:
            self.stats['comment.failed'] += 1

    def function(self, ea, size):
        info = ida_funcs.func_entry_info_t()
        if ida_funcs.get_func_entry_info(info, ea):
            if info.start_ea != ea or info.end_ea != ea + size:
                self.stats['function.conflict'] += 1
                return info.start_ea == ea
            self.stats['function.existing'] += 1
        elif (ida_funcs.add_func(ea, ea + size) and ida_funcs.get_func_entry_info(info, ea)
              and info.start_ea == ea and info.end_ea == ea + size):
            self.stats['function.created'] += 1
        else:
            self.stats['function.failed'] += 1
            return False
        return True

    def symbol(self, offset, size, name):
        ea = self.mapped(offset)
        if (ea is None or ea % 4 or size < 0 or size % 4
                or self.mapped(offset + (size or 4) - 1) != ea + (size or 4) - 1):
            self.stats['symbol.unmapped'] += 1
            return
        if size and not self.function(ea, size):
            return
        # Keep the address and entry suffix when the library path is very long.
        limit = ida_name.MAXNAMELEN - 2
        if len(name) > limit:
            name = '_' + name[-(limit - 1):]
        current = ida_name.get_name(ea)
        if current in (name, '_' + name):
            self.stats['name.existing'] += 1
        elif current and ida_bytes.has_user_name(ida_bytes.get_flags(ea)):
            self.stats['name.protected'] += 1
        elif ida_name.set_name(ea, name, ida_name.SN_NODUMMY | ida_name.SN_NOWARN):
            self.stats['name.applied'] += 1
        else:
            self.stats['name.failed'] += 1

    def operand(self, offset, index, reg, disp, expected):
        ea = self.mapped(offset)
        tid, kinds = self.types[reg]
        if ea is None or ea % 4 or self.mapped(offset + 3) != ea + 3:
            self.stats['operand.unmapped'] += 1
            return
        if (disp < 0 or disp % 8 or disp >= len(kinds) * 8
                or not kinds[disp // 8] or not 0 <= index < len(self.insn.ops)):
            self.stats['operand.skipped'] += 1
            return
        flags = ida_bytes.get_flags(ea)
        if (not ida_bytes.is_code(flags) or ida_bytes.get_bytes(ea, 4) != expected
                or ida_ua.decode_insn(self.insn, ea) != 4):
            self.stats['operand.invalid'] += 1
            return
        op = self.insn.ops[index]
        if (op.type != ida_ua.o_displ or op.addr != disp
                or ida_idp.get_reg_name(op.reg, 8).upper() != reg):
            self.stats['operand.mismatch'] += 1
            return
        if ida_bytes.is_stroff(flags, index):
            path = ida_bytes.get_stroff_path(ea, index)
            if path == ([tid], 0):
                self.stats['operand.existing'] += 1
                return
            # Only migrate an exact match for Blutter's old reversed pool layout.
            if reg != 'X27' or self.legacy_pool is None or path != ([self.legacy_pool], 0):
                self.stats['operand.protected'] += 1
                return
        elif ida_bytes.is_defarg(flags, index):
            self.stats['operand.protected'] += 1
            return
        if (idc.op_stroff(self.insn, index, tid, 0)
                and ida_bytes.get_stroff_path(ea, index) == ([tid], 0)):
            self.stats['operand.applied'] += 1
        else:
            self.stats['operand.failed'] += 1

    # Group detailed API counters into one outcome per input record. Only a
    # function conflict can coexist with a second outcome (its name).
    def failures(self):
        s = self.stats
        return (s['symbol.unmapped'] + s['function.failed'] + s['name.failed']
                + s['comment.invalid'] + s['comment.failed'] + s['operand.unmapped']
                + s['operand.invalid'] + s['operand.mismatch'] + s['operand.failed'])

    def skips(self):
        s = self.stats
        return (s['function.conflict'] + s['name.protected'] + s['comment.protected']
                + s['operand.skipped'] + s['operand.protected'])

    def apply(self, line):
        fields = line.split()
        failures, skips = self.failures(), self.skips()
        kind = fields[0]
        if kind == '#F':
            self.symbol(int(fields[1]), int(fields[2]), fields[3])
        elif kind == '#C':
            self.comment(int(fields[1]), bytes.fromhex(fields[2]).decode('utf-8', 'replace'))
        elif kind == '#R':
            self.operand(int(fields[1]), int(fields[2]), fields[3], int(fields[4]), bytes.fromhex(fields[5]))
        else:
            raise ValueError(f'Unexpected record: {kind}')
        if self.failures() != failures:
            self.failed += 1
        elif self.skips() != skips:
            self.skipped += 1

    def progress(self, now):
        percent = 100 * self.processed / self.total if self.total else 100
        print(f'Blutter: {self.processed}/{self.total} ({percent:.2f}%)', flush=True)
        self.next_log = now + self.progress_ms / 1000

    @staticmethod
    def verify_input(digest):
        original = ida_nalt.retrieve_input_file_sha256()
        if not original or len(original) != 32 or original.hex() != digest:
            raise ValueError('Blutter input SHA-256 does not match the current IDA database')

    @staticmethod
    def validate_record(line, operands):
        fields = line.split()
        if not fields:
            raise ValueError('Empty record')
        tag = fields[0]
        if tag == b'#OPERANDS' and len(fields) == 1 and not operands:
            return True
        if len(fields) < 2 or not fields[1].isdigit() or len(fields[1]) > 20 or int(fields[1]) >= 1 << 64:
            raise ValueError('Invalid offset')
        if operands and tag == b'#R' and len(fields) == 6:
            if (fields[2] in (b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7')
                    and fields[3] in (b'X26', b'X27') and fields[4].isdigit()
                    and len(fields[4]) <= 10 and re.fullmatch(rb'[0-9a-fA-F]{8}', fields[5])):
                return False
        elif not operands and tag == b'#F' and len(fields) == 4:
            if (re.fullmatch(rb'-?[0-9]{1,19}', fields[2])
                    and re.fullmatch(rb'[a-zA-Z0-9$?@_:(\[.\])%&]+', fields[3])):
                return False
        elif not operands and tag == b'#C' and len(fields) == 3:
            if len(fields[2]) % 2 == 0 and re.fullmatch(rb'[0-9a-fA-F]+', fields[2]):
                return False
        raise ValueError(f'Invalid record or phase: {line[:48]!r}')

    def preflight(self, output, gui, budget):
        # Keep a stable snapshot: changes to either source during GUI yields must
        # not substitute an unvalidated record in the second pass.
        header = self.script.with_name('ida_dart_struct.h')
        with self.script.open('rb') as script, header.open('rb') as hdr:
            first = script.readline()
            identity = b'# BLUTTER_INPUT '
            if first.startswith(identity):
                self.verify_input(first[len(identity):].strip().decode('ascii'))
            else:
                print('Blutter: legacy export; input identity unavailable')
            lead = hdr.readline()
            external = lead.startswith(b'//' + identity)
            if external:
                if lead[2:].rstrip() != first.rstrip():
                    raise ValueError('Mismatched Blutter script and header')
                source, prefix = hdr, b'//'
            else:
                hdr.seek(0)
                script.seek(0)
                source, prefix = script, b''
            deadline = time.monotonic() + budget
            declarations = bytearray()
            for line in source:
                if line.rstrip() == prefix + b'# BLUTTER_DATA':
                    break
                if external:
                    declarations.extend(line)
                if gui and time.monotonic() >= deadline:
                    yield
                    deadline = time.monotonic() + budget
            else:
                raise ValueError('Missing Blutter data')
            operands = False
            for line in source:
                if not line.startswith(prefix):
                    raise ValueError('Missing record prefix')
                line = line[len(prefix):]
                if line.rstrip() == b'#END':
                    if not operands or any(extra.strip() for extra in source):
                        raise ValueError('Invalid Blutter data ending')
                    break
                try:
                    marker = self.validate_record(line, operands)
                except ValueError as exc:
                    raise ValueError(f'Record {self.total + 1}: {exc}') from exc
                if marker:
                    operands = True
                else:
                    self.total += 1
                output.write(line)
                if gui and time.monotonic() >= deadline:
                    yield
                    deadline = time.monotonic() + budget
            else:
                raise ValueError('Incomplete Blutter data')
            if not external:
                declarations = hdr.read()
            return declarations.decode('utf-8').replace('\r\n', '\n')

    def batches(self, gui):
        self.started = time.monotonic()
        self.total = self.processed = self.failed = self.skipped = 0
        self.succeeded = 0
        self.stats.clear()
        self.legacy_pool = None
        budget = self.gui_budget_ms / 1000
        with tempfile.SpooledTemporaryFile(max_size=1024 * 1024) as stream:
            declarations = yield from self.preflight(stream, gui, budget)
            stream.seek(0)
            self.progress(time.monotonic())
            if not ida_auto.auto_wait() or self.cancelled:
                raise RuntimeError('Autoanalysis interrupted')
            self.load_types(declarations)
            del declarations
            count = 0
            deadline = time.monotonic() + budget
            for line in stream:
                if self.cancelled:
                    raise RuntimeError('Database closed')
                if line.startswith(b'#OPERANDS'):
                    if not ida_auto.auto_wait() or self.cancelled:
                        raise RuntimeError('Autoanalysis interrupted')
                    continue
                if self.processed >= self.total:
                    raise ValueError('Blutter data changed during import')
                # Never suspend between taking an input record and accounting for it.
                self.apply(line.decode('utf-8'))
                self.processed += 1
                count += 1
                now = time.monotonic()
                if self.processed < self.total:
                    if now >= self.next_log:
                        self.progress(now)
                    if count >= self.batch_size or (gui and now >= deadline):
                        del line
                        yield
                        count = 0
                        deadline = time.monotonic() + budget
            if self.processed != self.total:
                raise ValueError('Blutter data changed during import')
        if self.total:
            self.progress(time.monotonic())
        self.summary('finished')

    def summary(self, status):
        self.succeeded = self.processed - self.failed - self.skipped
        elapsed = time.monotonic() - self.started
        print('Blutter import results:', dict(sorted(self.stats.items())))
        print(f'Blutter {status}: processed={self.processed}/{self.total}, success={self.succeeded}, '
              f'failed={self.failed}, skipped={self.skipped}, elapsed={elapsed:.2f}s', flush=True)

    def run(self):
        # Synchronous in idalib, command-line IDA and programmatic callers.
        try:
            for _ in self.batches(False):
                if self.interval_ms:
                    time.sleep(self.interval_ms / 1000)
        except Exception:
            self.summary('aborted')
            raise


class GuiImport(ida_kernwin.UI_Hooks):
    # Anchor the job across IDAPython script invocations until the timer stops.
    def __init__(self, importer):
        super().__init__()
        self.importer = importer
        self.steps = importer.batches(True)
        self.timer = None
        self.busy = False

    def start(self):
        if getattr(ida_kernwin, '_blutter_import', None) is not None:
            raise RuntimeError('A Blutter import is already running')
        if not self.hook():
            raise RuntimeError('Cannot monitor IDA database lifetime')
        ida_kernwin._blutter_import = self
        try:
            self.timer = ida_kernwin.register_timer(1, self.tick)
            if self.timer is None:
                raise RuntimeError('Cannot register Blutter import timer')
        except Exception:
            self.finish()
            raise

    def finish(self):
        self.timer = None
        self.steps.close()
        self.unhook()
        if getattr(ida_kernwin, '_blutter_import', None) is self:
            del ida_kernwin._blutter_import

    def database_closed(self):
        if self.timer is not None:
            self.importer.cancelled = True
            ida_kernwin.unregister_timer(self.timer)
            self.timer = None
            if not self.busy:
                self.finish()
                if hasattr(self.importer, 'started'):
                    self.importer.summary('cancelled')

    def tick(self):
        delay = max(1, self.importer.interval_ms)
        if self.busy:
            return delay
        self.busy = True
        try:
            next(self.steps)
            if self.timer is not None:
                return delay
        except StopIteration:
            pass
        except Exception:
            self.importer.summary('aborted')
            traceback.print_exc()
        finally:
            self.busy = False
        self.finish()
        return -1


if __name__ == '__main__':
    if ida_kernwin.is_idaq() and not ida_kernwin.cvar.batch:
        GuiImport(Importer(__file__)).start()
    else:
        Importer(__file__).run()

