import io
import os
import re
import requests
import sys
import zipfile
import zlib
from struct import unpack

from elftools.elf.elffile import ELFFile


def extract_snapshot_hash_flags(libapp_file):
    with open(libapp_file, 'rb') as f:
        elf = ELFFile(f)
        dynsym = elf.get_section_by_name('.dynsym')
        symbols = dynsym.get_symbol_by_name('_kDartVmSnapshotData') if dynsym else None
        if not symbols:
            raise ValueError('Missing _kDartVmSnapshotData in .dynsym')
        sym = symbols[0]
        # Map the snapshot header through a file-backed PT_LOAD, not directly via st_value.
        size = min(sym['st_size'], 20 + 32 + 256)
        if size < 20 + 32 + 1:
            raise ValueError('Snapshot symbol too small for hash and flags')
        offset = next(elf.address_offsets(sym['st_value'], size), None)
        if offset is None:
            raise ValueError('Snapshot header is not in a file-backed PT_LOAD segment')
        f.seek(offset)
        header = f.read(size)
        if len(header) != size or b'\0' not in header[52:]:
            raise ValueError('Truncated snapshot header or unterminated flags')
        snapshot_hash = header[20:52].decode()
        flags = header[52:].split(b'\0', 1)[0].decode().split()
    return snapshot_hash, flags


def extract_libflutter_info(libflutter_file):
    with open(libflutter_file, 'rb') as f:
        elf = ELFFile(f)
        if elf.header.e_machine != 'EM_AARCH64':
            raise ValueError(f'Unsupported Flutter architecture: {elf.header.e_machine}')
        section = elf.get_section_by_name('.rodata')
        if section is None:
            raise ValueError('Missing .rodata in Flutter engine')
        data = section.data()
        match = re.search(rb'\0(\d+\.\d+\.\d+[\w.+-]*) \((stable|beta|dev)\)', data)
        candidates = re.findall(rb'\0([a-f\d]{40})(?=\0)', data)
        engine_ids = list(dict.fromkeys(h.decode() for h in candidates))
        return engine_ids, match.group(1).decode() if match else None, 'arm64', 'android'


def get_dart_commit(url):
    # Keep the fallback bounded even if the server ignores Range. SDK ZIPs usually
    # put version/revision first, but those entries can straddle network chunks.
    limit = 256 * 1024
    with requests.get(url, headers={'Range': f'bytes=0-{limit-1}'}, stream=True, timeout=(5, 15)) as response:
        response.raise_for_status()
        data = bytearray()
        for chunk in response.iter_content(chunk_size=16384):
            data.extend(chunk[:limit-len(data)])
            if len(data) == limit:
                break
    fp = io.BytesIO(data)
    entries = {}
    while fp.tell() + 30 <= len(data):
        sig, _, flags, method, _, _, _, size, _, n, extra = unpack('<IHHHHHIIIHH', fp.read(30))
        if sig != 0x04034b50 or flags & 8 or fp.tell() + n + extra + size > len(data):
            break
        name = fp.read(n)
        fp.seek(extra, io.SEEK_CUR)
        payload = fp.read(size)
        if name not in (b'dart-sdk/version', b'dart-sdk/revision'):
            continue
        if method == zipfile.ZIP_DEFLATED:
            payload = zlib.decompress(payload, wbits=-zlib.MAX_WBITS)
        elif method != zipfile.ZIP_STORED:
            continue
        entries[name] = payload.decode('ascii').strip()
        if len(entries) == 2:
            break
    return entries.get(b'dart-sdk/revision'), entries.get(b'dart-sdk/version')


def extract_dart_info(libapp_file: str, libflutter_file: str):
    snapshot_hash, flags = extract_snapshot_hash_flags(libapp_file)
    engine_ids, dart_version, arch, os_name = extract_libflutter_info(libflutter_file)
    if dart_version is None:
        reason = 'no engine IDs found'
        for engine_id in engine_ids:
            url = f'https://storage.googleapis.com/flutter_infra_release/flutter/{engine_id}/dart-sdk-windows-x64.zip'
            try:
                _, candidate = get_dart_commit(url)
            except (requests.RequestException, UnicodeError, zlib.error) as exc:
                reason = str(exc)
                continue
            if candidate and re.fullmatch(r'\d+\.\d+\.\d+[\w.+-]*', candidate):
                dart_version = candidate
                break
            reason = 'version unavailable in SDK ZIP prefix'
        if dart_version is None:
            raise ValueError(f'Cannot determine Dart version ({reason}); use --dart-version with libapp.so')
    return dart_version, snapshot_hash, flags, arch, os_name


if __name__ == '__main__':
    libdir = sys.argv[1]
    libapp_file = os.path.join(libdir, 'libapp.so')
    libflutter_file = os.path.join(libdir, 'libflutter.so')
    print(extract_dart_info(libapp_file, libflutter_file))
