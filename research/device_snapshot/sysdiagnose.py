"""Receive selected sysdiagnose fields over an existing paired USB connection.

No capture trigger is sent. Remote archives are opened read-only and streamed;
neither the archive nor complete member files are saved. --list performs only
USB identity checks and a directory listing. --self-test uses memory only.
"""
from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import gzip
import io
import json
import logging
from pathlib import Path, PurePosixPath
import re
import threading
import time
import tarfile

DIRECTORY = '/DiagnosticLogs/sysdiagnose'
CHUNK = 64 * 1024
COMPRESSED_LIMIT = 512 * 1024 * 1024
EXPANDED_LIMIT = 1024 * 1024 * 1024
MAX_HEADERS, MAX_MEMBERS, MAX_SELECTED = 24000, 20000, 64
MAX_TEXT, MAX_LINE, MAX_ROWS = 8 * 1024 * 1024, 16384, 128
IDENTITY_KEYS = ('ProductType', 'ProductVersion', 'BuildVersion', 'HardwareModel', 'HardwarePlatform')
CANDIDATE = re.compile(r'(sysctl|ioreg|device[-_ ]?tree|boot[-_ ]?args|system[-_ ]?(?:info|version))', re.I)
TEXT_SUFFIXES = ('.txt', '.log', '.xml', '.plist', '.json', '.out', '.text')
NUMBER = r'(?:0x[0-9a-fA-F]+|[0-9]+)'
UUID = r'(?:[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|[0-9a-fA-F]{32})'
NUMERIC = re.compile(r'^\s*["\']?(hw\.(?:memsize|pagesize|physicalcpu|logicalcpu)|'
    r'vm\.pagesize)["\']?\s*[:=]\s*(' + NUMBER + r')\s*[,;]?\s*$', re.I)
KERNEL_UUID = re.compile(r'^\s*["\']?((?:kern\.uuid)|(?:Kernel\s*UUID)|'
    r'(?:Kernel\s*Cache\s*UUID)|(?:Fileset\s+Kernelcache\s+UUID))["\']?\s*[:=]\s*["\']?('
    + UUID + r')["\']?\s*[,;]?\s*$', re.I)
BOOTARGS = re.compile(r'^\s*["\']?(kern\.bootargs|boot-args|Boot args|Boot arguments|boot_args)'
    r'["\']?\s*[:=]\s*(.*?)\s*$', re.I)
BUILD = re.compile(r'^\s*["\']?(kern\.osversion|OS version|BuildVersion)["\']?\s*[:=]\s*'
    r'["\']?([0-9]{2}[A-Z][0-9]{1,5}[a-z]?)["\']?\s*[,;]?\s*$')
BOOT_NUMERIC_KEYS = {'dart', 'debug', 'keepsyms', 'maxmem', 'mem', 'slide', 'cpus',
    'cpumask', 'kprintf', 'io', 'iog', 'log', 'l2cache', 'sptm', 'txm'}
BOOT_FLAGS = {'-v', '-s', '-x', '-legacy', '-no_dtrace_dof', '-disable_aslr'}
MEMORY_NODE = re.compile(r'(?:\+[-]o\s+|^\s*)((?:memory(?:@[0-9a-fA-Fx]+)?)|memory-map|chosen)'
    r'(?=\s|\{|<|$)', re.I)
ANY_IO_NODE = re.compile(r'\+[-]o\s+([^\s<]+)')
MEMORY_DATA = re.compile(r'["\']?(reg|ranges|#address-cells|#size-cells|dram-base|dram-size|DeviceTree|BootArgs|'
    r'BootMem|Kernel-[A-Za-z0-9_-]+)["\']?\s*[:=]\s*<([0-9a-fA-F\s]+)>\s*;?\s*$')


class LimitReached(Exception):
    pass


def now():
    return datetime.now(timezone.utc).isoformat()


def write_json(path, value):
    # Only these two fixed local filenames are ever written.
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')


def safe_member(name):
    """Reject unsafe paths; returned paths are metadata, never extraction paths."""
    if len(name) > 512 or '\\' in name or ':' in name or any(ord(c) < 32 for c in name):
        return None
    path = PurePosixPath(name)
    if path.is_absolute() or '..' in path.parts or not path.parts:
        return None
    # Do not persist member paths containing email addresses or opaque IDs.
    if '@' in name or re.search(r'(?:^|[/_.-])[0-9a-fA-F]{24,}(?:$|[/_.-])', name):
        return None
    return path.as_posix()


def display_archive(name):
    # Sysdiagnose root names can carry host/device names. Retain its timing only.
    match = re.search(r'\d{4}[._-]\d{2}[._-]\d{2}[T_ .-]\d{2}[._:-]\d{2}[._:-]\d{2}', name)
    return 'sysdiagnose_'+match.group(0)+'.tar.gz' if match else 'sysdiagnose.tar.gz'


def selected_member(name):
    base = PurePosixPath(name).name
    return bool(CANDIDATE.search(base) and (base.lower().endswith(TEXT_SUFFIXES) or '.' not in base))


def boot_command(value):
    value = value.rstrip(',').strip().strip('"\'')
    kept, omitted = [], 0
    for token in value.split():
        key, separator, argument = token.partition('=')
        if token in BOOT_FLAGS or (separator and key in BOOT_NUMERIC_KEYS and re.fullmatch(NUMBER, argument)):
            kept.append(token)
        else:
            omitted += 1
    return dict(value=' '.join(kept), complete_value=omitted == 0, omitted_tokens=omitted,
                interpretation='boot command-line string; not the native boot_args structure')


class FieldFilter:
    def __init__(self, member, rows):
        self.member, self.rows = member, rows
        self.memory_node, self.node_column, self.node_line = None, None, None

    def add(self, line, field, value, **extra):
        if len(self.rows) >= MAX_ROWS:
            raise LimitReached('excerpt_count')
        self.rows.append(dict(member=self.member, line=line, field=field, value=value, **extra))
        memory_range = any(row.get('memory_node') and row['field'] == 'reg' for row in self.rows)
        chosen_dram = {row['field'] for row in self.rows
                       if row.get('memory_node') == 'chosen' and len(row.get('value', '')) == 16}
        if (any(row['field'].lower() == 'hw.memsize' for row in self.rows)
                and any(row.get('interpretation', '').startswith('boot command-line') for row in self.rows)
                and any(row.get('interpretation') == 'kernel image UUID' for row in self.rows)
                and (memory_range or {'dram-base', 'dram-size'} <= chosen_dram)):
            raise LimitReached('requested_field_groups_found')
        if len(self.rows) == MAX_ROWS:
            raise LimitReached('excerpt_count')

    def feed(self, line_number, text):
        for regex, kind in ((NUMERIC, 'native numeric field'), (KERNEL_UUID, 'kernel image UUID'), (BUILD, 'OS build')):
            match = regex.fullmatch(text)
            if match:
                self.add(line_number, match[1], match[2], interpretation=kind)
                return
        match = BOOTARGS.fullmatch(text)
        if match:
            fields = boot_command(match[2]); value = fields.pop('value')
            self.add(line_number, match[1], value, **fields)
            return
        node = ANY_IO_NODE.search(text)
        memory = MEMORY_NODE.search(text)
        if node and self.memory_node:
            self.memory_node = None
        if memory:
            self.memory_node = memory[1]
            self.node_column = node.start() if node else len(text)-len(text.lstrip())
            self.node_line = line_number
            return
        if self.memory_node and (text.strip() in ('}', '};') or line_number-self.node_line > 96):
            self.memory_node = None
        if not self.memory_node:
            return
        match = MEMORY_DATA.search(text)
        if not match:
            return
        field, value = match[1], re.sub(r'\s+', '', match[2])
        if len(value) % 2 or len(value) > 512:
            return
        allowed = {'reg', 'ranges', '#address-cells', '#size-cells'}
        if self.memory_node.lower() == 'chosen':
            allowed |= {'dram-base', 'dram-size'}
        if self.memory_node.lower() != 'memory-map' and field not in allowed:
            return
        if self.memory_node.lower() == 'memory-map' and len(value) > 64:
            return
        self.add(line_number, field, value.lower(), memory_node=self.memory_node,
            node_line=self.node_line, encoding='raw hex; cell width/endianness not inferred',
            interpretation='DT memory property/descriptor; not native boot_args bytes')


class AfcReader(io.RawIOBase):
    def __init__(self, loop, afc, handle, source_size, stop, progress, limit=COMPRESSED_LIMIT):
        super().__init__()
        self.loop, self.afc, self.handle = loop, afc, handle
        self.stop, self.progress = stop, progress
        # Always leave at least one compressed byte on the device.
        self.limit = min(limit, max(0, source_size-1))
        self.pending = None

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.stop.is_set():
            raise LimitReached('cancelled')
        remaining = self.limit-self.progress['compressed_bytes_read']
        if remaining <= 0:
            # Return buffered prefix bytes to gzip before reporting its missing
            # tail. Raising here would discard BufferedReader's partial fill.
            self.progress['compressed_limit_reached'] = True
            return 0
        requested = min(len(buffer), CHUNK, remaining)
        async def fetch():
            return await asyncio.wait_for(self.afc.fread(self.handle, requested), 30)
        self.pending = asyncio.run_coroutine_threadsafe(fetch(), self.loop)
        try:
            data = self.pending.result(timeout=35)
        except BaseException:
            self.pending.cancel()
            raise
        finally:
            self.pending = None
        if len(data) > requested:
            raise LimitReached('oversized_AFC_response')
        self.progress['compressed_bytes_read'] += len(data)
        self.progress['largest_AFC_request'] = max(self.progress['largest_AFC_request'], requested)
        buffer[:len(data)] = data
        return len(data)


class ExpandedReader:
    def __init__(self, stream, progress, limit):
        self.stream, self.progress, self.limit = stream, progress, limit

    def read(self, size=-1):
        remaining = self.limit-self.progress['expanded_bytes_read']
        if remaining <= 0:
            raise LimitReached('expanded_byte_limit')
        data = self.stream.read(min(size if size >= 0 else CHUNK, CHUNK, remaining))
        self.progress['expanded_bytes_read'] += len(data)
        return data


def filter_stream(raw_reader, progress, *, expanded_limit=EXPANDED_LIMIT):
    rows = []
    class BoundedTarInfo(tarfile.TarInfo):
        @classmethod
        def fromtarfile(cls, archive):
            # Python 3.14's accelerated _fromtarfile bypasses a subclass's
            # frombuf override. Guard the 512-byte header before extensions.
            buffer = archive.fileobj.read(tarfile.BLOCKSIZE)
            item = cls.frombuf(buffer, archive.encoding, archive.errors)
            item.offset = archive.fileobj.tell()-tarfile.BLOCKSIZE
            return item._proc_member(archive)

        @classmethod
        def frombuf(cls, buffer, encoding, errors):
            item = super().frombuf(buffer, encoding, errors)
            progress['headers_seen'] += 1
            if progress['headers_seen'] > MAX_HEADERS:
                raise LimitReached('tar_header_count')
            if item.size < 0 or item.size > expanded_limit:
                raise LimitReached('declared_member_size')
            if item.type == tarfile.GNUTYPE_SPARSE:
                raise LimitReached('unsupported_sparse_member')
            if item.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
                             tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK) and item.size > CHUNK:
                raise LimitReached('tar_extension_size')
            return item
    try:
        with io.BufferedReader(raw_reader, buffer_size=CHUNK) as compressed:
            with gzip.GzipFile(fileobj=compressed, mode='rb') as decoded:
                expanded = ExpandedReader(decoded, progress, expanded_limit)
                with tarfile.open(fileobj=expanded, mode='r|', tarinfo=BoundedTarInfo) as archive:
                    for member in archive:
                        progress['members_seen'] += 1
                        if progress['members_seen'] > MAX_MEMBERS:
                            raise LimitReached('member_count')
                        name = safe_member(member.name)
                        if name is None or not member.isfile() or getattr(member, 'sparse', None):
                            progress['rejected_members'] += 1
                            continue
                        if not selected_member(name) or member.size > MAX_TEXT:
                            continue
                        progress['selected_members'] += 1
                        if progress['selected_members'] > MAX_SELECTED:
                            raise LimitReached('selected_member_count')
                        # Retain a relative source member; never use it as a local path.
                        relative = name.split('/', 1)[1] if name.split('/')[0].startswith('sysdiagnose_') and '/' in name else name
                        progress['current_member'] = relative
                        fields = FieldFilter(relative, rows)
                        stream = archive.extractfile(member)
                        if stream is None:
                            continue
                        with stream:
                            line_number = 0
                            while True:
                                line = stream.readline(MAX_LINE+1)
                                if not line:
                                    break
                                line_number += 1
                                if len(line) > MAX_LINE:
                                    while line and not line.endswith(b'\n'):
                                        line = stream.readline(MAX_LINE+1)
                                    progress['overlong_lines_skipped'] += 1
                                    continue
                                # Binary/UTF16 blobs are not silently treated as text.
                                if b'\0' not in line:
                                    fields.feed(line_number, line.decode('utf-8-sig', errors='replace').rstrip('\r\n'))
                        progress['excerpts'] = len(rows)
        progress['stop_reason'] = 'tar_end_before_compressed_tail'
    except LimitReached as error:
        progress['stop_reason'] = str(error)
    except Exception as error:
        # Third-party errors can include remote contents/paths; save the type only.
        progress['stop_reason'] = 'compressed_byte_limit' if progress.get('compressed_limit_reached') else 'stream_error'
        progress['error_type'] = type(error).__name__
    progress['excerpts'] = len(rows)
    progress['current_member'] = None
    return rows


def new_progress():
    return dict(compressed_bytes_read=0, expanded_bytes_read=0, largest_AFC_request=0,
        headers_seen=0, members_seen=0, selected_members=0, rejected_members=0,
        overlong_lines_skipped=0, excerpts=0, current_member=None)


async def source_listing(afc):
    from pymobiledevice3.exceptions import AfcFileNotFoundError
    try:
        names = await asyncio.wait_for(afc.listdir(DIRECTORY), 15)
    except AfcFileNotFoundError:
        return [], 'missing'
    completed = []
    for name in names[:2048]:
        if '/' in name or '\\' in name or name.startswith('.') or 'IN_PROGRESS' in name.upper() or not name.endswith('.tar.gz'):
            continue
        info = await asyncio.wait_for(afc.stat(DIRECTORY+'/'+name), 15)
        if info.get('st_ifmt') == 'S_IFREG' and int(info['st_size']) > 1:
            completed.append(dict(name=name, bytes=int(info['st_size']), mtime=info.get('st_mtime')))
    return completed, 'present'


async def receive(args):
    from pymobiledevice3 import usbmux
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.services.afc import AfcService
    devices = [d for d in await asyncio.wait_for(usbmux.list_devices(), 15) if d.connection_type == 'USB']
    if len(devices) != 1:
        raise RuntimeError('require exactly one USB device')
    client = await asyncio.wait_for(create_using_usbmux(serial=devices[0].serial,
        connection_type='USB', autopair=False), 20)
    try:
        identity = {key:client.all_values.get(key) for key in IDENTITY_KEYS}
        if tuple(identity[k] for k in ('ProductType','ProductVersion','BuildVersion','HardwarePlatform')) != (
                'iPad16,3','17.6.1','21G93','t8132') or not client.paired:
            raise RuntimeError('existing paired iPad16,3/17.6.1/21G93/t8132 required')
        async with AfcService(client, service_name='com.apple.crashreportcopymobile') as afc:
            completed, availability = await source_listing(afc)
            summary = dict(status='listed', identity=identity, source_directory=DIRECTORY,
                directory=availability, completed_archives=[dict(archive=display_archive(row['name']),
                    bytes=row['bytes']) for row in completed], archive_handles_opened=0)
            print(json.dumps(summary), flush=True)
            if args.list:
                return summary
            args.output.mkdir(parents=True, exist_ok=False)
            receipt = dict(started_utc=now(), identity=identity, source_directory=DIRECTORY,
                archive_saved=False, full_members_saved=False, source_modified=False,
                native_boot_args_structure_available=False, command_line_is_not_boot_args_structure=True,
                limits=dict(compressed=COMPRESSED_LIMIT, expanded=EXPANDED_LIMIT, members=MAX_MEMBERS,
                    selected_members=MAX_SELECTED, text_member=MAX_TEXT, line=MAX_LINE, excerpts=MAX_ROWS))
            def save(status, **extra):
                receipt.update(status=status, **extra)
                write_json(args.output/'source.json', receipt)
            write_json(args.output/'excerpts.json', [])
            save('waiting_for_completed_archive', wait_seconds=args.wait_seconds)
            deadline = time.monotonic()+args.wait_seconds
            previous = None
            while True:
                current = max(completed, key=lambda row:(str(row['mtime']), row['name']), default=None)
                signature = (current['name'],current['bytes'],current['mtime']) if current else None
                if current and signature == previous:
                    break
                if current and args.wait_seconds == 0:
                    confirmed = await asyncio.wait_for(afc.stat(DIRECTORY+'/'+current['name']), 15)
                    if (confirmed.get('st_ifmt'),int(confirmed['st_size']),confirmed.get('st_mtime')) == (
                            'S_IFREG',current['bytes'],current['mtime']):
                        break
                previous = signature
                if time.monotonic() >= deadline:
                    save('no_stable_completed_archive', directory=availability, finished_utc=now())
                    print(json.dumps(dict(status='no_stable_completed_archive', source_directory=DIRECTORY)), flush=True)
                    return receipt
                print(json.dumps(dict(status='waiting_for_completed_archive', directory=availability,
                    elapsed_seconds=round(args.wait_seconds-max(0, deadline-time.monotonic())),
                    completed_count=len(completed))), flush=True)
                await asyncio.sleep(min(5, max(0, deadline-time.monotonic())))
                completed, availability = await source_listing(afc)
            path = DIRECTORY+'/'+current['name']
            handle = await asyncio.wait_for(afc.fopen(path, mode='r'), 15)
            progress, stop = new_progress(), threading.Event()
            reader = AfcReader(asyncio.get_running_loop(), afc, handle, current['bytes'], stop, progress)
            save('streaming', archive=display_archive(current['name']), source_bytes=current['bytes'],
                read_only_AFC_handle=handle, progress=dict(progress))
            print(json.dumps(dict(status='streaming', read_only_AFC_handle=handle,
                source_bytes=current['bytes'], compressed_limit=reader.limit)), flush=True)
            task = asyncio.create_task(asyncio.to_thread(filter_stream, reader, progress))
            try:
                while not task.done():
                    await asyncio.wait({task}, timeout=5)
                    save('streaming', progress=dict(progress))
                    print(json.dumps(dict(status='streaming', read_only_AFC_handle=handle, **progress)), flush=True)
                rows = await task
                write_json(args.output/'excerpts.json', rows)
                assert progress['compressed_bytes_read'] < current['bytes']
                save('prefix_processed', progress=dict(progress), excerpts=len(rows),
                    complete_archive_downloaded=False, whole_archive_integrity_verified=False, finished_utc=now())
                return receipt
            except BaseException as error:
                save('interrupted' if isinstance(error, (asyncio.CancelledError, KeyboardInterrupt)) else 'failed',
                    progress=dict(progress), error_type=type(error).__name__, finished_utc=now())
                raise
            finally:
                stop.set()
                if reader.pending is not None:
                    reader.pending.cancel()
                if not task.done():
                    try:
                        await asyncio.wait_for(asyncio.shield(task), 36)
                    except (Exception, asyncio.CancelledError):
                        pass
                if task.done() and not task.cancelled() and task.exception() is None:
                    write_json(args.output/'excerpts.json', task.result())
                await asyncio.wait_for(afc.fclose(handle), 15)
                receipt['AFC_handle_closed'] = True
                write_json(args.output/'source.json', receipt)
    finally:
        await client.close()


async def self_test():
    """Small memory archives exercise filters, bounded AFC bridge and bad paths."""
    import random
    def archive(entries):
        result = io.BytesIO()
        with tarfile.open(fileobj=result, mode='w:gz') as stream:
            for name, data, kind in entries:
                member = tarfile.TarInfo(name); member.type = kind; member.size = len(data)
                if kind == tarfile.SYMTYPE:
                    member.linkname = '../../secret'
                    member.size = 0
                stream.addfile(member, io.BytesIO(data))
        return result.getvalue()
    secret = b'PRIVATE_CREDENTIAL_SERIAL_123456'
    chosen_rows = []
    chosen = FieldFilter('fixture/ioreg.txt', chosen_rows)
    for number, line in enumerate(('+-o chosen <class X>',
            '  "dram-base" = <0000000000010000>',
            '  "dram-size" = <0000000002000000>',
            '  "boot-nonce" = <0123456789abcdef>'), 1):
        chosen.feed(number, line)
    assert [(row['field'], row['value']) for row in chosen_rows] == [
        ('dram-base', '0000000000010000'), ('dram-size', '0000000002000000')]
    payload = archive([
        ('../../outside/sysctl.txt', b'hw.memsize: 999\n'+secret, tarfile.REGTYPE),
        ('/outside/sysctl.txt', b'hw.memsize: 777\n', tarfile.REGTYPE),
        ('root/ioreg-link.txt', b'', tarfile.SYMTYPE),
        ('sysdiagnose_fixture/sysctl.txt', b'hw.memsize: 8589934592\n'
            b'kern.bootargs: dart=0 token=PRIVATE_CREDENTIAL_SERIAL_123456 -v\n'
            b'kern.uuid: 01234567-89ab-cdef-0123-456789abcdef\n'
            b'other: PRIVATE_CREDENTIAL_SERIAL_123456\n'+b'x'*(MAX_LINE+7)+b'\n', tarfile.REGTYPE),
        ('sysdiagnose_fixture/ioreg.txt', b'+-o memory@800000000 <class X>\n'
            b'  "reg" = <00000000080000000000000002000000>\n'
            b'+-o personal <class X>\n  "reg" = <deadbeef>\n', tarfile.REGTYPE),
        ('root/unrelated.bin', random.Random(42).randbytes(250000), tarfile.REGTYPE)])
    class FakeAfc:
        def __init__(self, data): self.stream, self.requests = io.BytesIO(data), []
        async def fread(self, handle, size):
            assert handle == 23
            self.requests.append(size)
            await asyncio.sleep(0)
            return self.stream.read(size)
    async def scan(data, compressed=COMPRESSED_LIMIT, expanded=EXPANDED_LIMIT):
        afc, progress, stop = FakeAfc(data), new_progress(), threading.Event()
        reader = AfcReader(asyncio.get_running_loop(), afc, 23, len(data), stop, progress, limit=compressed)
        rows = await asyncio.to_thread(filter_stream, reader, progress, expanded_limit=expanded)
        assert all(0 < count <= CHUNK for count in afc.requests)
        assert progress['compressed_bytes_read'] <= min(compressed, len(data)-1)
        assert progress['expanded_bytes_read'] <= expanded
        return rows, progress
    rows, progress = await scan(payload)
    assert [(row['field'],row['line']) for row in rows] == [
        ('hw.memsize',1),('kern.bootargs',2),('kern.uuid',3),('reg',2)]
    assert rows[0]['value'] == '8589934592'
    assert rows[1]['value'] == 'dart=0 -v' and not rows[1]['complete_value']
    assert rows[-1]['value'] != 'deadbeef'
    serialized = json.dumps(rows)
    assert secret.decode() not in serialized and 'outside' not in serialized and '..' not in serialized
    assert progress['rejected_members'] == 3 and progress['overlong_lines_skipped'] == 1
    assert progress['stop_reason'] == 'requested_field_groups_found'
    assert not safe_member('x/../../file') and not safe_member('C:/file') and not safe_member('x\\file')
    _, compressed = await scan(payload, compressed=32)
    assert compressed['stop_reason'] == 'compressed_byte_limit'
    _, expanded = await scan(payload, expanded=4096)
    assert expanded['stop_reason'] in ('expanded_byte_limit','declared_member_size')
    extension = archive([('pax', b'x'*(CHUNK+1), tarfile.XHDTYPE)])
    _, metadata = await scan(extension)
    assert metadata['stop_reason'] == 'tar_extension_size', metadata
    result = dict(status='PASS', device_access=False, memory_archives=4, selected_fields=len(rows),
        bounded_AFC_requests=True, compressed_and_expanded_caps=True, tar_metadata_cap=True,
        traversal_and_links_rejected=True, no_archive_or_member_files_written=True,
        credentials_omitted=True, boot_command_line_distinguished=True)
    print(json.dumps(result), flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--list', action='store_true')
    mode.add_argument('--self-test', action='store_true')
    parser.add_argument('--wait-seconds', type=float, default=0)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.wait_seconds < 0 or args.wait_seconds > 3600:
        parser.error('--wait-seconds must be between 0 and 3600')
    if not (args.list or args.self_test) and args.output is None:
        parser.error('--output is required for receiving')
    logging.disable(logging.CRITICAL)
    try:
        asyncio.run(self_test() if args.self_test else receive(args))
    except KeyboardInterrupt:
        print(json.dumps(dict(status='interrupted')), flush=True)
    except Exception as error:
        print(json.dumps(dict(status='failed', error_type=type(error).__name__)), flush=True)
        raise SystemExit(1) from None


if __name__ == '__main__':
    main()
