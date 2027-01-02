"""Read system telemetry and a stackshot using the existing paired DVT service.

The in-process RSD tunnel needs no host network adapter or administrator.
Only system-level fields are retained; task snapshots and process data are not.
"""
import argparse
import asyncio
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import struct
import uuid

from capture import IDENTITY_KEYS


def encode(value):
    if isinstance(value, bytes):
        return {'data_hex': value.hex(), 'bytes': len(value)}
    if isinstance(value, uuid.UUID):
        return str(value)
    raise TypeError(type(value).__name__)


def kcdata_system_fields(raw):
    """Read root scalar TLVs; skip task containers and unknown payload layouts.

    XNU10063.141.1 osfmk/kern/kcdata.h: kcdata_item, kcdata_iter_next,
    STACKSHOT_KCTYPE_BOOTARGS/OSVERSION/KERN_PAGE_SIZE/KERNELCACHE_LOADINFO.
    Each item size includes its padding. No task decoder is needed here.
    """
    if len(raw) < 16 or struct.unpack_from('<I', raw)[0] != 0x59A25807:
        raise ValueError('not an uncompressed stackshot')
    position = depth = count = 0
    fields, end_marker = {}, False
    while position + 16 <= len(raw) and count < 100000:
        kind, size, flags = struct.unpack_from('<IIQ', raw, position)
        end = position + 16 + size
        if end > len(raw):
            break
        value = raw[position + 16:end]
        if kind == 0xF19158ED:
            end_marker = depth == 0
            position = end
            break
        if kind == 0x13:
            depth += 1
        elif kind == 0x14:
            if not depth:
                raise ValueError('unmatched KCDATA container end')
            depth -= 1
        elif not depth or kind == 0x91C:
            name = decoded = None
            if kind in (0x90E, 0x90F):
                name = 'boot_args' if kind == 0x90E else 'osversion'
                decoded = value.split(b'\0', 1)[0].decode('utf-8')
            elif kind == 0x910 and size >= 4:
                name, decoded = 'kernel_page_size', struct.unpack_from('<I', value)[0]
            elif kind == 0x91C and size >= 24:
                name, decoded = 'kernelcache_load_info', {
                    'imageLoadAddress': hex(struct.unpack_from('<Q', value)[0]),
                    'imageUUID': str(uuid.UUID(bytes=value[8:24]))}
            elif kind in (2, 3) and size >= (36 if kind == 2 else 40):
                descriptor = value[:32].split(b'\0', 1)[0].decode('ascii', errors='replace')
                if descriptor in ('max_mem', 'mem_size', 'sane_size', 'physMemSize', 'memory_size'):
                    name = descriptor
                    decoded = struct.unpack_from('<I' if kind == 2 else '<Q', value, 32)[0]
            if name:
                if name in fields:
                    raise ValueError('duplicate root scalar: ' + name)
                fields[name] = {'value': decoded, 'item_offset': position,
                                'type': hex(kind), 'container_depth': depth, 'data_hex': value.hex()}
        count += 1
        position = end
    return {'source_bytes': len(raw), 'parsed_bytes': position, 'items': count,
            'complete_buffer': end_marker, 'container_depth': depth, 'fields': fields}


async def collect(output, stackshot_only=False):
    from pymobiledevice3 import usbmux
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.remote.rsd_tunnel import PreferredRsdTunnel
    from pymobiledevice3.services.dvt.instruments.dvt_provider import DvtProvider
    from pymobiledevice3.services.dvt.instruments.device_info import DeviceInfo
    from pymobiledevice3.services.dvt.instruments.sysmontap import Sysmontap
    from pymobiledevice3.services.dvt.instruments.core_profile_session_tap import (
        CoreProfileSessionTap, STACKSHOT_HEADER, RAW_VERSION2_BYTES, parse_kcdata)

    devices = [d for d in await asyncio.wait_for(usbmux.list_devices(), 10) if d.connection_type == 'USB']
    if len(devices) != 1:
        raise RuntimeError('require exactly one USB device')
    client = await asyncio.wait_for(create_using_usbmux(
        serial=devices[0].serial, connection_type='USB', autopair=False), 15)
    try:
        identity = {k: client.all_values.get(k) for k in IDENTITY_KEYS}
        if (identity['ProductType'], identity['ProductVersion']) != ('iPad16,3', '17.6.1'):
            raise RuntimeError('unexpected target identity')
        mode = await client.get_value(domain='com.apple.security.mac.amfi', key='DeveloperModeStatus')
        if not client.paired or mode is not True:
            raise RuntimeError('existing pairing and enabled Developer Mode required')
    finally:
        await client.close()
    output.mkdir(parents=True, exist_ok=False)
    result = {'captured_utc': datetime.now(timezone.utc).isoformat(), 'identity': identity,
              'source': 'paired USB userspace RSD / DVT; temporary system telemetry session',
              'stages': {}}
    def checkpoint(stage, value):
        result['stages'][stage] = value
        (output / 'dvt.json').write_text(json.dumps(result, indent=2, default=encode) + '\n', encoding='utf-8')
        print(json.dumps({'stage': stage, 'result': value}, default=encode), flush=True)
    async with PreferredRsdTunnel(serial=devices[0].serial, autopair=False) as rsd:
        async with DvtProvider(rsd) as dvt:
            attributes = []
            process_attributes = []
            async with DeviceInfo(dvt) as info:
                operations = () if stackshot_only else (
                    ('hardware', info.hardware_information), ('system_attributes', info.sysmon_system_attributes))
                for name, operation in operations:
                    try:
                        value = await asyncio.wait_for(operation(), 12)
                        if name == 'system_attributes':
                            attributes = [v for v in value if any(s in v.lower() for s in ('mem', 'page', 'vm'))]
                            value = attributes
                        checkpoint(name, value)
                    except Exception as error:
                        checkpoint(name, {'error_type': type(error).__name__})
                if not stackshot_only:
                    supported = await asyncio.wait_for(info.sysmon_process_attributes(), 12)
                    if 'pid' not in supported:
                        raise RuntimeError('server does not advertise the pid sampling attribute')
                    process_attributes = ['pid']
            if attributes:
                try:
                    async with Sysmontap(dvt, process_attributes, attributes, interval_ms=500) as monitor:
                        async def first_system():
                            for _ in range(32):
                                sample = await monitor.channel.receive_plist()
                                rows = sample if isinstance(sample, list) else [sample]
                                retained = []
                                for row in rows:
                                    if not isinstance(row, dict) or 'System' not in row:
                                        continue
                                    values = row['System']
                                    if len(values) != len(attributes):
                                        raise ValueError('system attribute/sample length mismatch')
                                    retained.append({'System': dict(zip(attributes, values)),
                                                     'CPUCount': row.get('CPUCount')})
                                if retained:
                                    return retained
                            raise RuntimeError('system telemetry ended without a system sample')
                        checkpoint('memory_sample', await asyncio.wait_for(first_system(), 12))
                except Exception as error:
                    checkpoint('memory_sample', {'error_type': type(error).__name__})
            try:
                async with CoreProfileSessionTap(dvt, {}, sample_callstacks=False) as tap:
                    async def stackshot():
                        for _ in range(16):
                            raw = await tap._next_message()
                            tap._raise_if_tap_start_failed(raw)
                            if raw.startswith(RAW_VERSION2_BYTES):
                                raise RuntimeError('device returned a raw kdebug buffer')
                            if not raw.startswith(STACKSHOT_HEADER):
                                continue
                            if len(raw) > 32 * 1024 * 1024:
                                raise RuntimeError('stackshot exceeds input cap')
                            decoded = kcdata_system_fields(raw)
                            scalar_names = {'STACKSHOT_KCTYPE_BOOTARGS': 'boot_args',
                                            'STACKSHOT_KCTYPE_OSVERSION': 'osversion',
                                            'STACKSHOT_KCTYPE_KERN_PAGE_SIZE': 'kernel_page_size'}
                            compared = []
                            for item in parse_kcdata(raw):
                                key = scalar_names.get(item['type'])
                                if key:
                                    if item['data']['obj'] != decoded['fields'][key]['value']:
                                        raise ValueError('independent scalar decoder mismatch: ' + key)
                                    compared.append(key)
                            decoded['independent_scalar_decoder_matches'] = compared
                            return decoded
                        raise RuntimeError('no stackshot in the bounded message sequence')
                    checkpoint('stackshot', await asyncio.wait_for(stackshot(), 15))
            except Exception as error:
                checkpoint('stackshot', {'error_type': type(error).__name__})
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--stackshot-only', action='store_true')
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)
    asyncio.run(asyncio.wait_for(collect(args.output, args.stackshot_only), 75))
