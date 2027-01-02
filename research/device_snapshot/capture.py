"""Read paired USB device evidence without changing its configuration.

Persist only selected hardware properties and kernel/memory report fields.
Pair records, device identifiers and complete crash reports stay out of output.
"""
import argparse
import asyncio
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import re


IDENTITY_KEYS = ('ProductType', 'ProductVersion', 'BuildVersion', 'HardwareModel',
                 'HardwarePlatform', 'CPUArchitecture', 'DeviceClass')
PROPERTY_KEYS = {
    'CFBundleIdentifier', 'CFBundleIdentifierKernel', 'IOClass', 'IOProviderClass',
    'IONameMatch', 'IONameMatched', 'IOPersonalityPublisher', 'IOMatchedAtBoot',
    'IOMapperID', 'IOPlatformMapperPresent', 'Platform Memory Ranges',
    'name', 'compatible', 'model', 'device_type', '#address-cells', '#size-cells',
    'iommu-present', 'ranges', 'reg', 'IODeviceMemory', 'die-count', 'soc-generation',
    'chip-revision', 'ane-type', 'ane-firmware-version', 'firmware-version',
    'dram-base', 'dram-limit', 'dramcfg-data', 'config-data', 'ptd-ranges',
    'amcc_aperture_count', 'amcc_aperture_reg_idx', 'dcs-count-per-amcc',
    'mcache-pmp', 'mcw_ap_reg_idx', 'plane-count-per-amcc', 'pmp_ptd_reg_idx',
    'pmp_ptd_update_space_offset', 'socni_aperture_count', 'socni_aperture_reg_idx',
}
QUERIES = (
    {'ioclass': 'AppleARMPE'}, {'ioclass': 'IOPlatformExpertDevice'},
    {'ioclass': 'IOMapper'}, {'name': 'arm-io'}, {'name': 'memory-map'},
    {'name': 'chosen'}, {'name': 'memory'}, {'name': 'mcc'}, {'name': 'ane'},
)
MAX_REPORT = 4 * 1024 * 1024
KERNEL_LINE = re.compile(
    r'^(?:Debugger message:|Memory ID:|OS release type:|OS version:|Kernel version:|'
    r'Kernel UUID:|KernelCache UUID:|Fileset Kernelcache UUID:|KernelCache slide:|KernelCache base:|Kernel slide:|'
    r'Kernel text base:|iBoot version:|SPTM|TXM|Secure kernel|Boot args:|Boot arguments:|'
    r'Zone info:|\s*Zone map:|\s*\.\s*(?:map|VM|RO|GEN\d*|DATA)\s*:|\s*Metadata:|\s*Bitmaps:|\s*Extra:)')


def encode(value):
    if isinstance(value, bytes):
        return {'data_hex': value.hex(), 'bytes': len(value)}
    raise TypeError(type(value).__name__)


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, default=encode) + '\n', encoding='utf-8')


def json_documents(data):
    text = data.decode('utf-8-sig')
    decoder = json.JSONDecoder()
    documents, position = [], 0
    while position < len(text):
        while position < len(text) and text[position].isspace():
            position += 1
        if position == len(text):
            break
        obj, position = decoder.raw_decode(text, position)
        documents.append(obj)
    return documents


def report_fields(data, filename):
    result = {'source_file': filename, 'source_bytes': len(data), 'kernel_lines': [], 'memory': {}}
    for obj in json_documents(data):
        if not isinstance(obj, dict):
            continue
        for key in ('kernel', 'os_version', 'osVersion', 'build', 'product', 'pageSize',
                    'memoryStatus', 'memoryPressure', 'memoryCapacity', 'physicalMemory'):
            if key in obj:
                result['memory'][key] = obj[key]
        panic = obj.get('panicString', '')
        result['kernel_lines'].extend(line for line in panic.splitlines() if KERNEL_LINE.match(line))
    return result


async def collect(output):
    from pymobiledevice3 import usbmux
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.services.diagnostics import DiagnosticsService
    from pymobiledevice3.services.crash_reports import CrashReportsManager

    devices = [d for d in await asyncio.wait_for(usbmux.list_devices(), 15) if d.connection_type == 'USB']
    if len(devices) != 1:
        raise RuntimeError('require exactly one USB device')
    client = await asyncio.wait_for(create_using_usbmux(
        serial=devices[0].serial, connection_type='USB', autopair=False), 20)
    try:
        identity = {k: client.all_values.get(k) for k in IDENTITY_KEYS}
        if (identity['ProductType'], identity['HardwarePlatform'], identity['ProductVersion']) != (
                'iPad16,3', 't8132', '17.6.1'):
            raise RuntimeError('unexpected target identity')
        if not client.paired:
            raise RuntimeError('existing pairing required')
        output.mkdir(parents=True, exist_ok=False)
        save(output / 'identity.json', identity)
        print(json.dumps({'identity': identity}), flush=True)
        queries = []
        async with DiagnosticsService(client) as diagnostics:
            for query in QUERIES:
                row = {'query': query}
                try:
                    value = await asyncio.wait_for(diagnostics.ioregistry(**query), 20)
                    row['available'] = value is not None
                    row['properties'] = {k: v for k, v in value.items() if k in PROPERTY_KEYS} if isinstance(value, dict) else {}
                    row['property_names'] = sorted(k for k in (value or {}) if k in PROPERTY_KEYS)
                except Exception as error:
                    row['error_type'] = type(error).__name__
                queries.append(row)
                save(output / 'ioregistry.json', queries)
                print(json.dumps({'query': query, 'available': row.get('available'),
                                  'property_names': row.get('property_names'),
                                  'error_type': row.get('error_type')}), flush=True)
            tree = await asyncio.wait_for(diagnostics.ioregistry(plane='IODeviceTree'), 25)
            topology = []
            def visit(node, parent=''):
                if not isinstance(node, dict):
                    return
                path = parent + '/' + str(node.get('name', '?'))
                topology.append({'path': path, 'className': node.get('className'),
                                 'property_names': sorted(k for k in node if k in PROPERTY_KEYS)})
                for child in node.get('children', []):
                    visit(child, path)
            visit(tree)
            save(output / 'device-tree-topology.json', topology)
        manager = CrashReportsManager(client)
        reports, listings = [], {}
        try:
            names = await asyncio.wait_for(manager.ls('/', depth=1), 25)
            wanted = sorted(n for n in names if n.rsplit('/', 1)[-1].startswith('panic-full-'))[-4:]
            wanted += sorted(n for n in names if n.rsplit('/', 1)[-1].startswith('JetsamEvent-'))[-2:]
            listings['root_candidates'] = sorted(n for n in names if 'sysdiagnose' in n.lower() or 'diagnosticlogs' in n.lower())
            for path in ('/DiagnosticLogs', '/DiagnosticLogs/sysdiagnose'):
                try:
                    listings[path] = await asyncio.wait_for(manager.ls(path, depth=1), 20)
                except Exception as error:
                    listings[path] = {'error_type': type(error).__name__}
            save(output / 'sysdiagnose-candidates.json', listings)
            for filename in wanted:
                row = {'source_file': filename}
                try:
                    info = await asyncio.wait_for(manager.afc.stat(filename), 15)
                    size = int(info['st_size'])
                    if size > MAX_REPORT:
                        row.update(source_bytes=size, admission='report exceeds read cap')
                    else:
                        data = await asyncio.wait_for(manager.afc.get_file_contents(filename), 25)
                        row = report_fields(data, filename)
                except Exception as error:
                    row['error_type'] = type(error).__name__
                reports.append(row)
                save(output / 'kernel-memory-reports.json', reports)
                print(json.dumps({'report': filename, 'bytes': row.get('source_bytes'),
                                  'kernel_lines': len(row.get('kernel_lines', [])),
                                  'memory_keys': list(row.get('memory', {})),
                                  'error_type': row.get('error_type')}), flush=True)
        finally:
            await manager.aclose()
        receipt = {'captured_utc': datetime.now(timezone.utc).isoformat(), 'identity': identity,
                   'source': 'paired USB lockdown + diagnostics_relay + crashreportcopymobile',
                   'queries': len(queries), 'reports': len(reports),
                   'retained': 'selected hardware and kernel/memory fields; full raw reports not persisted',
                   'native_bootargs_available': False}
        save(output / 'capture.json', receipt)
        print(json.dumps(receipt), flush=True)
    finally:
        await client.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)
    asyncio.run(collect(args.output))
