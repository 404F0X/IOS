"""Collect previously unqueried AVD/DART IORegistry properties over paired USB."""
import argparse
import asyncio
from datetime import datetime, timezone
import json
import logging
from pathlib import Path

from capture import IDENTITY_KEYS, PROPERTY_KEYS, encode, save

QUERIES = ({'name': 'avd'}, {'name': 'dart-ane'}, {'name': 'dart-avd'},
           {'ioclass': 'AppleT8110DART'}, {'ioclass': 'IODARTMapper'})
KEYS = PROPERTY_KEYS | {
    'AAPL,phandle', 'iommu-parent', 'dart-options', 'page-size', 'sid-count',
    'sid', 'exclave-sid', 'vm-base', 'vm-size', 'instance',
}


async def collect(output):
    from pymobiledevice3 import usbmux
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.services.diagnostics import DiagnosticsService

    output.mkdir(parents=True, exist_ok=False)
    result = dict(captured_utc=datetime.now(timezone.utc).isoformat(),
        source='existing paired USB diagnostics_relay, selected AVD/DART properties',
        queries=[], status='STARTED')
    save(output/'result.json', result)
    client = None
    try:
        devices = [d for d in await asyncio.wait_for(usbmux.list_devices(), 10)
                   if d.connection_type == 'USB']
        if len(devices) != 1:
            result['status'] = 'NO_UNIQUE_USB_DEVICE'
            result['USB_device_count'] = len(devices)
            return result
        client = await asyncio.wait_for(create_using_usbmux(
            serial=devices[0].serial, connection_type='USB', autopair=False), 15)
        identity = {key: client.all_values.get(key) for key in IDENTITY_KEYS}
        result['identity'] = identity
        if (identity['ProductType'], identity['HardwarePlatform'],
            identity['ProductVersion'], identity['BuildVersion']) != (
                'iPad16,3', 't8132', '17.6.1', '21G93'):
            result['status'] = 'DIFFERENT_TARGET'
            return result
        if not client.paired:
            result['status'] = 'EXISTING_PAIRING_REQUIRED'
            return result
        async with DiagnosticsService(client) as diagnostics:
            for query in QUERIES:
                row = dict(query=query)
                try:
                    value = await asyncio.wait_for(diagnostics.ioregistry(**query), 10)
                    row['available'] = value is not None
                    row['properties'] = {k: v for k, v in value.items() if k in KEYS} if isinstance(value, dict) else {}
                    row['retained_property_names'] = sorted(row['properties'])
                    row['response_type'] = type(value).__name__
                except Exception as error:
                    row['error_type'] = type(error).__name__
                result['queries'].append(row)
                save(output/'result.json', result)
                print(json.dumps(dict(query=query, available=row.get('available'),
                    keys=row.get('retained_property_names', []),
                    error=row.get('error_type'))), flush=True)
        result['status'] = 'CAPTURED'
        return result
    except Exception as error:
        result.update(status='SERVICE_UNAVAILABLE', error_type=type(error).__name__)
        return result
    finally:
        if client is not None:
            await client.close()
        save(output/'result.json', result)
        print(json.dumps({k:v for k,v in result.items() if k != 'queries'}, default=encode), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)
    asyncio.run(collect(args.output))
