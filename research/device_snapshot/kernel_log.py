"""One bounded PID0 historical os_trace sample, retaining source-whitelisted fields.

Nonmatching messages, filenames, image names, labels and process information
are never persisted. No log archive or raw stream is created.
"""
from __future__ import annotations

import argparse
import asyncio
from collections import Counter
from datetime import datetime,timezone
import json
import logging
from pathlib import Path
import re
import time
from types import SimpleNamespace
import uuid

SOURCE='sources/xnu-xnu-10063.141.1/'
IDENTITY_KEYS=('ProductType','ProductVersion','BuildVersion','HardwareModel','HardwarePlatform','CPUArchitecture','DeviceClass')
MAX_RECORDS,MAX_SAVED,MAX_SECONDS=5000,128,30.0
# Formats are exact public-source strings. Their numbers remain in the stated
# units/roles: page counts and I/O diagnostics do not become installed RAM.
RULES=(
    ('vm_page_bootstrap',r'vm_page_bootstrap: (?P<free_pages>\d{1,20}) free pages, (?P<wired_pages>\d{1,20}) wired pages, '
     r'\(up to (?P<delayed_pages>\d{1,20}) of which are delayed free\)',
     'osfmk/vm/vm_resident.c','vm_page_bootstrap: %d free pages, %d wired pages, (up to %d of which are delayed free)',
     'bootstrap accounting page counts, not installed RAM'),
    ('vm_free_delayed_pages',r'vm_free_delayed_pages: initialized (?P<free_pages>\d{1,20}) free pages',
     'osfmk/vm/vm_resident.c','vm_free_delayed_pages: initialized %d free pages',
     'released delayed page count'),
    ('pmap_delayed_boundary',r'pmap_startup\(\) delaying init/free of page nums > (?P<page_number>0x[0-9a-fA-F]{1,16})',
     'osfmk/vm/vm_resident.c','pmap_startup() delaying init/free of page nums > 0x%x',
     'delayed-initialization page-number threshold, not RAM end'),
    ('pmap_delayed_count',r'pmap_startup\(\) delayed init/release of (?P<pages>\d{1,20}) pages',
     'osfmk/vm/vm_resident.c','pmap_startup() delayed init/release of %d pages',
     'delayed-initialization page count'),
    ('pmap_io_overlap',r'pmap_compute_io_rgns: (?P<index>\d{1,10}) addr (?P<io_address>0x[0-9a-fA-F]{1,16}) '
     r'length (?P<io_length>0x[0-9a-fA-F]{1,16}) overlaps physical memory',
     'osfmk/arm/pmap/pmap_data.c','%s: %u addr 0x%llx length 0x%llx overlaps physical memory',
     'invalid I/O range diagnostic, not a reported RAM interval'),
    ('memory_id',r'Memory ID: (?P<memory_id>0x[0-9a-fA-F]{1,8})',
     'osfmk/arm/model_dep.c','Memory ID: 0x%x',
     'platform memory identifier, not a byte count'),
)
COMPILED=[(name,re.compile('^'+pattern+'$'),path,anchor,role)
          for name,pattern,path,anchor,role in RULES]
BOOT_ARGS=re.compile(r'^Boot args:[ \t]*(.*)$')
BOOT_NUMBER=re.compile(r'(?<!\S)(maxmem|zsize)=(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})(?!\S)')


def source_whitelist(artifact_root):
    root=Path(artifact_root)
    result=[]
    def anchor(path,text,field,role):
        lines=(root/SOURCE/path).read_text(encoding='utf-8').splitlines()
        matches=[n for n,line in enumerate(lines,1)if text in line]
        if len(matches)!=1:raise ValueError('source whitelist anchor differs: '+field)
        result.append(dict(field=field,path=SOURCE+path,line=matches[0],format=text,role=role))
    for name,_,path,text,role in RULES:anchor(path,text,name,role)
    anchor('osfmk/arm/model_dep.c','Boot args: %s','boot_args',
           'only empty input or numeric maxmem/zsize tokens retained; other command-line contents discarded')
    anchor('osfmk/arm/arm_init.c','PE_parse_boot_argn("maxmem",','maxmem',
           'numeric memory-limit option, MiB by source multiplication; not installed RAM')
    anchor('osfmk/kern/zalloc.c','PE_parse_boot_argn("zsize",','zsize',
           'numeric zone-size option, MiB; not installed RAM')
    return result


def metadata(entry):
    raw_uuid=getattr(entry,'image_uuid',None)
    try:sender=str(uuid.UUID(str(raw_uuid))).upper()if raw_uuid is not None else None
    except (ValueError,AttributeError):sender=None
    offset=getattr(entry,'image_offset',None)
    if type(offset)is not int or not 0<=offset<1<<64:offset=None
    ticks=getattr(entry,'mach_timestamp',None)
    if type(ticks)is not int or not 0<=ticks<1<<64:ticks=None
    stamp=getattr(entry,'timestamp',None)
    return dict(timestamp=stamp.isoformat()if isinstance(stamp,datetime)else None,
        timestamp_role='package-decoded host-local calendar timestamp',
        mach_timestamp=ticks,image_UUID=sender,image_offset=None if offset is None else hex(offset))


def extract(entry):
    """Return numerical/fixed-format snippets only; never return arbitrary text."""
    if getattr(entry,'pid',None)!=0:return []
    message=getattr(entry,'message',None)
    if not isinstance(message,str)or len(message)>65536:return []
    rows=[]
    for line in message.splitlines():
        line=line.strip()
        if len(line)>1024:continue
        for name,pattern,path,anchor,role in COMPILED:
            match=pattern.fullmatch(line)
            if not match:continue
            values={}
            for key,raw in match.groupdict().items():
                value=int(raw,16 if raw.lower().startswith('0x')else 10)
                if not 0<=value<1<<64:break
                values[key]=dict(value=value,raw=raw)
            else:
                rows.append(dict(field=name,values=values,snippet=line[:240],role=role,
                                 source=SOURCE+path,**metadata(entry)))
            break
        boot=BOOT_ARGS.fullmatch(line)
        if boot:
            if not boot[1]:
                rows.append(dict(field='boot_args_empty',values=dict(empty=True),snippet='Boot args:',
                                 source=SOURCE+'osfmk/arm/model_dep.c',**metadata(entry)))
            else:
                for match in BOOT_NUMBER.finditer(boot[1]):
                    name,raw=match.groups();value=int(raw,16 if raw.lower().startswith('0x')else 10)
                    if value>=1<<64:continue
                    rows.append(dict(field='boot_arg_'+name,values=dict(value=value,raw=raw,unit='MiB'),
                        snippet=name+'='+raw,role='explicit option; not installed RAM',
                        source=SOURCE+('osfmk/arm/arm_init.c'if name=='maxmem'else'osfmk/kern/zalloc.c'),
                        **metadata(entry)))
        if len(rows)>=MAX_SAVED:return rows[:MAX_SAVED]
    return rows


async def bounded_receive(stream,seconds,record_limit=MAX_RECORDS,save_limit=MAX_SAVED):
    if not 0<seconds<=MAX_SECONDS or not 0<record_limit<=MAX_RECORDS or not 0<save_limit<=MAX_SAVED:
        raise ValueError('bounded sample limits required')
    started=time.monotonic();deadline=started+seconds
    stats=dict(received_records=0,kernel_records=0,rejected_non_kernel=0,matched_records=0,
               saved_fragments=0,stop_reason='record_limit')
    rows=[];counts=Counter()
    while stats['received_records']<record_limit:
        remaining=deadline-time.monotonic()
        if remaining<=0:stats['stop_reason']='time_limit';break
        try:entry=await asyncio.wait_for(anext(stream),remaining)
        except TimeoutError:stats['stop_reason']='time_limit';break
        except StopAsyncIteration:stats['stop_reason']='stream_ended';break
        except Exception as error:
            stats.update(stop_reason='service_error',error_type=type(error).__name__)
            break
        stats['received_records']+=1
        if getattr(entry,'pid',None)!=0:
            stats['rejected_non_kernel']+=1;continue
        stats['kernel_records']+=1
        selected=extract(entry)
        if selected:stats['matched_records']+=1
        for row in selected[:save_limit-len(rows)]:
            rows.append(row);counts[row['field']]+=1
        if len(rows)>=save_limit:stats['stop_reason']='save_limit';break
    stats.update(saved_fragments=len(rows),field_counts=dict(counts),
                 receive_seconds=round(time.monotonic()-started,3))
    return rows,stats


def self_test(artifact_root,output):
    whitelist=source_whitelist(artifact_root)
    base=dict(pid=0,image_uuid=uuid.UUID('54435f5f-1fb9-373a-9fef-d4640a2c54fb'),
              image_offset=0x1234,mach_timestamp=123,timestamp=datetime(2026,12,10,1,2,3))
    def entry(message,**kw):return SimpleNamespace(**dict(base,message=message,**kw))
    tests=0
    def expect(condition):
        nonlocal tests
        assert condition;tests+=1
    rows=extract(entry('vm_page_bootstrap: 123 free pages, 456 wired pages, (up to 7 of which are delayed free)'))
    expect(rows[0]['values']['free_pages']['value']==123)
    expect(rows[0]['image_UUID']=='54435F5F-1FB9-373A-9FEF-D4640A2C54FB')
    expect(extract(SimpleNamespace(pid=22,message='Memory ID: 0x1'))==[])
    expect(extract(entry('user=/private/example token=SYNTHETIC_PRIVATE'))==[])
    expect(extract(entry('vm_page_bootstrap: 123 free pages, 456 wired pages, (up to 7 of which are delayed free) SYNTHETIC_PRIVATE'))==[])
    rows=extract(entry('Boot args: secret=SYNTHETIC_PRIVATE maxmem=8192 zsize=0x400'))
    expect([r['field']for r in rows]==['boot_arg_maxmem','boot_arg_zsize'])
    expect('SYNTHETIC_PRIVATE'not in json.dumps(rows))
    expect(extract(entry('Boot args:'))[0]['values']==dict(empty=True))
    expect(extract(entry('Boot args: maxmem=18446744073709551616'))==[])
    expect(extract(entry('gPhysBase=0x800000000 mem_size=0x200000000'))==[])
    expect(extract(entry('pmap_compute_io_rgns: 2 addr 0x120 length 0x40 overlaps physical memory'))[0]['values']['io_address']['value']==0x120)
    async def limits():
        async def values():
            for n in range(10):yield entry('Memory ID: 0x1')
        rows,stats=await bounded_receive(values(),1,record_limit=3)
        expect(stats['received_records']==3 and stats['stop_reason']=='record_limit')
        rows,stats=await bounded_receive(values(),1,save_limit=2)
        expect(len(rows)==2 and stats['received_records']==2 and stats['stop_reason']=='save_limit')
        async def empty():
            await asyncio.sleep(1)
            yield entry('Memory ID: 0x1')
        rows,stats=await bounded_receive(empty(),0.01)
        expect(not rows and stats['stop_reason']=='time_limit')
    asyncio.run(limits())
    output.mkdir(parents=True,exist_ok=True)
    result=dict(status='PASS',synthetic_checks=tests,device_queries=0,source_whitelist=whitelist)
    (output/'self-test.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(dict(status='PASS',synthetic_checks=tests,device_queries=0)))


async def collect(artifact_root,output,seconds=25.0):
    from pymobiledevice3 import usbmux
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.services.os_trace import OsTraceService,OsActivityStreamFlag
    if not 0<seconds<=MAX_SECONDS:raise ValueError('receive duration must be at most30 seconds')
    whitelist=source_whitelist(artifact_root)
    output.mkdir(parents=True,exist_ok=True)
    destination=output/'capture.json'
    if destination.exists():raise FileExistsError('one capture already retained')
    flags=int(OsActivityStreamFlag.PAYLOAD|OsActivityStreamFlag.HISTORICAL|
              OsActivityStreamFlag.NO_SENSITIVE|OsActivityStreamFlag.INFO)
    assert flags==0x18c
    result=dict(status='CAPTURE_NOT_STARTED',captured_utc=datetime.now(timezone.utc).isoformat(),
        source='paired USB lockdown os_trace_relay StartActivity',identity=None,
        request=dict(pid=0,stream_flags=hex(flags),flags=['PAYLOAD','HISTORICAL','NO_SENSITIVE','INFO']),
        bounds=dict(seconds=seconds,max_records=MAX_RECORDS,max_saved_fragments=MAX_SAVED),
        stream_requests=0,records=[],stats={},source_whitelist=whitelist,
        history_scope='HISTORICAL requests available history; boot coverage is not guaranteed',
        physical_memory_inputs_produced=False)
    # Persist an attempt marker before starting I/O; an interrupted sample is
    # not silently retried through a second historical stream.
    destination.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    client=trace=stream=None
    try:
        devices=[d for d in await asyncio.wait_for(usbmux.list_devices(),10)if d.connection_type=='USB']
        if len(devices)!=1:raise RuntimeError('require exactly one USB device')
        client=await asyncio.wait_for(create_using_usbmux(serial=devices[0].serial,
            connection_type='USB',autopair=False),15)
        identity={k:client.all_values.get(k)for k in IDENTITY_KEYS}
        expected=('iPad16,3','17.6.1','21G93','J717AP','t8132')
        if tuple(identity[k]for k in IDENTITY_KEYS[:5])!=expected:
            raise RuntimeError('unexpected target identity')
        if not client.paired:raise RuntimeError('existing pairing required')
        result['identity']=identity
        trace=OsTraceService(client)
        stream=trace.syslog(pid=0,stream_flags=flags)
        result['stream_requests']=1
        rows,stats=await bounded_receive(stream,seconds)
        result.update(records=rows,stats=stats,status='MATCHED_WHITELIST_FIELDS'if rows else'NO_NEW_BOOT_INPUT')
    except Exception as error:
        # Service exception messages may contain paths or device identifiers.
        result.update(status='CAPTURE_UNAVAILABLE',error_type=type(error).__name__)
    finally:
        for resource,method in ((stream,'aclose'),(trace,'close'),(client,'close')):
            if resource is not None:
                try:await asyncio.wait_for(getattr(resource,method)(),2)
                except Exception:pass
        result['finished_utc']=datetime.now(timezone.utc).isoformat()
        destination.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:result[k]for k in ('status','stream_requests','stats','physical_memory_inputs_produced')}))
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--artifact-root',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--seconds',type=float,default=25.0)
    p.add_argument('--self-test',action='store_true')
    args=p.parse_args();logging.disable(logging.CRITICAL)
    if args.self_test:self_test(args.artifact_root,args.output)
    else:asyncio.run(collect(args.artifact_root,args.output,args.seconds))
