"""Join the saved j717ap caller's published Args to nonempty TXM records."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import tempfile

import cold_check as cold
from cold_check import PAGE, handoff, LoaderBacking, log, load, write
from records_check import Records, late_phase, load_topology, tree_input
from boot_input_check import provider, diagnostics
from monitor_caller_check import load_caller, shared_input
from monitor_constructor_input import images
from sptm_bootargs_source import schema


def caller_phase(case,actor,reader):
    ram=late_phase(actor,case,reader)
    caller=load_caller(actor)
    assert caller['ready_for_shared_suffix'] and not caller['actual_main']
    base=case['barrier_image_base']
    start=base+0xa5018
    ram.monitor_base,ram.args_va=base,start
    args=bytearray(ram.read(start,0x188))
    for store in caller['args_writes']:
        off=int(store['offset'],16)
        value=bytes.fromhex(store['data'])
        assert start+off==int(store['address'],16) and off+len(value)<=len(args)
        args[off:off+len(value)]=value
        # Replay only this caller's own retired stores in its private
        # backing so downstream C readers can use the original VA.
        reader.write(ram.pa(start+off,len(value)),value)
    ram.args=bytes(args)
    ram.shared=shared_input(actor)
    assert ram.shared==ram.args[0xd0:0x160]
    assert struct.unpack_from('<Q',ram.args,0x60)[0]==ram.header
    ram.pool=ram.read(base+0x59200,8)
    _,ram.used=struct.unpack('<II',ram.pool)
    ram.images=images(ram,base)
    boot_pa,ram.boot_va,boot_pages=ram.images['BootArgs']
    assert boot_pages==1 and ram.boot_pa==boot_pa==ram.pa(ram.boot_va,736)
    ram.boot=ram.read(ram.boot_va,736)
    carrier=schema(2).parse(ram.boot)
    assert carrier.revision==2 and carrier.devtree==ram.tree and carrier.devtree_size==ram.length
    ram.command_bytes=len(carrier.cmdline.encode('ascii'))
    ram.serialized=tree_input(ram)
    return ram


def main():
    case=load(handoff.ROOT/'input.json.gz')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    outputs={}
    seen=set()
    with tempfile.TemporaryDirectory() as tmp:
        fn=cold.build(tmp,('records.c','model.c','boot_input.c'))
        lib=C.CDLL(str(Path(tmp)/'cold.so'))
        for actor in ('target','C'):
            with closing(LoaderBacking(case['plan'])) as reader:
                ram=caller_phase(case,actor,reader)
                slots=load_topology(actor)
                calls=[]
                row,words=cold.run(fn,case,ram,raw,parsed,entries=2049,list_count=len(slots),
                                   shared=ram.shared,records=Records(tmp,slots,locate=True),
                                   tree_bytes=ram.serialized,used_pages=ram.used,page_calls=calls,
                                   input_provider=provider(lib,ram),consumer=diagnostics(lib,ram))
                rec=row['records']
                assert len(rec['items'])==len(slots)==rec['service_gaps']
                assert rec['allocated']==(4+len(slots))*PAGE
                assert len({item['physical'] for item in rec['items']})==len(slots)
                assert all(item['service_stop']=='0x22890' for item in rec['items'])
                kinds=[0x32]*2+[0x25]*len(slots)+[0x24]*2
                assert calls==[(0x222ac,int(row['arena'],16)+i*PAGE,0,k,0) for i,k in enumerate(kinds)]
                row['page_calls']=len(calls)
                row['pool_used_before']=ram.used
                outputs[actor]=row
                seen.update(words)
                print(actor,row['retired'],rec['instructions'],len(calls),rec['row_reads'],
                      rec['allocated'],row['consumer']['command_length'],flush=True)
    assert outputs['target']==outputs['C']
    out=handoff.LIVE/'txm-caller-records'
    out.mkdir(exist_ok=True)
    write(out/'checks.json',dict(status='PASS_TXM_CALLER_RECORDS',actors=outputs,
          source=str(handoff.LIVE/'monitor-caller'),prior_publisher_rerun=False,
          scope='The SPTM descriptor is read from this actor. List placement, record addresses, '
                'command line wiring and arena remain explicit ABI inputs. Record translation reaches '
                'the next service. The post-service record stores and diagnostics are separate calls.',
          words={hex(i):log.read_va(raw,parsed,log.B+i,4).hex() for i in sorted(seen)}))
    print('PASS_TXM_CALLER_RECORDS',len(seen))


if __name__=='__main__':
    main()
