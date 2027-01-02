"""One new same-domain startup-precondition case, original ISA/readable C.

Reuses the accepted metadata/VM producers. Neither branch seeds a flag,
descriptor, kind or ownership response; missing TXM-rx is a real stop.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.apfs_pageout import page_ownership as target
from research.sptm_startup_memory.boot_layout_check import phase

B=target.B
U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
class Memory(C.Structure):_fields_=[('context',C.c_void_p),('read',Read)]
class Result(C.Structure):
    _fields_=[(name,U)for name in('stop_pc','format','detail','name','flags','matches',
        'physical','pages','old_kind','new_kind')]


def value(data,off,n=8):return int.from_bytes(data[off:off+n],'little')
def string(data,pointer):return data[pointer-B:pointer-B+128].split(b'\0')[0].decode()


def readable(lib,before,entry,first):
    errors=[]
    @Read
    def read(ctx,address,out,n):
        if not B<=address<=B+len(before)-n:
            errors.append((hex(address),n));return -1
        C.memmove(out,before[address-B:address-B+n],n);return 0
    memory=Memory(None,read);result=Result()
    if entry==target.HANDOFF:
        rc=lib.page_ownership_handoff_precondition(C.byref(memory),B,first,C.byref(result))
    elif entry==target.TXM_HANDSHAKE:
        rc=lib.page_ownership_txm_handshake(C.byref(memory),B,C.byref(result))
    else:rc=lib.page_ownership_txm_descriptor_source(C.byref(memory),B,C.byref(result))
    assert rc==1 and not errors
    return {name:getattr(result,name)for name,_ in result._fields_}


def run(a):
    out=a.run_root;out.mkdir(parents=True,exist_ok=True)
    (out/'experiment.json').write_text(json.dumps(dict(
        hypothesis='actual75cc8 AVAILABLE0->11 handoff needs the actual76300 TXM-rx33->5/bit14 producer on this same RAM',
        expected='flags17b blocks75cc8;76300 finds no TXM-rx descriptor; actual73e18 publisher prefix requires missing chosen/memory-map/TXM-rx before its kind33 stores',
        reject='any host flag/kind/descriptor write, lookup incorrectly succeeds, target/C disagreement'),indent=2)+'\n')
    so=out/'page_ownership.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(so),str(Path(__file__).with_name('page_ownership_readable.c'))],check=True)
    lib=C.CDLL(str(so));base_args=[C.POINTER(Memory),U]
    lib.page_ownership_handoff_precondition.argtypes=base_args+[U,C.POINTER(Result)]
    lib.page_ownership_txm_handshake.argtypes=base_args+[C.POINTER(Result)]
    lib.page_ownership_txm_descriptor_source.argtypes=base_args+[C.POINTER(Result)]
    vm=json.loads(a.vm_checkpoint.read_text())
    pending=dict(checkpoint=str(a.vm_checkpoint),panic_pc=vm['frame']['pc'],
        physical='0x8001b4000',kind=0,last_mapping_status=4,
        paused_wakeup_frame=vm['paused_wakeup_frame'],retained_page_wait_frame=vm['retained_page_wait_frame'],
        normal_memory_ordering=vm['normal_memory_ordering'])
    if a.reuse_branches:
        prior=json.loads((out/'checks.json').read_text())
        assert prior['result']=='PASS' and prior['new_branches']==2
        reports=prior['phases'];summaries=prior['summaries']
        for row in reports:row['accepted_comparison_reused']=True
        bindings=json.loads((out/'source-receipt.json').read_text())['executed_words']
    else:reports=[];bindings={};summaries=[]
    sys.path.insert(0,str(ROOT/'research/txm_sptm_panic'))
    from panic_target import images,image_read
    sources=images(a.artifact_root)
    branches=(
        ('handoff-requires-real-txm-handshake',target.HANDOFF,B+0x94a44),
        ('actual-txm-handshake-missing-loader-descriptor',target.TXM_HANDSHAKE,B+0x94a84),
        ('actual-txm-descriptor-producer-loader-boundary',target.TXM_DESCRIPTOR_SOURCE,B+0x94a44))
    for name,entry,boundary in branches[2:] if a.reuse_branches else branches:
        p,arch,kb,ka,saved=target.restore(a.artifact_root,a.checkpoint)
        before=bytes(p.backing.data);flags=value(before,0xa53f8)
        first=value(before,0xa51a8)
        assert flags==0x17b and first==0x800180000
        if entry==target.HANDOFF:target.enter_handoff(p,arch)
        elif entry==target.TXM_HANDSHAKE:target.enter_txm_handshake(p)
        else:target.enter_txm_descriptor_source(p)
        report,initial_ram,initial=phase(p,arch,kb,ka,boundary,name,out)
        assert initial_ram==before
        model=readable(lib,before,entry,first)
        assert p.state['pc']==model['stop_pc'] and p.state['x'][0]==model['format']
        if entry==target.TXM_HANDSHAKE:
            assert model['matches']==0 and model['name']==B+0x6971
            assert model['old_kind']==33 and model['new_kind']==5
            assert value(p.backing.data,p.state['sp']-B)==model['detail']
            assert value(p.backing.data,p.state['sp']-B+8)==model['name']
        elif entry==target.TXM_DESCRIPTOR_SOURCE:
            assert model['matches']==0 and model['new_kind']==33
            assert value(p.backing.data,p.state['sp']-B+8)==model['detail']
            assert value(p.backing.data,p.state['sp']-B+16)==model['name']
        # Readable C has no persistent stores on either failing precondition.
        # The target may save its actual nested PAC frames below entry SP.
        effects=json.loads((out/(name+'-raw-effects.json')).read_text())
        changes=[i for i,(x,y)in enumerate(zip(before,p.backing.data))if x!=y]
        stack_low=initial['sp']-0x1000
        assert all(stack_low<=B+i<initial['sp']for i in changes),'C persistent RAM'
        writes=[row for row in effects if row[0]=='w']
        assert all(stack_low<=row[2] and row[2]+len(bytes.fromhex(row[3]))<=initial['sp']for row in writes)
        for pc in report['unique_pcs']:
            pc=int(pc,16);word,text=arch.code_words[pc-B]
            assert image_read(sources,pc,4)==word.to_bytes(4,'little'),hex(pc)
            bindings[hex(pc)]=[hex(word),text]
        assert value(p.backing.data,0xa53f8)==flags
        dense=value(before,0x594e0);row=dense+109*16
        assert p.backing.data[row-B:row-B+16]==bytes(16)
        assert p.backing.data[dense-B:dense-B+256*16]==before[dense-B:dense-B+256*16]
        dest=out/name;dest.mkdir(exist_ok=True)
        (dest/'continued.ram.bin').write_bytes(p.backing.data)
        continuation=target.checkpoint(p,arch,saved)
        continuation.update(source_checkpoint=str(a.checkpoint),pending_vm=pending,
            local_call_abi=dict(entry=hex(entry),first_available=hex(first)if entry==target.HANDOFF else None),
            blocked_before_metadata_writer=True,diagnostic={k:hex(v)for k,v in model.items()},
            remaining='actual TXM-rx loader descriptor and its kind33 producer must precede76300/bit14; then execute complete75cc8 handoff')
        (dest/'continued.json').write_text(json.dumps(continuation,indent=2)+'\n')
        report['readable_c']=dict(result='PASS',persistent_ram_equal=True,
            stop_pc=hex(model['stop_pc']),format=hex(model['format']),format_text=string(before,model['format']),
            name=string(before,model['name'])if model['name']else None,flags=hex(flags),matches=model['matches'])
        reports.append(report)
        summaries.append(dict(name=name,checkpoint=str(dest/'continued.json'),stop=hex(boundary),
            format=report['readable_c']['format_text'],descriptor=report['readable_c']['name']))
    # Name the real future writer using original target words, without
    # executing a suffix past the enclosing function's unmet boot protocol.
    WORDS=arch.code_words
    writer={}
    for pc in (0x75d34,0x75d38,0x75d40,0x75d44,0x75d48,0x88564,0x88568,
               0x8856c,0x88570,0x88590,0x87c50,0x87c54,0x87c58,0x87c60,0x7633c,
               0x73e18,0x73e28,0x73e60,0x73e74,0x73e7c,0x73e80,0x73e84,0x73e8c):
        word,text=WORDS[pc];assert image_read(sources,B+pc,4)==word.to_bytes(4,'little')
        writer[hex(B+pc)]=[hex(word),text]
    (out/'source-receipt.json').write_text(json.dumps(dict(executed_words=bindings,
        identified_future_writer_words=writer),indent=2)+'\n')
    result=dict(result='PASS',new_cases=1,new_branches=3,phases=reports,
        source_checkpoint=str(a.checkpoint),vm_checkpoint=str(a.vm_checkpoint),
        unchanged=dict(flags='0x17b',page='0x8001b4000',metadata_row='0xfffffff0271806d0',
            kind=0,inflight=0,last_mapping_status=4),
        available_writer='75d38 produces AVAILABLE/old0/new11 ->884c8 ->87b68 ->87c60',
        missing_producer='73e18->72858 reads required chosen/memory-map/TXM-rx; missing loader property prevents73e60/74/7c kind33 descriptor producer,76300 retype and7633c bit14 release',
        local_call_abi=True,new_ram_inputs=[],old_checks_reexecuted=False,summaries=summaries)
    (out/'checks.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:result[k]for k in('result','new_cases','new_branches','summaries')},indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-shared-export/20261210T091840.862618Z/continued.json')
    parser.add_argument('--vm-checkpoint',type=Path,default=ROOT/'runs/apfs-same-domain-page/same-domain-page-ownership-state.json')
    parser.add_argument('--run-root',type=Path,default=ROOT/'runs/apfs-page-ownership')
    parser.add_argument('--reuse-branches',action='store_true',help='retain the two accepted boot/handshake comparisons; run only the new loader-producer branch')
    a=parser.parse_args()
    try:run(a)
    except BaseException:
        a.run_root.mkdir(parents=True,exist_ok=True)
        (a.run_root/'failure.txt').write_text(traceback.format_exc());raise
