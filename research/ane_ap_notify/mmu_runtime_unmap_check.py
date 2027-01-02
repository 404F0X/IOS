"""Check only stored unmap/lazy-heap stages with original words and C."""
from __future__ import annotations
import argparse,ctypes as C,inspect,json,subprocess
from pathlib import Path
import mmu_runtime_unmap as m
from mmu_runtime_tlbi_check import original as parent_original

U=C.c_uint64
FIELDS='context slot old_descriptor new_descriptor requests barriers guard_bytes heap extent_base extent_size block_start block_size missing missing_size'.split()
class Reference(C.Structure):_fields_=[(field,U)for field in FIELDS]


def original(bus,arch,target,output):
    # Unicorn/QEMU reports a memory-write hook even when CAS comparison fails.
    # Execute the unchanged CAS word in UC; suppress only its uncommitted hook,
    # selected using the pre-instruction compare register and this Bus's RAM.
    md=m.pool.Cs(m.pool.CS_ARCH_ARM64,0)
    cas_words={pc:int.from_bytes(word,'little')for pc,word in bus.code.items()
        if next(md.disasm(word,pc)).mnemonic=='cas'}
    previous=inspect.getsource
    def source(function):
        text=previous(function)
        if function.__code__ is m.pool.original_check.__code__:
            marker='    observed, original_memory, executed = [], bus.bytes, []';assert marker in text
            text=text.replace(marker,marker+"\n    cas_attempt=dict(failed=False,old=0,width=0,filtered=0)\n    cas_words="+repr(cas_words))
            marker='        executed.append(pc)';assert marker in text
            text=text.replace(marker,marker+'''
        if pc in cas_words:
            word=cas_words[pc];width=8 if word>>30&1 else 4
            base=word>>5&31;compare=word>>16&31
            address=machine.reg_read(A.UC_ARM64_REG_SP if base==31 else getattr(A,'UC_ARM64_REG_X'+str(base)))
            probe_walks=bus.walk_count
            old=int.from_bytes(bus.physical(bus.translate(address,'r'),width),'little')
            bus.walk_count=probe_walks
            expected=0 if compare==31 else machine.reg_read(getattr(A,'UC_ARM64_REG_X'+str(compare)))&((1<<(8*width))-1)
            cas_attempt.update(failed=expected!=old,old=old,width=width)
''')
            marker="        bus.write(address, (value & ((1 << (width * 8)) - 1)).to_bytes(width, 'little'))";assert marker in text
            text=text.replace(marker,"""        if bus.pc in cas_words and cas_attempt['failed']:
            assert width==cas_attempt['width'] and value==cas_attempt['old']
            cas_attempt['filtered']+=1
            return
"""+marker)
            text=text.replace('return dict(instructions=len(executed),','return dict(instructions=len(executed),uncommitted_failed_CAS_write_hooks=cas_attempt[\'filtered\'],')
            text=text.replace("assert flatten(observed) == flatten(accesses), 'ordered write bytes'",
                "assert flatten(observed) == flatten(accesses), ('ordered write bytes',len(flatten(observed)),len(flatten(accesses)),[(i,a,b)for i,(a,b)in enumerate(zip(flatten(observed),flatten(accesses)))if a!=b][:3],cas_attempt)")
        return text
    inspect.getsource=source
    try:return parent_original(bus,arch,target,output)
    finally:inspect.getsource=previous


def check(args):
    p=m.pool;source=p.read(args.output/'source.json');names=source['unmap_stages'];rows=[]
    targets=[p.read(args.output/(name+'.json.gz'))for name in names]
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(m.__file__).with_suffix('.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build-reference.log').write_text(built.stdout+built.stderr)
    assert not built.returncode,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()))
    Read=C.CFUNCTYPE(U,U,C.c_uint);Write=C.CFUNCTYPE(None,U,U,U,C.c_uint);Backed=C.CFUNCTYPE(C.c_int,U,C.c_uint)
    lib.runtime_unmap_reference.argtypes=[C.c_uint,C.POINTER(U),U,Read,Write,Backed,C.POINTER(Reference)]
    for phase,(name,target)in enumerate(zip(names,targets,strict=True)):
        saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output,name)
        assert saved['frame']==target['frame'];cache=args.output/(name+'-oracle.json')
        if cache.exists():oracle=p.read(cache)
        else:
            result,observed=original(bus,arch,target,args.output/(name+'-pcs.gz'))
            oracle=dict(result=result,observed=observed);p.write(cache,oracle)
        assert oracle['observed']==[dict(DCZID_EL0=4,EL=1,model=3)]
        expected=m.boot.unpack(target['initial_ram']);final=m.boot.unpack(target['ram_overlay'])
        bus.bytes=expected;arch.restore(target['initial_architecture']);failures=[];writes=[]
        def read(address,width):
            try:return int.from_bytes(b''.join(bus.physical(bus.translate(address+j,'r'),1)for j in range(width)),'little')
            except Exception as exc:failures.append(('read',hex(address),repr(exc)));return 0
        def write(address,lo,hi,width):
            try:
                data=(lo|(hi<<64)).to_bytes(16,'little')[:width]
                for j,byte in enumerate(data):
                    pa=bus.translate(address+j,'w');assert pa in expected;expected[pa]=byte
                writes.append([address,width,data.hex()])
            except Exception as exc:failures.append(('write',hex(address),repr(exc)))
        def backed(address,width):
            try:return int(all(bus.translate(address+j,'w')in expected for j in range(width)))
            except Exception as exc:failures.append(('backing',hex(address),repr(exc)));return 0
        inputs=(U*31)(*(int(v,16)for v in target['initial_frame']['x']));reference=Reference()
        status=lib.runtime_unmap_reference(phase,inputs,int(target['initial_frame']['sp'],16),Read(read),Write(write),Backed(backed),C.byref(reference))
        assert not failures,failures
        assert status==(100 if phase==4 else 0),(name,status)
        nonstack=lambda ram:{a:b for a,b in ram.items()if not 0xdaa70<=a<0xeba70}
        assert nonstack(expected)==nonstack(final),(name,'C complete non-stack RAM')
        actual=[e[2:]for e in target['accesses']if e[0]=='w'and not 0xdaa70<=e[2]<0xeba70]
        assert writes==actual,(name,'ordered non-stack writes',writes,actual)
        if phase:
            assert targets[phase-1]['frame']==target['initial_frame']
            assert targets[phase-1]['ram_overlay']==target['initial_ram']
        rows.append(dict(stage=name,instructions=oracle['result']['instructions'],Unicorn=oracle,
            C_complete_nonstack_RAM_equal=True,C_ordered_writes=len(writes),C={field:hex(getattr(reference,field))for field in FIELDS}))
    first,last=targets[0],targets[-1];domain=last['architecture']['translation_domain']
    old=first['initial_architecture']['translation_domain'];assert len(domain['requests'])==len(old['requests'])+1
    assert domain['requests'][-1]['va']==0 and domain['requests'][-1]['status']=='complete'
    assert all(r['status']=='complete'for r in domain['requests'])
    assert(last['frame']['pc'],last['error'],last['detail'])==('0x936a8',1,'0xd98e0')
    parent=p.read(args.parent/'checks.json');assert parent['status'].startswith('PASS'),parent['status']
    report=dict(status='PASS_RUNTIME_UNMAP_AND_FIRST_HEAP_EXTENT_BOUNDARY',stages=rows,
        new_original_instructions=sum(r['instructions']for r in rows),
        new_bound_words=len({r[0]for r in source['words']}-{r[0]for r in p.read(args.parent/'source.json')['words']}),
        parent_status=parent['status'],parent_guest_replay=0,new_RAM_inputs=0,new_architecture_inputs=0,
        C_scope='all non-stack RAM and ordered writes through unmap, own unpatched guard copy, config entry, lazy heap publication and first extent registration; stack and all CPU/SIMD checked by original Unicorn',
        C_nonstack_writes=sum(r['C_ordered_writes']for r in rows),TLBI_requests=len(domain['requests']),all_TLBI_complete=True,
        software_TLBI_domain=True,Unicorn_TLB_introspection_claim=False,
        pending=dict(pc=last['frame']['pc'],error=last['error'],detail=last['detail'],
            dependency='first sentinel clear needs writable physical backing at d98e0 within original d8900..d9900 runtime heap extent; no bytes admitted'),
        C_command=command,target_cached_before_check=True)
    p.write(args.output/'independent-checks.json',report);p.write(args.output/'checks.json',report)
    saved=p.read(args.output/'checkpoint.json.gz');saved['check']=report;p.write(args.output/'checkpoint.json.gz',saved)
    experiment=p.read(args.output/'experiment.json');experiment['result']=report;p.write(args.output/'experiment.json',experiment)
    print(json.dumps({k:v for k,v in report.items()if k not in('stages','C_command')},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-tlbi'),('output','../../ane-mmu-runtime-unmap')]:p.add_argument('--'+key,type=Path,default=Path(default))
    check(p.parse_args())
