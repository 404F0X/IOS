"""Join retained SPTM exit carriers to two independent AP/TXM consumers."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'txm_log'))
import cold_check as cold
from cold_check import log, uc, arm, load, write, handoff, LoaderBacking
from boot_input_check import provider
from monitor_constructor_input import ConstructorPhase
import arm_vm_handoff_check as ap
import libsptm_initialize_check as init
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

ROOT=handoff.Q/'sptm-boot-entry-targets/new-source-abi/positive/handoff'
KERNEL=HERE.parents[2]/'recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'
CALL=ap.B+0x814f824
CONFIG=ap.B+0x7ad6468
FIELDS=((8,0x5c),(0x60,0x74),(0x78,0x8c))
COPIED={i for start,end in FIELDS for i in range(start,end)}


def build(tmp):
    so=Path(tmp)/'recipient.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared',
                    str(HERE/'arm_vm_handoff.c'),str(HERE/'libsptm_initialize.c'),'-o',str(so)],check=True)
    lib=C.CDLL(str(so))
    for fn,typ in ((lib.vm_arm_vm_handoff_reference,ap.Result),
                   (lib.vm_libsptm_initialize_reference,init.Result)):
        fn.argtypes=[C.POINTER(ap.Bus),ap.U,C.POINTER(ap.U),ap.U,ap.U,C.c_uint,
                     ap.Invoke,C.c_void_p,C.POINTER(typ)]
    return lib


def bind(k):
    w,d,_=ap.bind(k)
    more,ops,_=init.bind(k)
    w.update(more)
    d.update(ops)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    for pc in (CALL,CALL+4):
        w[pc]=k.word(pc)[0]
        op=next(cs.disasm(w[pc],pc))
        d[pc]=(op.mnemonic,op.op_str)
    assert d[CALL]==('add','x0, x20, #0xd0') and d[CALL+4]==('bl','#'+hex(init.ENTRY))
    return w,d


def exits(case,actor,reader):
    f=load(ROOT/'exit'/('target.json.gz' if actor=='target' else 'C-v1/C.json.gz'))
    frame=f['frame' if actor=='target' else 'final_state']
    ram=ConstructorPhase(case,actor,reader,root=ROOT/'constructor',final=f)
    ram.x1,ram.x2=frame['x'][1:3]
    ram.ap_boot=ram.read(ram.x1,0x480)
    assert ram.read(ram.x2,0x188)==ram.args
    # X1 is the monitor copy. TXM sees a separate named BootArgs image.
    assert ram.x1!=ram.boot_va and ram.ap_boot[:len(ram.boot)]==ram.boot
    carrier=case['complete_source_input']
    # 'raw' is the pre-writer input, not the installed carrier. Only the
    # explicit bytes following the writer's object pass through unchanged.
    assert len(ram.boot)==736
    assert bytes.fromhex(carrier['trailer'])==ram.read(ram.x1+len(ram.boot),0x488-len(ram.boot))
    return ram


def inputs(k,ram):
    c=dict(name='monitor-exit-consumer',blocks=[],architecture={},profile=1,software_profile=7,
           unicorn_cpu_model=3,initial_q=bytes(512).hex(),initial_nzcv=0x20000000,
           successful_callee_services=0,native_boot_admission=False,physical_backing_installed=False,
           private_ranges=[[ap.STACK,ap.STACK+0x8000]],cap=0,boot_source=ram.x1,sptm_source=ram.x2)
    def add(a,data):
        c['blocks'].append(dict(address=a,data=data.hex()))
    add(ram.x1,ram.ap_boot)
    add(ram.x2,ram.args)
    count_at,rows_at=struct.unpack_from('<QQ',ram.shared,8)
    add(count_at,ram.read(count_at,4))
    add(rows_at,ram.read(rows_at,24*len(ram.rows)))
    add(ap.STACK,bytes(0x8000))
    add(ap.BOOT_COPY,b'\xcc'*0x608)
    for off,n in ap.OUTPUTS:
        add(ap.B+off,b'\xcc'*n)
    return init.declare_inputs(k,c)


def public(a):
    return not ap.STACK<=a<ap.STACK+0x8000


def beats(rows):
    return [(mode,pc,a+j,min(8,n-j),value[2*j:2*j+16])
            for mode,pc,a,n,value in rows if public(a) for j in range(0,n,8)]


def field_trace(rows,source):
    r,w=[],[]
    for op,pc,a,n,_ in rows:
        if op=='r' and source<=a<source+0x90:
            r.append((a-source,n))
        if op=='w' and CONFIG<=a<CONFIG+0x90:
            w.append((a-CONFIG,n))
    return r,w


def coverage(reads,writes):
    seen=lambda runs:{i for a,n in runs for i in range(a,a+n)}
    assert seen(reads)==COPIED|set(range(4)),(reads,sorted(seen(reads)^COPIED))
    assert seen(writes)==COPIED|{0} and writes[-1]==(0,1),writes


def ap_run(k,lib,code,ram,actor):
    c=inputs(k,ram)
    stages=[]
    for entry,end in ((ap.COPY,ap.COPY_END),(CALL,CALL+8),(ap.VM,ap.LAYOUT)):
        if entry==CALL:
            x=[0]*31
            x[20]=argument
            c.update(entry=CALL,registers=x,sp=ap.SP,return_sentinel=end)
        else:
            c.update(ap.abi(c,entry),return_sentinel=end)
        if actor=='target':
            g=ap.oracle.raw(c,*code)
            value=g['frame']['x'][0]
        else:
            g=init.reference(lib,c) if entry==CALL else ap.reference(lib,c,(entry,))
            value=g['result']['value']
        assert (g['status'],g['stop'],g['strict'])==(0,end,[]),(actor,hex(entry),hex(g['stop']),g['strict'])
        assert not g.get('calls') and not g.get('pending') and not g['architecture_events']
        rows=beats(g['accesses'])
        c['blocks']=g['blocks']
        cells=ap.memory(g['blocks'])
        data=lambda a,n:bytes(cells[a+i] for i in range(n))
        word=lambda a:int.from_bytes(data(a,8),'little')
        if entry==ap.COPY:
            argument=g['frame']['x'][20] if actor=='target' else value
            assert argument==word(ap.B+0x7ad54b0)==ap.SPTM_COPY
            assert data(ap.BOOT_COPY,0x480)==ram.ap_boot and data(argument,0x188)==ram.args
            assert word(ap.B+0x79d8948)==word(argument+0x18)
            assert ('r',ap.B+0x814f724,argument+0x18,8) in [r[:4] for r in rows]
        elif entry==CALL:
            assert value==0
            reads,writes=field_trace(rows,argument+0xd0)
            coverage(reads,writes)
            config={i:cells[CONFIG+i] for i in COPIED|{0}}
            assert config[0]==1 and all(config[i]==ram.shared[i] for i in COPIED)
        else:
            assert word(ap.B+0x79d90e8)==word(argument+0x18)
            assert word(ap.B+0xab8edf8)==word(ap.BOOT_COPY+0x478)==word(ap.B+0xaba1328)
            root_pa,root_va=word(ap.B+0x79d90f8),word(ap.B+0x79d9100)
            assert root_pa==word(argument+0x108)
            if root_va:
                assert value==0 and ram.pa(root_va,1)==root_pa
            else:
                assert value==4 and not any(v and p<=root_pa<p+n*cold.PAGE for p,v,n in ram.rows)
            size=word(ap.B+0xab9bfb0)
            assert word(ap.B+0x79d9108)==word(ap.BOOT_COPY+0x10)+size
        stages.append((dict(entry=hex(entry),stop=hex(end),public_beats=len(rows),value=hex(value)),
                       g.get('instructions'),rows,{a:v for a,v in cells.items() if public(a)}))
    summary=dict(root_lookup=value,root_region_mapped=bool(root_va),software_memory_size=size,
                 first_available_from='SPTMArgs+0x18',layout_stop=hex(ap.LAYOUT),
                 actual_size_source='explicit caller trailer beyond the 736-byte r2 writer',
                 hardware_memory_size=None,ap_reads=reads,ap_writes=writes)
    return stages,summary,config


def txm_run(fn,lib,case,ram,raw,parsed,config):
    image=ram.images['TXM-ro'][1]-cold.PAGE
    source=log.BOOT+0x68
    dest=image+0x12500
    reads,writes,calls=[],[],[]
    import_input=provider(lib,ram)

    def observe(u,boot):
        import_input(u,boot)
        def read(m,kind,a,n,v,_):
            assert bytes(m.mem_read(a,n))==ram.shared[a-source:a-source+n]
            reads.append((a-source,n))
        def put(m,kind,a,n,v,_):
            writes.append((a-dest,n))
        u.hook_add(uc.UC_HOOK_MEM_READ,read,begin=source,end=source+0x8f)
        u.hook_add(uc.UC_HOOK_MEM_WRITE,put,begin=dest,end=dest+0x8f)

    def compare(u,base,s,data,tree,*_):
        assert image==base
        coverage(reads,writes)
        assert s.log.bootargs==ram.boot_va+108
        assert all(s.config[i]==config[i] for i in COPIED|{0})
        return dict(shared_output_bytes=len(config),reads=reads,writes=writes)

    row,seen=cold.run(fn,case,ram,raw,parsed,entries=2049,shared=ram.shared,
                      used_pages=ram.used,tree_bytes=ram.serialized,page_calls=calls,
                      input_provider=observe,consumer=compare)
    assert len(calls)==4 and row['stop']=='0x20894'
    return dict(stop=row['stop'],instructions=row['retired'],unique=len(seen),
                external_page_requests=len(calls),lookups=len(row['lookups']),
                txm_reads=reads,txm_writes=writes)


def main():
    case=load(ROOT/'exit/input.json.gz')
    k=ap.KC(KERNEL)
    code=bind(k)
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    runs={}
    with tempfile.TemporaryDirectory() as tmp:
        lib=build(tmp)
        fn=cold.build(tmp,('boot_input.c',))
        txm=C.CDLL(str(Path(tmp)/'cold.so'))
        for actor in ('target','C'):
            with closing(LoaderBacking(case['plan'])) as reader:
                ram=exits(case,actor,reader)
                stages,summary,config=ap_run(k,lib,code,ram,actor)
                result=txm_run(fn,txm,case,ram,raw,parsed,config)
                runs[actor]=(stages,summary,result)
                print(actor,[s[0]['public_beats'] for s in stages],summary['root_lookup'],
                      result['instructions'],len(config),flush=True)
    target,ref=runs['target'],runs['C']
    assert target[1:]==ref[1:]
    checked=[]
    for (stage,words,rows,cells),(model,_,accesses,ram_bytes) in zip(target[0],ref[0],strict=True):
        assert stage==model,(stage,model)
        assert rows==accesses,stage
        assert cells==ram_bytes,stage
        checked.append(dict(stage,original_instructions=words,public_bytes=len(cells)))
    out=handoff.LIVE/'monitor-ap-input'
    out.mkdir(exist_ok=True)
    checks=dict(status='PASS_SPTM_EXIT_AP_TXM_CONSUMERS',source=str(ROOT),stages=checked,
                config_copied_bytes=len(COPIED),ready_bytes=1,version_read_bytes=4,
                config_ranges=FIELDS,boot_common_bytes=len(ram.boot),boot_ap_bytes=len(ram.ap_boot),
                ap_explicit_trailer_bytes=len(ram.ap_boot)-len(ram.boot),sptm_args_bytes=len(ram.args),
                rows=len(ram.rows),software_tree_bytes=len(ram.serialized),
                ap=summary,txm=result,read_order_equal=summary['ap_reads']==result['txm_reads'],
                write_order_equal=summary['ap_writes']==result['txm_writes'],
                source_refs=['xnu-10063.141.1 osfmk/arm64/sptm/arm_init_sptm.c:620-643',
                             'xnu-10063.141.1 pexpert/pexpert/arm64/boot.h'],
                native_boot_admission=False,actual_main=False,
                scope='Saved software exit, separate AP copy, libsptm call and VM entries. '
                      'No preceding AP calls, external page service or physical device RAM.')
    write(out/'checks.json',checks)
    print(checks['status'],[s['original_instructions'] for s in checked],
          checks['read_order_equal'],checks['write_order_equal'])


if __name__=='__main__':
    main()
