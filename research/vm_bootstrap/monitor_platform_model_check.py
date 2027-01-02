"""Two AP platform queries and TXM's model diagnostic on identical ADT bytes."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import subprocess
import tempfile

import monitor_ap_input_check as join
from monitor_ap_input_check import ap, cold, handoff, log, load, write, provider, LoaderBacking
import pe_bootstrap_check as pe
import secure_dt_check as dt
from model_check import projected_file, diagnostic
from early_map_zone_check import section
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

START=ap.B+0x8702f64
END=ap.B+0x8703088
TARGET=ap.B+0xaba4434
CURSOR=ap.B+0xabf8468


def code(k):
    w,d,_=pe.bind(k)
    for words,decoded,_ in (dt.bind(k),ap.vr.source(k,[ap.B+0x8700834])):
        w.update(words)
        d.update(decoded)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    for pc in range(START,END,4):
        w[pc]=k.word(pc)[0]
        op=next(cs.disasm(w[pc],pc))
        d[pc]=(op.mnemonic,op.op_str)
    return w,d


def build(tmp):
    so=Path(tmp)/'platform.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                    str(join.HERE/'secure_dt.c'),str(join.HERE/'pe_bootstrap.c'),'-o',str(so)],check=True)
    lib=C.CDLL(str(so))
    lib.vm_pe_bootstrap_reference.argtypes=[C.POINTER(ap.Bus),ap.U,C.POINTER(ap.U),ap.U,
        ap.U,C.c_uint,ap.Invoke,C.c_void_p,C.POINTER(pe.Result)]
    return lib


def execute(c,actor,code,lib,end):
    c['return_sentinel']=end
    g=ap.oracle.raw(c,*code) if actor=='target' else pe.reference(lib,c)
    assert (g['status'],g['stop'],g['strict'])==(0,end,[]),(actor,hex(g['stop']),g['strict'])
    assert not g.get('pending') and not g.get('calls') and not g['architecture_events']
    c['blocks']=g['blocks']
    return g


def publication(k,actor,ram,code,lib,copy_code,copy_lib):
    c=join.inputs(k,ram)
    pe.declare_inputs(k,c)
    c.update(ap.abi(c,ap.COPY))
    # The AP publication is shared by the two content variants. No variant
    # changes the guest pointer, capacity, or the saved handoff.
    if actor=='target':
        copy=ap.oracle.raw(c,*copy_code)
        boot=copy['frame']['x'][19]
    else:
        copy=ap.reference(copy_lib,c,(ap.COPY,))
        m=ap.memory(copy['blocks'])
        boot=int.from_bytes(bytes(m[ap.B+0x7a65650+i] for i in range(8)),'little')
    assert copy['stop']==ap.COPY_END and copy['status']==0 and boot==ap.BOOT_COPY
    c['blocks']=copy['blocks']
    c.update(pe.abi(c,boot_args=boot,sp=ap.SP))
    g=execute(c,actor,code,lib,pe.END)
    m=ap.memory(g['blocks'])
    view=lambda a,n:bytes(m[a+i] for i in range(n))
    assert struct.unpack('<QQQI',view(dt.ROOT,28))==(ram.tree,ram.length,ram.tree+ram.length,1)
    assert view(boot,0x480)==ram.ap_boot
    # The clock acquisition at 8702F60 is a separate component. Its return
    # is not an input to either key search. Re-enter with the preserved bases.
    x=[0]*31
    x[21:24]=[dt.ROOT&~0xfff]*3
    x[29]=ap.SP-0x10
    x[30]=START
    if actor=='target':
        assert g['frame']['x'][21:24]==x[21:24] and g['frame']['sp']==ap.SP-0x80
    c.update(entry=START,registers=x,sp=ap.SP-0x80)
    for address,n in ((ap.B+0x70afb1d,30),(dt.NAME,5)):
        pe._admit(c,address,section(k,address,n)[0])
    pe._admit(c,CURSOR,b'\xcc'*8)
    pe._admit(c,TARGET,b'\xcc'*48)
    return c,join.beats(g['accesses']),g.get('instructions')


def platform(c,actor,ram,tree,code,lib):
    c=dict(c,blocks=c['blocks']+[dict(address=ram.tree,data=tree.hex())])
    g=execute(c,actor,code,lib,END)
    m=ap.memory(g['blocks'])
    rows=join.beats(g['accesses'])
    end=ram.tree+len(tree)
    touched=[(a-ram.tree,n) for op,pc,a,n,_ in rows if op=='r' and ram.tree<=a<ram.tree+ram.length]
    assert touched and all(off+n<=len(tree) for off,n in touched)
    assert all(m[ram.tree+i]==v for i,v in enumerate(tree))
    assert sum(a==CURSOR and op=='w' and pc in (ap.B+0x8702f74,ap.B+0x8703004)
               for op,pc,a,_,_ in rows)==2
    names=[]
    for a,n in ((TARGET,16),(TARGET+16,32)):
        raw=bytes(m[a+i] for i in range(n))
        stored=any(op=='w' and a<=address<a+n for op,_,address,_,_ in rows)
        if not stored:
            assert raw==b'\xcc'*n
            names.append(None)
        else:
            assert b'\0' in raw
            names.append(raw.split(b'\0')[0].decode('ascii'))
    value=g['frame']['x'][0] if actor=='target' else g['result']['value']
    row=dict(target_type=names[0],model=names[1],root_lookups=2,stop=hex(g['stop']),
             reads=len(touched),highest_exclusive=max(off+n for off,n in touched),public_beats=len(rows))
    assert value==(TARGET+16 if names[1] else 0xffffffff)
    public={a:v for a,v in m.items() if join.public(a) and not ram.tree<=a<end}
    return row,g.get('instructions'),rows,public


def txm(case,ram,tree,fn,lib,raw,parsed):
    model=lib.txm_device_model
    model.argtypes=[C.POINTER(log.State),C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(cold.Y)]
    probe=diagnostic(model)
    def observe(u,image,state,data,tree,*_):
        assert state.log.dt==ram.tree and state.log.dt_length==ram.length
        return probe(u,image,state,data,tree)
    row,_=cold.run(fn,case,ram,raw,parsed,entries=2049,tree_bytes=tree,shared=ram.shared,
                   used_pages=ram.used,input_provider=provider(lib,ram),consumer=observe,page_calls=[])
    report=row['consumer']
    return dict(identity=report['identity'],missing='TXM [Log]: unable to find model property in /' in report['logs'],
                messages=len(report['logs']),instructions=report['instructions'],
                stop=report['stop'],reads=report['reads'],highest_exclusive=report['highest_exclusive'])


def main():
    k=ap.KC(join.KERNEL)
    case=load(join.ROOT/'exit/input.json.gz')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    template,markers=projected_file(case)
    pe_code,copy_code=code(k),join.bind(k)
    with tempfile.TemporaryDirectory() as tmp:
        lib,copy_lib=build(tmp),join.build(tmp)
        fn=cold.build(tmp,('boot_input.c','model.c'))
        tx=C.CDLL(str(Path(tmp)/'cold.so'))
        outputs={}
        for actor in ('target','C'):
            with closing(LoaderBacking(case['plan'])) as reader:
                ram=join.exits(case,actor,reader)
                c,pub,words=publication(k,actor,ram,pe_code,lib,copy_code,copy_lib)
                results={}
                for label,tree in (('saved',ram.serialized),('projected-template',template)):
                    assert len(tree)<=ram.length
                    state,count,trace,public=platform(c,actor,ram,tree,pe_code,lib)
                    diagnostic_row=txm(case,ram,tree,fn,tx,raw,parsed)
                    assert (state['target_type'],state['model'],diagnostic_row['identity'],
                            diagnostic_row['messages'],diagnostic_row['missing'])==(
                        (None,None,1,2,True) if label=='saved' else ('J717','iPad16,3',2,1,False)),(state,diagnostic_row)
                    print(actor,label,count,state,diagnostic_row,flush=True)
                    results[label]=(dict(ap=state,txm=diagnostic_row,bytes=len(tree)),count,trace,public)
                outputs[actor]=pub,words,results
    target,reference=outputs['target'],outputs['C']
    assert target[0]==reference[0]
    checked={}
    for label,(case,count,rows,public) in target[2].items():
        model,_,accesses,other=reference[2][label]
        assert case==model,(case,model)
        if rows!=accesses:
            j=next((j for j,(a,b) in enumerate(zip(rows,accesses)) if a!=b),min(len(rows),len(accesses)))
            raise AssertionError((label,j,rows[j][:4] if j<len(rows) else None,
                                  accesses[j][:4] if j<len(accesses) else None))
        assert public==other
        checked[label]=dict(case,ap_name_instructions=count)
    folder=handoff.LIVE/'monitor-platform-model'
    folder.mkdir(exist_ok=True)
    report=dict(status='PASS_AP_TXM_PLATFORM_MODEL',source=str(join.ROOT),cases=checked,
                dt_capacity=ram.length,template_length_markers=markers,pe_publication_instructions=target[1],
                pe_publication_beats=len(target[0]),native_boot_admission=False,
                source_refs=['xnu-10063.141.1 pexpert/arm/pe_init.c:408-465',
                             'xnu-10063.141.1 pexpert/gen/device_tree.c:SecureDTFindEntry'],
                scope='AP clock call omitted. Separate TXM diagnostic ABI. Template on a private '
                      'software projection only. No missing ADT bytes or properties are supplied.')
    write(folder/'checks.json',report)
    print(report['status'],target[1],len(target[0]),markers)


if __name__=='__main__':
    main()
