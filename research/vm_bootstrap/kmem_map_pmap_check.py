"""New nonnull-pmap map constructor ABI on each actor's own returned Bus.

The actual kmem_init arguments select the otherwise unexecuted PACDA branch.
This does not execute kmem_init or publish kernel_map. Its pmap argument is an
explicit pointer ABI; map_create_options never reads the pmap pointee.
"""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess
from pathlib import Path
import early_map_runtime_check as runtime
from early_map_runtime_check import (HERE,B,RETURN,U,Read,Write,Action,Bus,
    Invoke,Result,load,save,compressed,memory,add,blocks,persistent,sign,auth)
from driver_shared_resource import PROFILE
from early_map_zone_check import harness

PACDA=B+0x80d4f80
WORD=0xdac10a11
STACK=0x8f00000
PMAP=B+0xab81820

def modifier(map_address):
    return ((map_address+0x40)&((1<<48)-1))|(0x250c<<48)

def signing_event(c,pointer,mod):
    event=dict(kind=10,pc=PACDA,word=WORD,pointer=pointer,modifier=mod,
               known=c['pmap_pac_known'],key='DA')
    if event['known']:event['value']=sign(pointer,mod,'DA')
    return event

def make_input(a,case,actor):
    common=load(a.parent/'bootstrap-map-input.json.gz')
    path=a.parent/('checkpoint.json.gz'if actor=='original'else'C/bootstrap/C-target.json.gz')
    parent=load(path)
    c={k:copy.deepcopy(common[k])for k in('registers','architecture','initial_q','initial_nzcv','profile')}
    c.update(name=case,entry=B+0x80d4ed8,stop_pc=RETURN,sp=STACK+0x1f00,
        blocks=copy.deepcopy(parent['blocks']),parent=str(path),actor=actor,
        pmap_pac_known=case=='software-DA',private_ranges=common['private_ranges']+[[STACK,STACK+0x2000]],
        retained_vm_map_init_strict=common['retained_vm_map_init_strict'],
        PAC=copy.deepcopy(PROFILE),actual_main=False,
        ABI='map_create_options(kernel_pmap_store address, VM_MIN_KERNEL_ADDRESS, VM_MAX_KERNEL_ADDRESS, 0); explicit independent function stack and nonnull pointer, not initialized native pmap',
        pmap_pointee_read=False,old_scopes_reexecuted=0,foreign_completed_RAM=0)
    c['registers'][:4]=[PMAP,B,0xfffffe8fffffffff,0]
    c['registers'][30]=RETURN
    cells=memory(c['blocks'])
    assert not any(STACK<=address<STACK+0x2000 for address in cells)
    add(c,STACK,0x2000)
    return c

def original(c,words,decoded):
    """Execute bound words, using the existing explicit software DA profile."""
    pauth=[]
    def pacda(machine,pc,word):
        assert pc==PACDA and word==WORD
        pointer=machine.reg_read(harness.GPR[17])
        mod=machine.reg_read(harness.GPR[16])
        assert pointer==PMAP
        assert mod==modifier(machine.reg_read(harness.GPR[19]))
        event=signing_event(c,pointer,mod);pauth.append(event)
        if not event['known']:return False
        machine.reg_write(harness.GPR[17],event['value'])
        machine.reg_write(harness.ar.UC_ARM64_REG_PC,pc+4)
        return True
    text=inspect.getsource(harness.original)
    assert text.count("elif op=='paciza':status=4;missing=word;break")==1
    text=text.replace('for _ in range(500):','for _ in range(20000):')
    text=text.replace("if pc==c['registers'][30]:break","if pc==c.get('stop_pc',c['registers'][30]):break")
    text=text.replace("elif op=='paciza':status=4;missing=word;break",
        "elif op=='pacda':\n            if not pacda(machine,pc,word):status=3;missing=word;break\n        elif op=='paciza':status=4;missing=word;break")
    scope=dict(vars(harness),pacda=pacda)
    exec(compile(text,__file__+':bound-word-original','exec'),scope)
    out=scope['original'](c,words,decoded);out['pauth']=pauth
    return out

def build(out):
    so=out/'reference.so';out.mkdir(parents=True,exist_ok=True)
    units=[HERE/'early_map_runtime.c',HERE/'early_map_allocate.c',HERE/'early_map_prng.c',HERE.parent/'typed_heap/iomalloc_allocator.c']
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC','-Wl,--no-undefined',*map(str,units),'-o',str(so)]
    p=subprocess.run(command,capture_output=True,text=True)
    (out/'build.log').write_text(p.stdout+p.stderr)
    save(out/'build.json',dict(command=command,returncode=p.returncode))
    assert not p.returncode,p.stderr
    lib=C.CDLL(str(so.resolve()))
    lib.vm_early_map_runtime_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
    lib.vm_early_map_runtime_reference.restype=C.c_int
    return lib

def reference(lib,c,words):
    cells=memory(c['blocks']);accesses=[];events=[];strict=[];pauth=[];calls=[];maps=[];errors=[]
    @Read
    def rd(_,pc,addr,n,out):
        if any(addr+j not in cells for j in range(n)):strict.append([1,pc,addr,n]);return 0
        data=bytes(cells[addr+j]for j in range(n));out[0]=int.from_bytes(data,'little')
        accesses.append(['r',pc,addr,n,data.hex()]);return 1
    @Write
    def wr(_,pc,addr,n,value):
        if any(addr+j not in cells for j in range(n)):strict.append([2,pc,addr,n]);return 0
        data=(value&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,addr))
        accesses.append(['w',pc,addr,n,data.hex()])
        if pc==B+0x80d4f1c and not maps:maps.append(addr-0x10)
        return 1
    def action_impl(_,kind,pc,operand,out):
        if kind==10:
            assert pc==PACDA and int.from_bytes(words[pc],'little')==WORD
            assert operand==PMAP and len(maps)==1 and out[0]==modifier(maps[0])
            e=signing_event(c,operand,out[0]);pauth.append(e)
            if not e['known']:strict.append([3,pc,WORD,0]);return 0
            out[0]=e['value'];return 1
        assert kind==8 and operand&~31==0xd538d080
        e=dict(kind=kind,pc=pc,operand=operand,known='tpidr_el1'in c['architecture'])
        if e['known']:out[0]=c['architecture']['tpidr_el1'];e['value']=out[0]
        else:strict.append([3,pc,operand,0])
        events.append(e);return int(e['known'])
    @Action
    def action(opaque,kind,pc,operand,out):
        try:return action_impl(opaque,kind,pc,operand,out)
        except Exception as error:
            errors.append(dict(kind=kind,pc=pc,operand=operand,message=repr(error)));return 0
    @Invoke
    def invoke(_,pending,out):
        calls.append(runtime.plain(pending.contents))
        r=out.contents;r.status=4;r.stop=pending.contents.target;r.missing=r.stop
        strict.append([4,r.stop,r.stop,0]);return 0
    bus=Bus(None,rd,rd,wr,action);r=Result()
    status=lib.vm_early_map_runtime_reference(C.byref(bus),(U*31)(*c['registers']),RETURN,c['profile'],invoke,None,C.byref(r))
    assert not errors,errors
    if status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
    return dict(status=status,result=persistent(r),accesses=accesses,strict=strict,
        architecture_events=events,pauth=pauth,calls=calls,blocks=blocks(cells),
        actor='C',function_effects_API=True,full_CPU_output=False)

def compare(c,t,g,out):
    private=lambda address:any(lo<=address<hi for lo,hi in c['private_ranges'])
    beats=lambda accesses:[(mode,pc,addr+j,value)for mode,pc,addr,n,data in accesses
        for j,value in enumerate(bytes.fromhex(data))if not private(addr+j)]
    ga,ta=beats(g['accesses']),beats(t['accesses'])
    gm,tm=memory(g['blocks']),memory(t['blocks'])
    different=[hex(addr)for addr in gm.keys()|tm.keys()if not private(addr)and gm.get(addr)!=tm.get(addr)]
    index=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
    save(out/'difference.json',dict(index=index,C=ga[max(0,index-4):index+12],original=ta[max(0,index-4):index+12],
        counts=[len(ga),len(ta)],RAM=different[:24],Cstrict=g['strict'],strict=t['strict']))
    assert ga==ta and not different,('ordered accesses/RAM',out)
    r=g['result'];assert(r['status'],r['stop'],g['strict'])==(t['status'],t['stop'],t['strict'])
    assert g['architecture_events']==t['architecture_events'] and g['pauth']==t['pauth']
    assert not g['calls']and not t['pending']and not t['Device']
    assert len(g['pauth'])==1
    read=lambda address,n:int.from_bytes(bytes(gm[address+j]for j in range(n)),'little')
    if c['pmap_pac_known']:
        assert r['returned']and r['value']==t['frame']['x'][0]and t['stop']==RETURN
        assert t['frame']['sp']==c['sp']and t['frame']['x'][19:30]==c['registers'][19:30]
        assert r['random_calls']==2 and r['holes']
        stored=read(r['map']+0x40,8);mod=modifier(r['map'])
        assert stored==sign(PMAP,mod,'DA')and stored!=PMAP
        assert auth(0xdac11a30,stored,mod)==PMAP
        assert read(r['map']+0x20,8)==B and read(r['map']+0x28,8)==0xfffffe8fffffffff
        assert not any(pc==B+0x8733f08 for _,pc,_,_,_ in g['accesses'])
    else:
        assert not r['returned']and r['stop']==PACDA and r['status']==3 and r['missing']==WORD
        assert not any(mode=='w'and pc==B+0x80d4f8c for mode,pc,_,_,_ in g['accesses'])
    checks=dict(result='PASS_NONZERO_PMAP_PACDA'if r['returned']else'PASS_NONZERO_PMAP_STRICT_DA',
        actual_main=False,new_original_words=t['instructions'],stop=hex(r['stop']),status=r['status'],
        map=hex(r['map']),holes=hex(r['holes']),ordered_nonprivate_bytes=len(ga),
        full_nonprivate_RAM_bytes=sum(not private(addr)for addr in gm),
        DA_events=g['pauth'],architecture_events=len(g['architecture_events']),
        compare='actual bound words vs structured C: ordered nonprivate bytes, all nonprivate RAM, strict stop, return value and architecture/PAC events; original retains full frame',
        C_API='function effects; no full C GPR/SP/NZCV output',old_scopes_reexecuted=0,
        foreign_completed_RAM=0,kernel_map_global_published=False,pmap_pointee_reads=0,
        retained_native_missing=c['retained_vm_map_init_strict'])
    save(out/'checks.json',checks);return checks

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,default=Path('../../vm-early-map-kernel-pmap'))
    p.add_argument('--parent',type=Path,default=Path('../../vm-early-map-runtime'))
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--targets-only',action='store_true');a=p.parse_args()
    a.case='bootstrap';a.prng_source=None;a.output.mkdir(parents=True,exist_ok=True)
    k,words,decoded=runtime.bind(a)
    assert int.from_bytes(words[PACDA],'little')==WORD
    save(a.output/'source.json',dict(words=[[pc,w.hex(),*decoded[pc]]for pc,w in sorted(words.items())],
        callers=[[hex(pc),k.word(pc)[0].hex()]for pc in range(B+0x8733eec,B+0x8733f0c,4)],
        PAC=PROFILE,explicit_function_ABI=True,pmap_pointee_not_admitted=True))
    for case in('software-DA','strict-native-DA'):
        out=a.output/case;out.mkdir(exist_ok=True)
        for actor in('original','C'):
            path=out/(actor+'-input.json.gz')
            if not path.exists():compressed(path,make_input(a,case,actor))
        path=out/'target.json.gz'
        if not path.exists():compressed(path,original(load(out/'original-input.json.gz'),words,decoded))
        t=load(path);print(dict(case=case,target_words=t['instructions'],stop=hex(t['stop'])),flush=True)
    if a.targets_only:return
    lib=build(a.output/'C-v1');rows=[]
    for case in('software-DA','strict-native-DA'):
        out=a.output/case;c=load(out/'C-input.json.gz');path=out/'C-v1/C.json.gz';path.parent.mkdir(exist_ok=True)
        if not path.exists():compressed(path,reference(lib,c,words))
        rows.append(compare(c,load(out/'target.json.gz'),load(path),out))
    save(a.output/'checks.json',dict(result='PASS_NEW_NONNULL_PMAP_BRANCH',rows=rows,old_scopes_reexecuted=0))
    print(rows)

if __name__=='__main__':main()
