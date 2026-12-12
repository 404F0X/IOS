"""Saved UPL caller -> actual lck_rw_done, with strict CPU/wakeup interfaces."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
from driver_shared_resource import B,KC,STACK,SP,RETURN,GPR
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import unicorn as uc
from unicorn import arm64_const as ar
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Call,Invoke
from abort_finish_check import Result as FinishResult,OBJECT,SHADOW
from abort_range_check import memory,put
ENTRY,NEXT=B+0x802e72c,B+0x810050c
class UnlockResult(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions lock previous next thread attempts'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]
class Result(C.Structure):
    _fields_=[('caller',FinishResult),('unlock',UnlockResult)]+[(n,U)for n in 'reads writes actions unlock_calls'.split()]

def cases(parent):
    originals={c['name']:c for c in load(parent/'inputs.json.gz')};out=[]
    specs=[('saved-occupied-current-thread-unknown','lite-first-occupied',None,None),
        ('saved-other-object-current-thread-unknown','device-no-notify-shadow',None,None),
        ('software-shared-two-to-caller','lite-first-occupied',2,None),
        ('software-dual-exclusive-shared-to-caller','device-no-notify-shadow',1,0x80000),
        ('software-last-reader-writer-wakeup','lite-first-occupied',0x300001,None),
        ('software-interlock-WFE-missing','lite-first-occupied',0x10001,None),
        ('software-unowned-lock-panic','lite-first-occupied',0,None)]
    for name,base,obj,shadow in specs:
        c=copy.deepcopy(originals[base]);c.update(name=name,parent_case=base,profile=1)
        c['scope']='retained caller ABI unchanged'if obj is None else'new explicit lock-state internal-call ABI, no native lock inventory/ownership producer'
        if obj is not None:put(c,OBJECT+0x10,obj,4)
        if shadow is not None:put(c,SHADOW+0x10,shadow,4)
        out.append(c)
    return out

def original(c,words,decoded):
    machine=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);machine.ctl_set_cpu_model(ar.UC_CPU_ARM64_MAX)
    cells=memory(c['blocks']);pages={a&~0xfff for a in cells}|{pc&~0xfff for pc in words}
    for page in pages:machine.mem_map(page,0x1000)
    for pc,word in words.items():machine.mem_write(pc,word)
    for block in c['blocks']:machine.mem_write(block['address'],bytes.fromhex(block['data']))
    for reg,value in zip(GPR,c['registers'],strict=True):machine.reg_write(reg,value)
    for j in range(32):machine.reg_write(ar.UC_ARM64_REG_Q0+j,int.from_bytes(bytes.fromhex(c['initial_q'])[16*j:16*j+16],'little'))
    machine.reg_write(ar.UC_ARM64_REG_SP,c['sp']);machine.reg_write(ar.UC_ARM64_REG_NZCV,c['initial_nzcv']);machine.reg_write(ar.UC_ARM64_REG_PC,ENTRY)
    accesses=[];strict=[];pending=[];events=[];trace=[];status=missing=width=0;atomic_store=True
    def snapshot():return dict(x=[machine.reg_read(r)for r in GPR],sp=machine.reg_read(ar.UC_ARM64_REG_SP),pc=machine.reg_read(ar.UC_ARM64_REG_PC),
        nzcv=machine.reg_read(ar.UC_ARM64_REG_NZCV)>>28,q=b''.join(machine.reg_read(ar.UC_ARM64_REG_Q0+j).to_bytes(16,'little')for j in range(32)).hex())
    initial=snapshot()
    class Fault(Exception):pass
    def hook(_,access,address,n,value,user):
        nonlocal status,missing,width
        pc=machine.reg_read(ar.UC_ARM64_REG_PC)
        if any(address+j not in cells for j in range(n)):
            status=1 if access==uc.UC_MEM_READ else 2;missing=address;width=n;raise Fault()
        if access==uc.UC_MEM_READ:
            data=bytes(cells[address+j]for j in range(n));accesses.append(['r',pc,address,n,data.hex()]);machine.mem_write(address,data)
        else:
            if decoded[pc][0]=='casl'and not atomic_store:return
            data=(value&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,address));accesses.append(['w',pc,address,n,data.hex()])
    def unmapped(_,access,address,n,value,user):
        for page in range(address&~0xfff,((address+n-1)&~0xfff)+0x1000,0x1000):
            if page not in pages:machine.mem_map(page,0x1000);pages.add(page)
        return True
    machine.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,hook)
    machine.hook_add(uc.UC_HOOK_MEM_READ_UNMAPPED|uc.UC_HOOK_MEM_WRITE_UNMAPPED,unmapped)
    before=None
    for _ in range(3000):
        pc=machine.reg_read(ar.UC_ARM64_REG_PC);before=snapshot()
        if pc==NEXT:break
        if pc not in words:
            status=4;missing=pc;lr=machine.reg_read(ar.UC_ARM64_REG_LR)
            pending.append(dict(pc=lr-4,target=pc,arguments=[machine.reg_read(r)for r in GPR[:8]],return_pc=lr));break
        op,operands=decoded[pc];word=int.from_bytes(words[pc],'little');trace.append(pc)
        if op in('mrs','wfe'):
            kind=8 if op=='mrs'else 13;status=3;missing=word;events.append(dict(kind=kind,pc=pc,operand=word,known=False));break
        if op=='pacibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif op=='retab':machine.reg_write(ar.UC_ARM64_REG_PC,machine.reg_read(ar.UC_ARM64_REG_LR))
        else:
            if op=='casl':
                reg=int(operands.split(',')[0][1:]);address=machine.reg_read(GPR[int(operands.split('[')[1].split(']')[0][1:])])
                atomic_store=(machine.reg_read(GPR[reg])&0xffffffff)==int.from_bytes(bytes(cells[address+j]for j in range(4)),'little')
            try:machine.emu_start(pc,0,count=1)
            except Fault:break
            except uc.UcError:
                # A single BL can retire before Unicorn reports the unmapped
                # destination fetch. Preserve that actual callee PC/Frame.
                if machine.reg_read(ar.UC_ARM64_REG_PC)not in words:continue
                raise
    else:raise RuntimeError('finite unlock scope exhausted')
    if status:strict.append([status,before['pc'],missing,width])
    return dict(status=status,stop=before['pc'],strict=strict,pending=pending,frame=snapshot(),strict_before_frame=before,initial_frame=initial,
        instructions=len(trace),trace=trace,architecture_events=events,accesses=accesses,Device=[],
        blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']],
        target_saved_before_C=True,opaque_return_PAC_ABI=True,serialized_single_PE=True)

def prepare(c,parent,words,decoded,output):
    old=load(parent/(c['parent_case']+'-target.json.gz'));initial=memory(c['blocks']);original_input=next(x for x in load(parent/'inputs.json.gz')if x['name']==c['parent_case'])
    baseline=memory(original_input['blocks']);changed={p for p,v in initial.items()if baseline.get(p)!=v}
    for op,pc,address,n,data in old['accesses']:
        if op=='r':assert bytes(initial[address+j]for j in range(n))==bytes.fromhex(data),(c['name'],'prefix read changed',hex(pc),hex(address))
        else:initial.update(enumerate(bytes.fromhex(data),address))
    assert old['frame']['pc']==ENTRY
    f=old['frame'];raw=dict(c,entry=ENTRY,registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,
        blocks=[dict(address=p['address'],data=bytes(initial[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])
    compressed(output/(c['name']+'-callee-input.json.gz'),raw)
    save(output/(c['name']+'-prefix-proof.json'),dict(parent=c['parent_case'],reused_words=old['instructions'],changed_software_lock_bytes=len(changed),
        every_successful_read_identical=True,actual_callee_Frame=True,fetch_unmapped_before_Frame_used=False,old_caller_executed=0))
    suffix=original(raw,words,decoded);compressed(output/(c['name']+'-suffix-target.json.gz'),suffix)
    merged=dict(suffix,instructions=old['instructions']+suffix['instructions'],new_fetches=suffix['instructions'],trace=old['trace']+suffix['trace'],
        accesses=old['accesses']+suffix['accesses'],reused_prefix_words=old['instructions'])
    compressed(output/(c['name']+'-target.json.gz'),merged)

def reference(lib,c):
    cells=memory(c['blocks']);accesses=[];strict=[];calls=[];events=[];errors=[]
    @Read
    def read(_,pc,address,n,out):
        if any(address+j not in cells for j in range(n)):strict.append([1,pc,address,n]);return 0
        data=bytes(cells[address+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,address,n,data.hex()]);return 1
    @Write
    def write(_,pc,address,n,value):
        if any(address+j not in cells for j in range(n)):strict.append([2,pc,address,n]);return 0
        data=value.to_bytes(n,'little');cells.update(enumerate(data,address));accesses.append(['w',pc,address,n,data.hex()]);return 1
    @Action
    def action(_,kind,pc,operand,out):
        events.append(dict(kind=kind,pc=pc,operand=operand,known=False));strict.append([3,pc,operand,0]);return 0
    @Invoke
    def invoke(_,ptr,out):
        call=ptr.contents;calls.append(plain(call));out.contents.status=4;out.contents.stop=call.target;out.contents.missing=call.target;out.contents.returned=0
        strict.append([4,call.target,call.target,0]);return 0
    bus=Bus(None,read,read,write,action);r=Result()
    status=lib.upl_abort_object_unlock_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['profile'],invoke,None,C.byref(r))
    return dict(status=status,result=plain(r),accesses=accesses,strict=strict,calls=calls,architecture_events=events,errors=errors,
        blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Path('../../upl-abort-finish'))
    p.add_argument('--output',type=Path,default=Path('../../upl-object-unlock'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();a.output.mkdir(exist_ok=True,parents=True)
    assert(a.output/'experiment.json').exists();k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
    for lo,hi in [(0x802e72c,0x802e8ac),(0x81004fc,0x810050c)]:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    if not(a.output/'source.json').exists():save(a.output/'source.json',dict(build='21G93',kernel=str(a.kernel),words=[[pc,word.hex(),*decoded[pc]]for pc,word in words.items()],
        public_source='xnu10063.141.1 osfmk/kern/lock_rw.c:2117..2261; actual field offsets and masks from802E72C words',
        caller_return_boundary=hex(NEXT),native_CPU_and_lock_inventory_unknown=True,atomic_profile='explicit serialized single-PE ABI',PAC='opaque caller-return, no PAC data supplied'))
    inputs_path=a.output/'inputs.json.gz'
    if not inputs_path.exists():compressed(inputs_path,cases(a.parent))
    inputs=load(inputs_path)
    for c in inputs:
        if not(a.output/(c['name']+'-target.json.gz')).exists():prepare(c,a.parent,words,decoded,a.output)
    if a.targets_only:print([(c['name'],load(a.output/(c['name']+'-target.json.gz'))['new_fetches'])for c in inputs]);return
    out=a.output/a.reference_name;out.mkdir(exist_ok=True);library=out/'reference.so';d=Path(__file__).parent
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(d/(n+'.c'))for n in ['object_unlock','abort_finish','abort_range','error_completion']]+['-o',str(library)],capture_output=True,text=True)
    (out/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(library.resolve()));lib.upl_abort_object_unlock_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
    rows=[]
    for c in inputs:
        path=out/(c['name']+'-C.json.gz')
        if not path.exists():compressed(path,reference(lib,c))
        got=load(path);t=load(a.output/(c['name']+'-target.json.gz'));r=got['result'];caller=r['caller'];unlock=r['unlock'];boundary=t['stop']==NEXT
        assert not got['errors'],got['errors'];assert(got['status'],caller['stop'])==(0 if boundary else t['status'],t['stop']),(c['name'],'stop',caller,t['stop'])
        actual=[x for x in got['accesses']if not STACK<=x[2]<SP];expected=[x for x in t['accesses']if not STACK<=x[2]<SP]
        if actual!=expected:
            j=next((j for j,(x,y)in enumerate(zip(actual,expected))if x!=y),min(len(actual),len(expected)))
            save(out/(c['name']+'-difference.json'),dict(index=j,C=actual[max(0,j-2):j+5],original=expected[max(0,j-2):j+5],counts=[len(actual),len(expected)]));raise AssertionError((c['name'],'ordered access',j))
        gm,tm=memory(got['blocks']),memory(t['blocks']);assert all(v==tm[address]for address,v in gm.items()if not STACK<=address<SP),(c['name'],'complete nonprivate RAM')
        assert got['strict']==([]if boundary else t['strict']),(c['name'],'strict',got['strict'],t['strict'])
        assert got['architecture_events']==t['architecture_events'],(c['name'],'architecture')
        if unlock['pending']['target']:
            pending=unlock['pending'];target=t['pending'][-1]
            assert(pending['pc'],pending['target'],pending['return_pc'])==(target['pc'],target['target'],target['return_pc'])
            for j in range(8):
                if pending['defined_argument_mask']&(1<<j):assert pending['arguments'][j]==t['frame']['x'][j]
        retired=t['new_fetches']-(t['status']in(1,2,3));rows.append(dict(name=c['name'],status='PASS',new_retired_words=retired,
            stop=hex(t['stop']),missing=hex(t['strict'][0][2])if t['strict']else None,unlock_calls=r['unlock_calls'],
            previous=hex(unlock['previous']),next=hex(unlock['next']),returned_to_caller=boundary,ordered_nonprivate_accesses=len(actual)))
    checks=dict(status='PASS_REAL_VM_OBJECT_UNLOCK_AND_ABORT_CALLER',cases=len(rows),new_retired_original_words=sum(x['new_retired_words']for x in rows),rows=rows,
        old_caller_prefix_executed=0,native_TPIDR_supplied=False,native_lock_inventory_produced=False,successful_wakeup_or_callee_services=0)
    if(a.output/'raw-harness-initial-failure.json').exists():
        checks['failed_new_suffix_retired_words_reexecuted']=load(a.output/'software-last-reader-writer-wakeup-target.json.gz')['new_fetches']
    save(out/'checks.json',checks);print(checks)
if __name__=='__main__':main()
