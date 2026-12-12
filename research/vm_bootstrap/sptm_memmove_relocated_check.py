"""Actual relocated memmove helpers on the existing MMU/full438 ancestor.

This module also exports a raw-helper original/live-C harness. No saved target
RAM, key bank or completed Frame is supplied to the independent C path.
"""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
from types import SimpleNamespace
import sptm_main_bootargs_check as boot
from sptm_loader_backing import LoaderBacking,Unbacked
from vnode_reference_check import U,Call,Bus,Read,Write,Action,Invoke,load,save,compressed
fixups=boot.fixups;HERE=boot.HERE;Q=boot.Q;M=(1<<64)-1
Result=boot.Result

def bind(c):
    w,d,receipt=fixups.bind(c);reader=LoaderBacking(c['plan'])
    cs=fixups.main.image.vr.Cs(fixups.main.image.vr.CS_ARCH_ARM64,fixups.main.image.vr.CS_MODE_ARM)
    ranges=c.get('helper_ranges',[[0x6bb30,0x6bdfc],[0x6dc28,0x6dc4c]])
    try:
        for lo,hi in ranges:
            data=reader.read(fixups.pa(c,lo),hi-lo)
            for inst in cs.disasm(data,fixups.base(c)+lo):w[inst.address]=bytes(inst.bytes);d[inst.address]=(inst.mnemonic,inst.op_str)
    finally:reader.close()
    receipt.update(helper_ranges=ranges,words=[[pc,word.hex(),*d[pc]]for pc,word in sorted(w.items())])
    return w,d,receipt

def caller_frame(c,x,sp,nzcv,q=None):
    abi=c['helper_abi'];values=list(x)
    for n,value in abi.get('x',{}).items():values[int(n)]=value
    return dict(x=values,sp=abi.get('sp',sp),nzcv=abi.get('nzcv',nzcv),
                q=abi.get('q',q if q is not None else bytes(512).hex()),pc=abi['entry'])

def declare_raw(reader,c):
    for block in c.get('helper_blocks',[]):reader.write(block['address'],bytes.fromhex(block['data']))

def original(c,parent,out,*,bind_fn=bind):
    """Resume only this original's own ancestor; run new raw-helper words."""
    text=inspect.getsource(fixups.original)
    marker="f=copy.deepcopy(parent['frame']);regs=parent['architecture']['registers'];w,d,_=bind(c)"
    addition="""f=copy.deepcopy(parent['frame']);regs=parent['architecture']['registers'];w,d,_=bind(c)
 declare_raw(reader,c)
 caller=caller_frame(c,f['x'],f['sp'],f['nzcv']>>28,f.get('q'))
 f.update(caller);f['PSTATE']=(f['PSTATE']&~(15<<28))|(caller['nzcv']<<28)"""
    assert marker in text;text=text.replace(marker,addition)
    text=text.replace("u.reg_write(A.UC_ARM64_REG_SP,f['sp']);u.reg_write(A.UC_ARM64_REG_PC,f['pc'])", "u.reg_write(A.UC_ARM64_REG_SP,f['sp']);u.reg_write(A.UC_ARM64_REG_PC,f['pc'])\n for j in range(32):u.reg_write(A.UC_ARM64_REG_Q0+j,int.from_bytes(bytes.fromhex(f['q'])[j*16:j*16+16],'little'))")
    text=text.replace('boundary=base(c)+0x73670',"boundary=c['helper_abi']['ret']")
    lo=text.index('   inst=instructions[pc];operands=')
    hi=text.index('   if access==uc.UC_MEM_READ:',lo)
    text=text[:lo]+"""   inst=instructions[pc];operands=[op.mem for op in inst.operands if op.type==3]
   if operands:
    assert len(operands)==1;mem=operands[0];assert not mem.index
    name=inst.reg_name(mem.base)
    # Pre/post-index hooks use the actual before-instruction Frame, because
    # some Unicorn hooks observe a base already changed by writeback.
    start=before['sp']if name=='sp'else before['x'][29 if name=='fp'else 30 if name=='lr'else int(name[1:])]
    virtual=(start+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M
   else:
    literal=[op.imm for op in inst.operands if op.type==2]
    assert inst.mnemonic.startswith('ldr')and len(literal)==1
    virtual=(literal[0]+beat)&M
   beat+=0 if inst.mnemonic=='ldsetl'else n
   physical,path=translate(virtual);assert physical==a,(hex(pc),hex(virtual),hex(physical),hex(a))
"""+text[hi:]
    text=text.replace("if op in('pacibsp','pacia1716'):","if op in('pacibsp','pacia1716','retab','retaa'):")
    text=text.replace("kind=17 if op=='pacibsp'else 16;target=u.reg_read(rid(30 if kind==17 else 17));modifier=u.reg_read(A.UC_ARM64_REG_SP)if kind==17 else u.reg_read(rid(16))", "kind=c.get('helper_action_kinds',{}).get(op,19 if op in('retab','retaa')else 17 if op=='pacibsp'else 16);target=u.reg_read(rid(17 if op=='pacia1716'else 30));modifier=u.reg_read(rid(16))if op=='pacia1716'else u.reg_read(A.UC_ARM64_REG_SP)")
    text=text.replace("if event:event['value']=u.reg_read(rid(30 if event['kind']==17 else 17));events.append(event)","if event:event['value']=u.reg_read(A.UC_ARM64_REG_PC)if op in('retab','retaa')else u.reg_read(rid(17 if op=='pacia1716'else 30));events.append(event)")
    marker=" def bad(_,kind,a,n,value,user):invalid.append(dict(kind=kind,pc=u.reg_read(A.UC_ARM64_REG_PC),address=a,width=n));return False"
    replacement=""" def bad(_,kind,a,n,value,user):
  if kind in(uc.UC_MEM_READ_UNMAPPED,uc.UC_MEM_WRITE_UNMAPPED):
   reader.read(a,n)
   page=a&~0xfff;u.mem_map(page,0x1000)
   for offset in range(page,page+0x1000):
    try:data=reader.read(offset,1)
    except Unbacked:continue
    u.mem_write(offset,data)
   return True
  invalid.append(dict(kind=kind,pc=u.reg_read(A.UC_ARM64_REG_PC),address=a,width=n));return False"""
    assert marker in text;text=text.replace(marker,replacement)
    # A reached raw boundary is not necessarily a BL callee. In particular
    # checked-memmove oversize branches directly to6DC4C.
    marker="strict.append([4,pc,pc,0]);pending.append(dict(pc=main.oracle.original_callsite(trace,d,u.reg_read(rid(30))),target=pc,return_pc=u.reg_read(rid(30)),arguments=[u.reg_read(rid(j))for j in range(8)]));break"
    assert marker in text;text=text.replace(marker,"strict.append([4,pc,pc,0]);break")
    ns=dict(vars(fixups));ns.update(bind=bind_fn,caller_frame=caller_frame,declare_raw=declare_raw)
    exec(compile(text,__file__+':relocated-original-helper','exec'),ns)
    return ns['original'](c,parent,out)

def sync_cpu_write(domain,reader,physical,data):
    """Mirror a known C-owned physical write; never install a high-VA alias."""
    cpu=domain.cpu;regions=list(cpu.mem_regions())
    first=physical&~0xfff;last=(physical+len(data)+0xfff)&~0xfff
    for page in range(first,last,0x1000):
        if not any(lo<=page and page+0xfff<=hi for lo,hi,_ in regions):cpu.mem_map(page,0x1000)
    cpu.mem_write(physical,data)

def live_context(ctx,c,*,bind_fn=bind,extra_action=None):
    """Create a helper Bus on the independent C ancestor's own live recipient.

    extra_action(kind,pc,operand,outp,h) may implement another explicitly
    declared architecture operation. Unknown actions remain strict.
    """
    reader=ctx['reader'];domain=ctx['domain'];words,decoded,_=bind_fn(c)
    domain.main_words.update(words);domain.main_decoded.update(decoded)
    declare_raw(reader,c)
    p=ctx['main_result'];frame=caller_frame(c,p.x,p.sp,p.nzcv)
    accesses=[];translated=[];strict=[];events=[];calls=[];errors=[]
    h=dict(ctx,helper_frame=frame,helper_words=words,helper_decoded=decoded,
           helper_accesses=accesses,helper_translated=translated,helper_strict=strict,
           helper_events=events,helper_calls=calls,helper_errors=errors)
    def translate(address,n):
        physical,path=fixups.mmu.tables.walk(reader,domain.regs['ttbr1_el1'if address>>63 else'ttbr0_el1'],address)
        if physical is None:raise Unbacked(address,n,'actual C-produced page-table entry missing')
        return physical,path
    @Read
    def read(_,pc,address,n,out):
        physical=address
        try:physical,path=translate(address,n);data=reader.read(physical,n)
        except Unbacked as e:strict.append([1,pc,physical,n,str(e)]);return 0
        out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,address,n,data.hex()]);translated.append(dict(mode='r',pc=pc,VA=address,PA=physical,bytes=n,path=path));return 1
    @Write
    def write(_,pc,address,n,value):
        physical=address
        try:
            physical,path=translate(address,n);data=(value&((1<<(8*n))-1)).to_bytes(n,'little');reader.write(physical,data);sync_cpu_write(domain,reader,physical,data)
        except Unbacked as e:strict.append([2,pc,physical,n,str(e)]);return 0
        accesses.append(['w',pc,address,n,data.hex()]);translated.append(dict(mode='w',pc=pc,VA=address,PA=physical,bytes=n,path=path));return 1
    @Action
    def action(_,kind,pc,operand,out):
        modifier=out[0]
        try:
            if kind in(16,17):out[0]=domain.pac(kind,pc,operand,modifier);events.append(copy.deepcopy(domain.pac_events[-1]))
            elif kind in(18,19):
                assert decoded[pc][0]in('retab','retaa');u=domain.cpu;u.reg_write(fixups.rid(30),operand);u.reg_write(fixups.A.UC_ARM64_REG_SP,modifier);u.emu_start(pc,0,count=1);out[0]=u.reg_read(fixups.A.UC_ARM64_REG_PC)
                events.append(dict(kind=kind,pc=pc,word=int.from_bytes(words[pc],'little'),operand=operand,modifier=modifier,value=out[0],execution='actual original Unicorn PAuth instruction'))
            elif extra_action is not None:return int(bool(extra_action(kind,pc,operand,out,h)))
            else:raise ValueError('unknown helper architecture action '+str(kind))
            return 1
        except Exception as e:errors.append(str(e));strict.append([3,pc,int.from_bytes(words[pc],'little'),0]);return 0
    @Invoke
    def invoke(_,p,out):
        call=p.contents;calls.append(fixups.main.image.vr.pl.serial(call));out.contents.status=4;out.contents.stop=call.target;out.contents.missing=call.target;return 0
    h.update(helper_bus=Bus(None,read,read,write,action),helper_callbacks=(read,write,action,invoke),helper_invoke=invoke,
             helper_defined_mask=ctx['main_defined_mask']|sum(1<<int(n)for n in c['helper_abi'].get('x',{})))
    return h

def finish(h,result):
    strict=h['helper_strict']
    if result.status and not strict:strict.append([result.status,result.stop,result.missing,result.width])
    return dict(result=fixups.main.image.vr.pl.serial(result),defined_mask=h['helper_defined_mask'],
                errors=h['helper_errors'],strict=strict,calls=h['helper_calls'],
                accesses=h['helper_accesses'],translated_accesses=h['helper_translated'],architecture_events=h['helper_events'],
                standard_pauth_keys={n:h['domain'].cpu.cpr_read(*enc)for n,enc in fixups.mmu.prior.KEY_ENCODINGS.items()},
                overlays=h['reader'].state()['overlays'],target_RAM_or_Frame_imported=False)

def reference(lib,c,stages,out,*,call=None,bind_fn=bind,extra_action=None):
    mainlib=fixups.build(out/'main');parentlib=fixups.mmu.build(out/'ancestor')
    def run(ctx):
        h=live_context(ctx,c,bind_fn=bind_fn,extra_action=extra_action)
        if call is not None:return finish(h,call(h))
        f=h['helper_frame'];r=Result();x=(U*31)(*f['x']);q=(U*64)(*struct.unpack('<64Q',bytes.fromhex(f['q'])))
        lib.vm_sptm_memmove_at_reference(C.byref(h['helper_bus']),fixups.base(c),f['pc'],x,q,f['sp'],f['nzcv'],c['helper_abi']['ret'],8,h['helper_invoke'],None,C.byref(r))
        return finish(h,r)
    return fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run)

def build(out):
    lib=boot.build(out)
    lib.vm_sptm_memmove_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
    lib.vm_sptm_memmove_at_reference.restype=C.c_int
    return lib

def cases():
    base=boot.fixture();B=fixups.base(base);src_pa=base['plan']['memory_map']['DeviceTree'][0]+0x1000;dst_pa=src_pa+0x1000
    src=(src_pa-base['fields']['phys_base']+base['fields']['virt_base'])&M;dst=(dst_pa-base['fields']['phys_base']+base['fields']['virt_base'])&M
    rows=[];q=struct.pack('<64Q',*[(0x1234500000000000+j*0x01020304050607)&M for j in range(64)]).hex()
    for name,entry,n,cap,known in [('checked-8-byte',0x6dc30,8,8,8),('veneer-17-byte',0x6dc28,17,0x55,17),('direct-missing-source-byte',0x6bb30,17,0x55,9),('checked-oversize',0x6dc30,17,16,17)]:
        c=copy.deepcopy(base);x={str(j):(0x4455000000000000+j*0x01010101)&M for j in range(31)}
        x.update({'0':dst,'1':src,'2':n,'3':cap,'30':B+0x736b8})
        c.update(name=name,helper_abi=dict(entry=B+entry,ret=B+0x736b8,x=x,q=q,nzcv=0xa),
                 helper_blocks=[dict(address=src_pa,data=bytes((0x31+19*j)&255 for j in range(known)).hex()),dict(address=dst_pa,data=(b'\xa5'*64).hex())],
                 helper_input_scope='explicit raw helper ABI after independently produced full438/MMU ancestor',native_boot_admission=False)
        rows.append(c)
    return rows

def compare(c,target,got,out):
    own=got['continuation']['continuation'];r=own['result'];errors=list(own['errors'])
    for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
        if target[key]!=own[key]:errors.append(key)
    if target['strict']!=own['strict']:errors.append('strict')
    frame=target['strict_before_frame']if target['status']in(1,2)else target['frame']
    wrong=[j for j in range(31)if frame['x'][j]!=r['x'][j]]
    if wrong:errors.append('all raw-defined GPRs '+str(wrong))
    if(frame['pc'],frame['sp'],frame['nzcv'])!=(r['pc'],r['sp'],r['nzcv']):errors.append('PC/SP/NZCV')
    if bytes.fromhex(frame['q'])!=struct.pack('<64Q',*r['q']):errors.append('all raw SIMD')
    if(target['status'],target['stop'])!=(r['status'],r['stop']):errors.append('status/boundary')
    row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=target['newly_executed_words'],
             stop=hex(target['stop']),original_status=target['status'],ordered_accesses=len(target['accesses']),
             PAuth_events=len(target['architecture_events']),store_bytes=r['store_bytes'],
             strict=target['strict'],mutable_physical_bytes=sum(len(s['data'])//2 for s in target['overlays']))
    save(out/(c['name']+'-difference.json'),dict(**row,original_frame=frame,C_result=r,wrong_GPRs=wrong));return row

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-memmove-relocated'/'mapped-dt');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args()
    out=a.output.resolve();assert out.is_dir(),'root-provided Q-to-G directory required'
    if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
        hypothesis='relocated raw memmove under actual original full438/MMU and independent C ancestor matches small scalar copies, partial faults and checked bounds with real PACIBSP/RETAB',
        expected='8B and17B copy exact; missing source retains retired8B and all before-fault architecture; oversize stops6DC4C; own roots/key banks and every defined GPR/SIMD/event/read/write agree',
        reject='guest ancestor rerun, target Frame/RAM/keys supplied to C, highVA alias, fake auth, lost partial state or effective-address annotation from postindexed mutated register',
        native_boot_admission=False,old_passed_guest_scopes_reexecuted=0))
    items=cases();ip=out/'inputs.json.gz'
    if not ip.exists():compressed(ip,items)
    assert load(ip)==items
    stages,parent=boot.replay_prefix(items[0],out)
    targets=[]
    for c in items:
        caseout=out/c['name'];caseout.mkdir(exist_ok=True);path=caseout/'target.json.gz'
        if path.exists():target=load(path)
        else:
            _,_,source=bind(c);save(caseout/'source.json',source);target=original(c,parent,caseout);compressed(path,target)
        targets.append(target);print(dict(name=c['name'],new_words=target['newly_executed_words'],stop=hex(target['stop']),strict=target['strict']),flush=True)
    if a.targets_only:return
    co=out/a.reference_name;lib=build(co);checks=[]
    for c,target in zip(items,targets):
        path=co/(c['name']+'-C.json.gz')
        if not path.exists():compressed(path,reference(lib,c,stages,co))
        checks.append(compare(c,target,load(path),co))
    result=dict(status='PASS_SPTM_MEMMOVE_RELOCATED'if all(not r['errors']for r in checks)else'FAIL',cases=checks,
                new_original_words=sum(c['new_original_words']for c in checks),reused_original_ancestor_words=24945+7289,
                old_guest_scopes_reexecuted=0,C_independently_recomputes_MMUPAuthFull438=True,target_state_imported_into_C=False)
    save(co/'checks.json',result);save(out/'checks.json',result);print(result)
    if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
