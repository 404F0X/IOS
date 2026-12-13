"""One raw UC_TLB_CPU 16KiB leaf-remap/permission invalidation experiment."""
from __future__ import annotations
import argparse,inspect,json,struct
from pathlib import Path
import unicorn as uc
from unicorn import arm64_const as A
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
HERE=Path(__file__).resolve().parent
Q=HERE.parents[3]
CODE=0x100000;ROOT=0x200000;L2=0x204000;L3CODE=0x208000;L3DATA=0x20c000
VA=0x40000000;PA1=0x300000;PA2=0x304000;PAGE=0x4000
MARK1=0x123456789abcdef0;MARK2=0xfedcba9876543210
WRITE_CONTROL=0x1111222233334444;WRITE_FORBIDDEN=0xEEEEDDDDCCCCBBBB
# Real instructions; the exact SPTM action20 instruction is D50883E9.
WORDS=[0xf9400020, # LDR X0,[X1] -- fill original PA1 translation
       0xf9000062, # STR X2,[X3] -- change leaf to PA2 by actual guest store
       0xd5033a9f, # DSB ISHST
       0xf9400024, # LDR X4,[X1] -- no-invalidation stale-cache control
       0xd50883e9, # TLBI VAALE1IS,X9
       0xd5033b9f, # DSB ISH
       0xd5033fdf, # ISB
       0xf9400026, # LDR X6,[X1] -- must resolve new PA2
       0xf9000067, # STR X7,[X3] -- same PA2 leaf, now EL1 read-only
       0xd5033a9f, # DSB ISHST
       0xf9000028, # STR X8,[X1] -- stale RW permission control
       0xd5033a9f, # DSB ISHST
       0xd50883e9, # TLBI VAALE1IS,X9
       0xd5033b9f, # DSB ISH
       0xd5033fdf, # ISB
       0xf900002a] # STR X10,[X1] -- must raise permission fault
ENCODINGS=dict(scr_el3=(3,6,1,1,0),hcr_el2=(3,4,1,1,0),tcr_el1=(3,0,2,0,2),ttbr0_el1=(3,0,2,0,0),ttbr1_el1=(3,0,2,0,1),mair_el1=(3,0,10,2,0),sctlr_el1=(3,0,1,0,0),esr_el1=(3,0,5,2,0),far_el1=(3,0,6,0,0),elr_el1=(3,0,4,0,1))
def save(path,data):path.write_text(json.dumps(data,indent=2)+'\n')
def rid(j):return A.UC_ARM64_REG_X0+j if j<29 else A.UC_ARM64_REG_FP if j==29 else A.UC_ARM64_REG_LR
def probe(out):
 out.mkdir(parents=True,exist_ok=True);target=out/'result.json'
 if target.exists():return json.loads(target.read_text())
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);raw=b''.join(struct.pack('<I',v)for v in WORDS)
 decoded=[dict(pc=i.address,word=bytes(i.bytes).hex(),mnemonic=i.mnemonic,operands=i.op_str)for i in cs.disasm(raw,CODE)]
 assert len(decoded)==len(WORDS)and all(decoded[j]['mnemonic']=='tlbi'and decoded[j]['operands']=='vaale1is, x9'for j in(4,12))
 # 39-bit VA (three walk levels),16KiB TG0, inner-shareable WBWA walks,40-bit PA,TTBR1 disabled.
 tcr=25|(1<<8)|(1<<10)|(3<<12)|(2<<14)|(25<<16)|(1<<23)|(1<<30)|(2<<32)
 registers=dict(scr_el3=0x501,hcr_el2=0x80000000,tcr_el1=tcr,ttbr0_el1=ROOT,ttbr1_el1=0,mair_el1=0xff,sctlr_el1=0x30d01805)
 slot=L3DATA+((VA>>14)&0x7ff)*8;rw=PA2|0x703;ro=rw|0x80
 x={0:0,1:VA,2:rw,3:slot,4:0,6:0,7:ro,8:WRITE_CONTROL,9:VA>>12,10:WRITE_FORBIDDEN}
 pages={a:bytearray(PAGE)for a in(CODE,ROOT,L2,L3CODE,L3DATA,PA1,PA2)};pages[CODE][:len(raw)]=raw
 def put(a,v):base=a&~(PAGE-1);struct.pack_into('<Q',pages[base],a-base,v)
 put(ROOT,L2|3);put(L2,L3CODE|3);put(L2+((VA>>25)&0x7ff)*8,L3DATA|3)
 for pa in(CODE,ROOT,L2,L3CODE,L3DATA):put(L3CODE+((pa>>14)&0x7ff)*8,pa|0x703)
 put(slot,PA1|0x703);put(PA1,MARK1);put(PA2,MARK2)
 source=dict(experiment='real VAALE1IS single-PE cached16KiB leaf and permission invalidation',version=uc.__version__,package=uc.__file__,CPU_model='UC_CPU_ARM64_MAX',TLB_mode=uc.UC_TLB_CPU,ctl_set_tlb_mode_source=inspect.getsource(uc.Uc.ctl_set_tlb_mode),code=decoded,registers=registers,PSTATE=0x3c5,GPR=x,table_pages=[ROOT,L2,L3CODE,L3DATA],leaf_slot=slot,initial_leaf=PA1|0x703,replacement_RW=rw,replacement_RO=ro,PA_markers={str(PA1):MARK1,str(PA2):MARK2},physical_pages={str(a):bytes(v).hex()for a,v in pages.items()},software_TLB_flush=False,high_VA_alias=False,old_guest_scopes_reexecuted=0)
 save(out/'input.json',source)
 u=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);u.ctl_set_tlb_mode(uc.UC_TLB_CPU)
 for a,data in pages.items():u.mem_map(a,PAGE);u.mem_write(a,bytes(data))
 for name,value in registers.items():u.cpr_write(*ENCODINGS[name],value)
 u.reg_write(A.UC_ARM64_REG_PSTATE,0x3c5)
 for j,value in x.items():u.reg_write(rid(j),value)
 events=[];trace=[];accesses=[];invalid=[];exceptions=[];error=None;reason=None;address_causality=None
 def frame():return dict(pc=u.reg_read(A.UC_ARM64_REG_PC),x={str(j):u.reg_read(rid(j))for j in x},PSTATE=u.reg_read(A.UC_ARM64_REG_PSTATE),registers={k:u.cpr_read(*v)for k,v in ENCODINGS.items()})
 def code(_,pc,n,user):
  nonlocal reason,address_causality
  if pc==CODE+8*4:
   observed=[u.reg_read(rid(j))for j in(0,4,6)];address_causality=observed==[MARK1,MARK1,MARK2]
   if observed[0]!=MARK1:reason='initial mapping did not return PA1 marker'
   elif observed[1]!=MARK1:reason='pre-TLBI control already sees changed mapping; no cached-stale translation to distinguish TLBI effect'
   elif observed[2]!=MARK2:reason='TLBI did not expose PA2 mapping'
   if reason:u.emu_stop();return
  row=dict(decoded[(pc-CODE)//4],before=frame());trace.append(row)
  if row['mnemonic']in('tlbi','dsb','isb'):events.append(dict(pc=pc,mnemonic=row['mnemonic'],word=row['word'],operand=u.reg_read(rid(9))if row['mnemonic']=='tlbi'else None))
 def memory(_,kind,a,n,value,user):accesses.append(dict(pc=u.reg_read(A.UC_ARM64_REG_PC),mode='r'if kind==uc.UC_MEM_READ else'w',physical_address=a,bytes=n,value=value if kind==uc.UC_MEM_WRITE else int.from_bytes(u.mem_read(a,n),'little')))
 def bad(_,kind,a,n,value,user):invalid.append(dict(pc=u.reg_read(A.UC_ARM64_REG_PC),kind=kind,address=a,bytes=n,value=value));return False
 def interrupt(_,number,user):exceptions.append(dict(interrupt=number,frame=frame()));u.emu_stop()
 u.hook_add(uc.UC_HOOK_CODE,code);u.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,memory);u.hook_add(uc.UC_HOOK_MEM_INVALID,bad);u.hook_add(uc.UC_HOOK_INTR,interrupt)
 try:u.emu_start(CODE,CODE+len(raw),count=64)
 except uc.UcError as exc:error=dict(type=type(exc).__name__,message=str(exc),errno=exc.errno,frame=frame())
 end=frame();final_leaf=int.from_bytes(u.mem_read(slot,8),'little');data=[int.from_bytes(u.mem_read(a,8),'little')for a in(PA1,PA2)]
 fault_pc=CODE+15*4;permission_control=any(a['mode']=='w'and a['pc']==CODE+10*4 and a['physical_address']==PA2 and a['value']==WRITE_CONTROL for a in accesses)
 forbidden_committed=data[1]==WRITE_FORBIDDEN
 permission_fault=bool(exceptions or error)and bool(trace)and trace[-1]['pc']==fault_pc and not forbidden_committed
 if reason:status='INCONCLUSIVE_NO_TLBI_DISCRIMINATION'if 'pre-TLBI'in reason else'FAIL'
 elif error and not permission_fault:status='UNSUPPORTED_OR_CPU_FAILURE';reason=error['message']
 elif address_causality and permission_control and permission_fault and data==[MARK1,WRITE_CONTROL]:status='PASS_OBSERVABLE_LOCAL_TLBI';reason='stale PA1 before TLBI, PA2 after actual VAALE1IS; stale RW control commits, post-TLBI RO store faults'
 else:status='FAIL';reason='actual instruction stream did not demonstrate requested address/permission effects'
 result=dict(status=status,reason=reason,source=source,trace=trace,architecture_issue_events=events,accesses=accesses,invalid=invalid,exceptions=exceptions,error=error,final_frame=end,final_leaf=final_leaf,final_PA_values=data,address_causality=address_causality,permission_control=permission_control,permission_fault=permission_fault,forbidden_store_committed=forbidden_committed,actual_instruction_issue_count=sum(e['mnemonic']=='tlbi'for e in events),software_TLB_flush=False,native_hardware_completion=False,other_PEs_or_DMA=False,old_guest_scopes_reexecuted=0)
 save(target,result);return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-tlbi-cpu-probe');a=p.parse_args();r=probe(a.output.resolve());print(json.dumps({k:r[k]for k in('status','reason','address_causality','permission_control','permission_fault','actual_instruction_issue_count','final_PA_values')},indent=2))
if __name__=='__main__':main()
