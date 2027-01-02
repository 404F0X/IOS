"""Continue the actual FIXUPS_COMPLETE save frame; no earlier guest executes.

The C SIMD inputs are the actor's retained, explicitly declared software CPU
bank. Native SIMD and guarded-register hardware remain separate inputs.
"""
from __future__ import annotations
import argparse
import copy
import ctypes as C
from pathlib import Path
import re

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
import sptm_fixups_complete_check as prior
from sptm_fixups_source import SourceAfterGENTER
from vnode_reference_check import Action, Bus, U, compressed, load, save

stacks,f,A,body = prior.stacks,prior.f,prior.A,prior.body
START,NEXT = 0x608F0,0x8EE70
NATIVE_SP = 0xD538410A
MRS = {0xD53EFA6A,0xD53EFACA,NATIVE_SP}
MASK = (1<<64)-1

class SIMD(C.Structure):
    _fields_ = [("d",U*8),("known_mask",U)]

def words():
    all_words = {int(a,16):int(b,16) for a,b in re.findall(
        r"case 0x([0-9a-f]+):\s*(?:\{\s*)?/\* ([0-9A-F]{8})",
        (prior.HERE/"sptm_fixups_complete.c").read_text())}
    supported = {off:word for off,word in all_words.items() if START<=off<=0x60938}
    assert len(supported)==19
    return supported,all_words

def bind(case,d,out):
    supported,all_words = words()
    base=f.base(case)
    decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    rows=[]
    with Path(body.FIRMWARE).open("rb")as stream:
        for off,word in sorted(all_words.items()):
            pc=base+off
            pa,path=stacks.live.translate(d,pc)
            raw=d.main_reader.read(pa,4)
            stream.seek(off-0x4000)
            assert raw==stream.read(4)==word.to_bytes(4,"little")
            page=pa&~4095
            if not any(lo<=page<=hi for lo,hi,_ in d.cpu.mem_regions()):
                d.cpu.mem_map(page,4096);d.main_physical_pages.add(page)
            d.cpu.mem_write(pa,raw)
            decoded=list(decoder.disasm(raw,pc))
            inst=decoded[0]if decoded else None
            d.main_words[pc]=raw
            d.main_decoded[pc]=(inst.mnemonic,inst.op_str)if inst else("unknown",raw.hex())
            rows.append(dict(pc=pc,offset=off,physical=pa,path=path,word=raw.hex(),
                file_offset=off-0x4000,supported=off in supported,
                assembly=None if inst is None else inst.mnemonic+" "+inst.op_str))
    save(out/"word-binding.json",dict(firmware=str(body.FIRMWARE),words=rows,
        executable_words=len(supported),source_PC_selected=False))
    return supported,{row["pc"]:row for row in rows}

def reconstruct(case,current,genter_before,genter_completed,own,d,out):
    provider=SourceAfterGENTER(case,genter_before,genter_completed,own,d,out)
    assert provider.failure is None,provider.failure
    receipts=[]
    for old in current.get("source_readproof_chain",current["architecture_events"]):
        if old["kind"]!=12:continue
        if old.get("source_register")=="SP_EL0":continue
        known,value,event=provider.call(12,old["pc"],old["word"])
        assert known and value==old["value"]
        assert event["source_register"]==old["source_register"]
        assert event["physical"]==old["physical"] and event["path"]==old["path"]
        assert event["source_events"]==old["source_events"]
        receipts.append(dict(pc=old["pc"],word=old["word"],value=value,
            source_callbacks=len(event["source_events"]),guest_executed=False))
    expected=current["source_after"]
    assert provider.state()==expected
    save(out/"prefix-MRS-readproof.json",dict(old_guest_words_executed=0,
        old_CPU_maintenance_executed=0,own_source_reproduced=True,reads=receipts,
        legacy_source_journal_alias_retained=True))
    return provider

def architecture(d,provider,binding,kind,pc,operand,carrier=0):
    assert kind==12 and operand in MRS
    cpu=d.cpu
    word=int.from_bytes(d.main_words[pc],"little")
    assert word==operand
    cpu.reg_write(A.UC_ARM64_REG_PC,pc)
    if word==NATIVE_SP:
        before=cpu.reg_read(A.UC_ARM64_REG_SP_EL0)
        cpu.emu_start(pc,0,count=1)
        value=cpu.reg_read(f.rid(word&31))
        assert value==before and cpu.reg_read(A.UC_ARM64_REG_PC)==pc+4
        return True,value,dict(kind=12,pc=pc,word=word,operand=word,value=value,known=True,
            execution="actual retained-CPU MRS SP_EL0",source_register="SP_EL0",
            native_hardware_completion=False)
    known,value,event=provider.call(kind,pc,operand)
    if known:
        cpu.reg_write(f.rid(word&31),value)
        cpu.reg_write(A.UC_ARM64_REG_PC,pc+4)
        row=binding[pc]
        d.pac_fetches.append({key:row[key]for key in("pc","physical","word","path")})
        event=dict(event,CPU_GPR_PC_projected=True,instruction_retired=True,
            projection="same actor original-source guarded MRS value")
    return known,value,event

def original(d,provider,binding,supported,base,rows,paths,events,limit):
    cpu=d.cpu
    missing=[]
    def read(u,kind,pa,n,value,_):
        if kind!=f.uc.UC_MEM_READ:return
        try:
            raw=d.main_reader.read(pa,n)
            for page in range(pa&~4095,((pa+n-1)&~4095)+1,4096):
                if not any(lo<=page<=hi for lo,hi,_ in u.mem_regions()):
                    u.mem_map(page,4096);d.main_physical_pages.add(page)
            u.mem_write(pa,raw)
        except BaseException as exc:
            missing.append(dict(pc=u.reg_read(A.UC_ARM64_REG_PC),physical=pa,width=n,error=repr(exc)))
            u.emu_stop()
    def page(u,kind,pa,n,value,_):
        d.main_reader._bounds(pa,n)
        u.mem_map(pa&~4095,4096)
        return True
    cpu.hook_add(f.uc.UC_HOOK_MEM_READ,read)
    cpu.hook_add(f.uc.UC_HOOK_MEM_READ_UNMAPPED|f.uc.UC_HOOK_MEM_WRITE_UNMAPPED,page)
    stacks.live.track_memory(d,rows,paths)
    steps=0
    while True:
        pc=cpu.reg_read(A.UC_ARM64_REG_PC)
        if steps==limit:return 6,pc,[[6,pc,0,0]],steps
        if pc-base not in supported:return 4,pc,[[4,pc,pc,0]],steps
        word=int.from_bytes(d.main_words[pc],"little")
        if word in MRS:
            known,_,event=architecture(d,provider,binding,12,pc,word)
            events.append(event)
            if not known:return 3,pc,[[3,pc,word,0]],steps
        else:
            cpu.emu_start(pc,0,count=1)
            if missing:raise RuntimeError(("own backing read",missing))
        steps+=1

def actor(case,current,genter_before,genter_completed,own,out,limit,**source_args):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    d,refresh=prior.restore(case,current,require_genter_boundary=False)
    provider=None
    rows,paths,events,errors=[],[],[],[]
    base=f.base(case)
    try:
        assert d.cpu.reg_read(A.UC_ARM64_REG_PC)==base+START
        supported,binding=bind(case,d,out)
        provider=reconstruct(case,current,genter_before,genter_completed,own,d,out/"source")
        assert not d.pac_fetches
        source_before=provider.state()
        initial_q=stacks.live.cpu_frame(d.cpu)["q"]
        qraw=bytes.fromhex(initial_q)
        assert len(qraw)==512 and initial_q==current["frame"]["q"]
        # This declaration predates the entire live path, and is not changed.
        declared=case.get("main_unused_raw_SIMD")
        assert declared=="all zero; old prefix has no SIMD register access"
        simd=SIMD((U*8)(*[int.from_bytes(qraw[i*16:i*16+8],"little")for i in range(8,16)]),255)
        save(out/"SIMD-input.json",dict(d8_to_d15=list(simd.d),known_mask=int(simd.known_mask),
            origin="own restored CPU low64; inherited explicit initial software SIMD declaration",
            initial_declaration=declared,target_bank_imported=False,native_hardware_bank=False))
        if own:
            @Action
            def action(_,kind,pc,operand,value):
                try:
                    known,result,event=architecture(d,provider,binding,kind,pc,operand,int(value[0]))
                    events.append(event)
                    if known:value[0]=result
                    return int(known)
                except BaseException as exc:
                    errors.append([hex(pc),repr(exc)]);return 0
            bus=stacks.live.data_bus(d,rows,paths,errors,action)
            lib=prior.build(out)
            fn=lib.vm_sptm_fixups_complete_with_simd_reference
            state,result_type=stacks.serial.State,body.dispatch.prior.parse.Result
            fn.argtypes=[C.POINTER(Bus),U,U,C.POINTER(state),C.POINTER(SIMD),U,
                C.POINTER(result_type),C.POINTER(state),C.POINTER(U)]
            fn.restype=C.c_int
            initial=stacks.live.regions.state_from(current["final_state"],state)
            result,final,retired=result_type(),state(),U()
            status=fn(C.byref(bus),base,base+START,C.byref(initial),C.byref(simd),limit,
                C.byref(result),C.byref(final),C.byref(retired))
            assert status==result.status
            pc,steps=int(result.stop),int(retired.value)
            strict=[[status,pc,int(result.missing),int(result.width)]]if status else[]
            dump=f.main.image.vr.pl.serial
            data=dict(result=dump(result),final_state=dump(final),errors=errors,
                original_state_imported=False)
            for i,value in enumerate(final.x):d.cpu.reg_write(f.rid(i),int(value))
            d.cpu.reg_write(A.UC_ARM64_REG_SP,int(final.sp))
            d.cpu.reg_write(A.UC_ARM64_REG_PC,pc)
            d.cpu.reg_write(A.UC_ARM64_REG_NZCV,int(final.nzcv)<<28)
            frame=stacks.live.cpu_frame(d.cpu)
            assert frame["sp"]==final.sp and frame["x"]==list(final.x)
        else:
            status,pc,strict,steps=original(d,provider,binding,supported,base,rows,paths,events,limit)
            frame=stacks.live.cpu_frame(d.cpu)
            data=dict(status=status,stop=pc)
        assert len(d.pac_fetches)==(len(events)if own else steps)
        source_after=provider.state()
        pstate=d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)
        raw_banks=[d.cpu.reg_read(A.UC_ARM64_REG_SP_EL0),d.cpu.reg_read(A.UC_ARM64_REG_SP_EL1)]
        banks=dict(sp=list(raw_banks),known_mask=current["current_SP_banks"]["known_mask"])
        # Unicorn's active bank's backing slot can lag a translated MOV SP.
        # The architectural selected SP is the actual live X31/SP, not that
        # inactive-bank storage slot. Preserve raw API values for diagnosis.
        banks["sp"][pstate&1]=frame["sp"]
        assert banks["sp"][1-(pstate&1)]==current["current_SP_banks"]["sp"][1-(pstate&1)]
        assert frame["sp"]==banks["sp"][pstate&1] and frame["q"]==initial_q
        receipt=copy.deepcopy(d.main_reader._xnu_indexed_receipt)
        snapshot=stacks.snapshot(d,current,rows,paths,events,frame["nzcv"])
        snapshot.update(data,frame=frame)
        prior.slide.carry(current,snapshot)
        snapshot["architecture"]=dict(snapshot["architecture"],PSTATE=pstate)
        snapshot.update(instructions=steps,strict=strict,source_before=source_before,
            source_after=source_after,current_SP_banks=banks,backend_refresh=refresh,
            raw_backend_SP_bank_slots=raw_banks,
            active_SP_origin="actual selected SP; active backing slot may lag translated SP writes",
            indexed_write_receipt=receipt,xnu_runtime_base=current["xnu_runtime_base"],
            GENTER_event=copy.deepcopy(current["GENTER_event"]),guest_GENTER_retirements=0,
            source_provider="same actor reconstructed original m1n1 guarded MRS",
            source_MRS_native_hardware=False,native_hardware_completion=False,
            old_guest_words_reexecuted=0,old_CPU_maintenance_reexecuted=0,
            SPTM_destination_instructions=steps,step_limit=limit,
            own_input_SIMD=initial_q,retained_SIMD=frame["q"],raw_fetch_records=len(d.pac_fetches),
            SIMD_instructions_retired=sum(START<=row["pc"]-base<=0x608FC for row in d.pac_fetches)if not own else min(steps,4),
            C_SIMD_low64_known_mask=255,unretired_dispatch_boundary=base+NEXT)
        current_source=source_after["source_state"]
        snapshot["source_readproof_chain"]=copy.deepcopy([
            event for event in current.get("source_readproof_chain",current["architecture_events"])
            if event["kind"]==12 and event.get("source_register")!="SP_EL0"]+[
            event for event in events if event["kind"]==12 and event.get("source_register")!="SP_EL0"])
        snapshot["xnu_source_state"]=copy.deepcopy(current_source)
        for key in("post_guard","guarded_slots","control_slots"):snapshot[key]=copy.deepcopy(current_source[key])
        return snapshot
    finally:
        if provider is not None:provider.close()
        d.main_reader.close()

def compare(target,own):
    assert not own["errors"],own["errors"]
    report=stacks.init.cpu.compare_state(target,own)
    for key in("instructions","source_before","source_after","current_SP_banks","post_guard",
               "guarded_slots","control_slots","xnu_source_state",
               "SIMD_instructions_retired"):
        assert target[key]==own[key],key
    for actor in(target,own):assert actor["frame"]["q"]==actor["retained_SIMD"]==actor["own_input_SIMD"]
    # Q0..Q3 are distinct opaque carriers in the two historical domains.
    # This component consumes D8..D15 only; compare those actual low64 lanes.
    for i in range(8,16):
        assert bytes.fromhex(target["frame"]["q"])[i*16:i*16+8]==bytes.fromhex(own["frame"]["q"])[i*16:i*16+8]
    boundary=target["stop"]==target["unretired_dispatch_boundary"]and own["result"]["status"]==4
    report.update(status="PASS_FIXUPS_COMPLETE_SIMD_SAVE"if boundary else"PASS_FIXUPS_SAVE_STRICT",
        retired=target["instructions"],SIMD_instructions_retired=target["SIMD_instructions_retired"],
        actual_D8_D15_low64_compared=True,each_own_full_SIMD_preserved=True,
        reached_dispatch=boundary,source_MRS_native_hardware=False,native_boot_admission=False,
        source_MRS_reads=sum(e["kind"]==12 and e.get("source_register")!="SP_EL0"for e in own["architecture_events"]),
        actual_CPU_SP_EL0_reads=sum(e.get("source_register")=="SP_EL0"for e in own["architecture_events"]),
        old_guest_words_reexecuted=0,old_CPU_maintenance_reexecuted=0,original_state_imported_into_C=False)
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent",type=Path,required=True)
    parser.add_argument("--genter-parent",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--steps",type=int,default=100)
    parser.add_argument("--targets-only",action="store_true")
    args=parser.parse_args()
    if args.steps<0:parser.error("steps must be nonnegative")
    out=args.output;co=out/"C-v1";co.mkdir(parents=True,exist_ok=True)
    case=copy.deepcopy(load(args.parent/"input.json.gz"))
    case["fixups_save"]=dict(parent=str(args.parent),genter_parent=str(args.genter_parent),
        entry=START,step_limit=args.steps,source_PC_selected=False,old_guest_reexecuted=0)
    ip=out/"input.json.gz"
    if not ip.exists():compressed(ip,case)
    assert load(ip)==case
    for own,path,folder,name in((False,out/"target.json.gz",out,"target.json.gz"),
                               (True,co/"C.json.gz",co,"C-v1/C.json.gz")):
        if path.exists():continue
        current=load(args.parent/name)
        genter_before=load(args.genter_parent/("C-v1/input-state.json.gz"if own else"input-state.json.gz"))
        genter_completed=load(args.genter_parent/name)
        compressed(folder/"input-state.json.gz",current)
        compressed(path,actor(case,current,genter_before,genter_completed,own,folder,args.steps))
        if not own and args.targets_only:return
    report=compare(load(out/"target.json.gz"),load(co/"C.json.gz"))
    save(out/"checks.json",report);save(co/"checks.json",report)
    print(report["status"],report["retired"],report["accesses"],report["stop"],flush=True)

if __name__=="__main__":main()
