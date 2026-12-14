"""Continue actual source-GEXIT PCs into each own mapped KC entry words.

Only the first KC slice is admitted. Standard, unpatched thread-register MSRs
execute on the retained CPU. The first intercepted VBAR write needs an original
source handle reconstructed through this actor's GEXIT and is strictly pending.
"""
from __future__ import annotations
import argparse
import copy
import ctypes as C
from pathlib import Path
import re

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
import sptm_boot_entry_targets_check as prior
from sptm_entry_sprr_source import RuntimeArchInputs, SOURCE_DIR
from vnode_reference_check import Action, Bus, U, compressed, load, save

stacks, f, A, body = prior.stacks, prior.f, prior.A, prior.body
HERE = Path(__file__).resolve().parent
PARENT = body.Q / "sptm-boot-entry-targets/new-source-abi/positive/handoff/exit"
START, LIMIT = 0xA8C4000, 0xA8C4044
REGS = {0xD518D09F: ("TPIDR_EL1", (3,0,13,0,4)),
        0xD51BD07F: ("TPIDRRO_EL0", (3,3,13,0,3))}
COLD_START,COLD_CALL,COLD_CALLEE=0xA8C4048,0xA8C4070,0xA8C8010


class SPBanks(C.Structure):
    _fields_=[("sp",U*2),("pstate",U),("known_mask",C.c_uint)]


def cold_banks(saved):
    state=saved.get("frame",saved.get("final_state"))
    pstate=saved["architecture"]["PSTATE"]
    assert pstate&15==4
    banks=SPBanks();banks.sp[0]=state["sp"];banks.pstate=pstate;banks.known_mask=1
    # SP_EL1's raw carrier is irrelevant: SPSel1 marks it unknown, and the
    # first MOV SP produces it before any stack access.
    return banks


def dump_banks(banks):
    return dict(sp=list(banks.sp),pstate=banks.pstate,known_mask=banks.known_mask)


def cold_prepare(case,saved,own,out):
    d=restore(case,saved)
    runtime=d.cpu.reg_read(A.UC_ARM64_REG_PC)-COLD_START
    code=KCWords(case,d,runtime)
    try:
        expected={int(a,16):int(b,16) for a,b in re.findall(
            r"case 0x([0-9a-f]+): /\* ([0-9A-F]{8})",(HERE/"sptm_xnu_entry.c").read_text())}
        for off in range(COLD_START,COLD_CALL+4,4):
            code.bind(runtime+off)
            assert int.from_bytes(bytes.fromhex(code.rows[-1]["word"]),"little")==expected[off]
        callee=code.bind(runtime+COLD_CALLEE)
        assert callee.mnemonic=="pacibsp"
        receipt=dict(actor="C" if own else "original",runtime_base=runtime,words=code.rows,
            input_SP_banks=dump_banks(cold_banks(saved)),
            SP_EL1_initial_value_provided=False,unknown_selected_SP_consumed=False,
            SP_producers=[dict(pc=runtime+0xA8C4054,bank="SP_EL1",value=runtime+0xAC0C000),
                          dict(pc=runtime+0xA8C4064,bank="SP_EL0",value=runtime+0xAC04000)],
            argument_producers=[dict(pc=runtime+0xA8C4068,destination="X26",source="X1"),
                                dict(pc=runtime+0xA8C406C,destination="X27",source="X2")],
            actual_BL=dict(pc=runtime+COLD_CALL,target=runtime+COLD_CALLEE,LR=runtime+COLD_CALL+4),
            public_source="xnu-10063.141.1/osfmk/arm64/sptm/start_sptm.s:125..148",
            guest_words_executed=0,backend_refresh="awaiting root-provided verified CP_REG pattern",
            source_bank_calls=0,source_PC_selected=False)
        save(out/"cold-code-binding.json",receipt)
        return receipt
    finally:
        code.file.close();d.main_reader.close()


def cold_refresh(d):
    cpu=d.cpu
    before=stacks.live.cpu_frame(cpu)
    pstate=cpu.reg_read(A.UC_ARM64_REG_PSTATE)
    roots=stacks.live.context.banks(cpu)
    keys={name:cpu.cpr_read(*enc)for name,enc in f.mmu.prior.KEY_ENCODINGS.items()}
    encoding=(3,4,1,1,0)
    hcr=cpu.cpr_read(*encoding)
    cpu.cpr_write(*encoding,hcr)
    assert cpu.cpr_read(*encoding)==hcr
    assert cpu.reg_read(A.UC_ARM64_REG_PSTATE)==pstate
    assert stacks.live.cpu_frame(cpu)==before
    assert stacks.live.context.banks(cpu)==roots
    assert {name:cpu.cpr_read(*enc)for name,enc in f.mmu.prior.KEY_ENCODINGS.items()}==keys
    return dict(operation="same-value own HCR_EL2 CP_REG write refreshes Unicorn hflags",
        encoding=list(encoding),own_value=hcr,full_frame_unchanged=True,PSTATE_unchanged=True,
        roots_unchanged=True,standard_keys_unchanged=True,guest_instructions=0,
        architecture_input_added=False,CurrentEL_CPR_raw_used_as_EL_oracle=False)


def cold_actor(case,saved,own,out):
    """No source calls: carry the actor's already produced VBAR/source bank."""
    d=restore(case,saved);cpu=d.cpu
    runtime=cpu.reg_read(A.UC_ARM64_REG_PC)-COLD_START
    code=KCWords(case,d,runtime)
    rows,paths,events,errors=[],[],[],[]
    banks=cold_banks(saved)
    try:
        refresh=cold_refresh(d)
        save(out/"backend-refresh.json",refresh)
        # Translate only after the complete own raw basic block is present.
        # A high-VA TB may otherwise retain unmaterialized successor bytes.
        for off in range(COLD_START,COLD_CALL+4,4):code.bind(runtime+off)
        # Unicorn resolves the branch destination before its count=1 stop.
        # Transport the already bound own callee word; it is not retired here.
        code.bind(runtime+COLD_CALLEE)
        def selector(pc,operand):
            word=int.from_bytes(d.main_words[pc],"little")
            assert (word,operand) in ((0xD50041BF,1),(0xD50040BF,0))
            known=bool(banks.known_mask&(1<<operand))
            cpu.emu_start(pc,0,count=1)
            assert cpu.reg_read(A.UC_ARM64_REG_PC)==pc+4
            assert cpu.reg_read(A.UC_ARM64_REG_PSTATE)&1==operand
            if known:assert cpu.reg_read(A.UC_ARM64_REG_SP)==banks.sp[operand]
            event=dict(kind=13,pc=pc,word=word,operand=operand,value=0,known=True,
                execution="actual retained-CPU SPSel after verified backend hflags refresh",
                selected_bank=operand,selected_SP_known=known,
                selected_SP_value=banks.sp[operand]if known else None)
            events.append(event)
            return event
        def sp_producer(pc,value):
            selected=cpu.reg_read(A.UC_ARM64_REG_PSTATE)&1
            assert int.from_bytes(d.main_words[pc],"little")==0x9100015F
            cpu.reg_write(f.rid(10),value)
            cpu.emu_start(pc,0,count=1)
            assert cpu.reg_read(A.UC_ARM64_REG_SP)==value
            banks.sp[selected]=value;banks.known_mask|=1<<selected
            events.append(dict(kind=13,pc=pc,word=0x9100015F,operand=value,value=value,known=True,
                execution="actual retained-CPU MOV SP producer",selected_bank=selected))
        if own:
            @Action
            def action(_,kind,pc,operand,value):
                try:
                    assert kind==13
                    code.bind(pc);cpu.reg_write(A.UC_ARM64_REG_PC,pc)
                    if pc-runtime in (0xA8C4054,0xA8C4064):
                        sp_producer(pc,operand);value[0]=operand
                    else:
                        selector(pc,operand);value[0]=0
                    return 1
                except BaseException as exc:
                    errors.append([hex(pc),repr(exc)]);return 0
            bus=stacks.live.data_bus(d,rows,paths,errors,action)
            fn=body.io.inventory.build(out,("xnu_entry",)).vm_sptm_xnu_entry_cold_reference
            state=C.POINTER(stacks.serial.State);result_type=body.dispatch.prior.parse.Result
            fn.argtypes=[C.POINTER(Bus),U,U,state,C.POINTER(SPBanks),C.POINTER(result_type),state,C.POINTER(SPBanks)]
            initial=stacks.live.regions.state_from(saved["final_state"],stacks.serial.State)
            result,final,final_banks=result_type(),stacks.serial.State(),SPBanks()
            status=fn(C.byref(bus),runtime,cpu.reg_read(A.UC_ARM64_REG_PC),C.byref(initial),
                C.byref(banks),C.byref(result),C.byref(final),C.byref(final_banks))
            dump=f.main.image.vr.pl.serial
            data=stacks.snapshot(d,saved,rows,paths,events,final.nzcv)
            data.update(result=dump(result),final_state=dump(final),errors=errors,
                strict=[[status,result.stop,result.missing,result.width]]if status else [],
                original_state_imported=False)
            banks=final_banks
        else:
            while (pc:=cpu.reg_read(A.UC_ARM64_REG_PC))!=runtime+COLD_CALLEE:
                inst=code.bind(pc)
                word=int.from_bytes(d.main_words[pc],"little")
                if inst.mnemonic=="msr":
                    selected=1 if word==0xD50041BF else 0
                    selector(pc,selected)
                    banks.pstate=(banks.pstate&~1)|selected
                elif pc-runtime in (0xA8C4054,0xA8C4064):
                    sp_producer(pc,cpu.reg_read(f.rid(10)))
                else:
                    try:cpu.emu_start(pc,0,count=1)
                    except BaseException as exc:
                        failure_path=out/"cold-native-failure.json"
                        if failure_path.exists():failure_path=out/"cold-native-failure-after-prebind.json"
                        save(failure_path,dict(pc=hex(pc),offset=hex(pc-runtime),
                            instruction=inst.mnemonic+" "+inst.op_str,error=str(exc),
                            frame=stacks.live.cpu_frame(cpu),SP_banks=dump_banks(banks),
                            events=events,words=code.rows,fetches=d.pac_fetches))
                        raise RuntimeError((hex(pc),hex(pc-runtime),inst.mnemonic,inst.op_str,str(exc)))from exc
            frame=stacks.live.cpu_frame(cpu)
            data=stacks.snapshot(d,saved,rows,paths,events,frame["nzcv"])
            data.update(frame=frame,stop=pc,status=4,strict=[[4,pc,pc,0]],instructions=len(d.pac_fetches))
        for name in ("post_guard","guarded_slots","control_slots","source_pin","source_return_state","xnu_source_state"):
            if name in saved:data[name]=copy.deepcopy(saved[name])
        data.update(cold_SP_banks=dump_banks(banks),backend_refresh=refresh,
            source_PC_selected=False,old_guest_words_reexecuted=0,source_bank_calls=0,
            actual_main=False,caller_ABI_gap=["750DC","75D50"])
        save(out/"cold-executed-binding.json",dict(runtime_base=runtime,words=code.rows))
        return data
    finally:
        code.file.close();d.main_reader.close()


class KCWords:
    def __init__(self,case,d,runtime):
        self.case,self.d,self.runtime=case,d,runtime
        self.image=case["plan"]["images"]["BootKC"]
        self.file=Path(self.image["path"]).open("rb")
        self.decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM);self.decoder.detail=True
        self.rows=[]

    def bind(self,pc):
        d=self.d;offset=pc-self.runtime
        pa,path=stacks.live.translate(d,pc)
        raw=d.main_reader.read(pa,4)
        image_offset=self.image["entry"]+offset-START
        extent,=[r for r in self.image["extents"] if
            r["image_offset"]<=image_offset<image_offset+4<=r["image_offset"]+r["length"]]
        file_offset=extent["file_offset"]+image_offset-extent["image_offset"]
        self.file.seek(file_offset);assert self.file.read(4)==raw
        page=pa&~0xFFF
        if not any(lo<=page<=hi for lo,hi,_ in d.cpu.mem_regions()):d.cpu.mem_map(page,4096)
        d.cpu.mem_write(pa,raw)
        decoded=list(self.decoder.disasm(raw,pc))
        inst=decoded[0] if decoded else None
        d.main_words[pc]=raw
        d.main_decoded[pc]=(inst.mnemonic,inst.op_str)if inst else("unknown",raw.hex())
        self.rows.append(dict(pc=pc,offset=offset,physical=pa,path=path,file_offset=file_offset,
            word=raw.hex(),assembly=inst.mnemonic+" "+inst.op_str if inst else"unknown"))
        return inst


def vbar_action(source,code,kind,pc,operand):
    d=source.d;cpu=d.cpu
    word=int.from_bytes(d.main_words[pc],"little")
    if word==0xD518C009:
        assert kind==13
        answer=source.vbar(pc,operand)
        event=dict(kind=13,pc=pc,word=word,operand=operand,known=answer["completed"],
            value=answer["result"],execution="original guest_vbar and sprr_update_vbar",
            source_events=answer["events"],source_after=answer["source_after"],
            new_maintenance=answer["new_maintenance"])
        if not answer["completed"]:
            event["pending"]=answer["pending"];return False,0,event
        host_writes=[r for r in answer["events"] if r["kind"]=="msr"]
        if host_writes:
            assert len(host_writes)==1
            assert (host_writes[0]["name"],host_writes[0]["operand"],host_writes[0]["value"])==("SYS_VBAR_EL12",operand,True)
            cpu.emu_start(pc,0,count=1)
            assert cpu.cpr_read(3,0,12,0,0)==operand
            event["actual_projection"]="bound KC MSR VBAR_EL1 matches original HOST SYS_VBAR_EL12"
        else:
            assert not answer["events"] and not answer["new_maintenance"]
            cpu.reg_write(A.UC_ARM64_REG_PC,pc+4)
            row=code.rows[-1]
            d.pac_fetches.append(dict(pc=pc,physical=row["physical"],word=row["word"],path=row["path"]))
            event["actual_projection"]="original XNU exc.vbar store; SPRR enabled, no HOST update"
        return True,0,event
    assert (kind,word,operand) in ((11,0xD5033FDF,0xD5033FDF),(13,0xD50041BF,1))
    event=dict(kind=kind,pc=pc,word=word,operand=operand,value=0,
        execution="actual retained-CPU new KC instruction")
    if word==0xD50041BF:
        event["native_context_before"]=dict(pstate=cpu.reg_read(A.UC_ARM64_REG_PSTATE),
            SP=cpu.reg_read(A.UC_ARM64_REG_SP),CurrentEL=cpu.cpr_read(3,0,4,2,2),
            HCR_EL2=cpu.cpr_read(3,4,1,1,0),SCR_EL3=cpu.cpr_read(3,6,1,1,0))
    try:
        cpu.emu_start(pc,0,count=1)
    except Exception as exc:
        event.update(known=False,pending=dict(kind="native-context-or-ISA",error=repr(exc),
            error_message=str(exc),error_number=getattr(exc,"errno",None),
            operation="SPSel1",selected_SP_EL1_input="not provided in retained context"),
            native_context_after=dict(pc=cpu.reg_read(A.UC_ARM64_REG_PC),
                pstate=cpu.reg_read(A.UC_ARM64_REG_PSTATE),SP=cpu.reg_read(A.UC_ARM64_REG_SP)))
        return False,0,event
    assert cpu.reg_read(A.UC_ARM64_REG_PC)==pc+4
    event["known"]=True
    return True,0,event


def vbar_original(case,saved,out,exit_dir):
    from sptm_xnu_entry_source import Source
    d=restore(case,saved);cpu=d.cpu
    runtime=cpu.reg_read(A.UC_ARM64_REG_PC)-0xA8C4040
    code=KCWords(case,d,runtime)
    rows,paths,events=[],[],[]
    source=None
    missing=[]
    try:
        source=Source(case,saved,False,d,out/"source",exit_dir)
        # Supply only bytes requested by actual physical memory accesses.
        def materialize(u,kind,physical,n,value,_):
            if kind==f.uc.UC_MEM_READ:
                data=d.main_reader.read(physical,n)
                u.mem_write(physical,data)
        def missing_page(u,kind,physical,n,value,_):
            page=physical&~0xFFF
            u.mem_map(page,4096)
            return True
        cpu.hook_add(f.uc.UC_HOOK_MEM_READ,materialize)
        cpu.hook_add(f.uc.UC_HOOK_MEM_READ_UNMAPPED|f.uc.UC_HOOK_MEM_WRITE_UNMAPPED,missing_page)
        stacks.live.track_memory(d,rows,paths)
        failed_fetch=False
        while True:
            pc=cpu.reg_read(A.UC_ARM64_REG_PC)
            try:inst=code.bind(pc)
            except Exception as exc:
                missing=[4,pc,pc,0];detail=dict(kind="instruction-backing",error=repr(exc));break
            word=int.from_bytes(d.main_words[pc],"little")
            op=inst.mnemonic if inst else"unknown"
            if word in (0xD518C009,0xD5033FDF,0xD50041BF):
                kind=11 if op=="isb" else 13
                operand=cpu.reg_read(f.rid(9)) if word==0xD518C009 else word if kind==11 else 1
                ok,_,event=vbar_action(source,code,kind,pc,operand);events.append(event)
                if not ok:
                    missing=[3,pc,word,0];detail=event["pending"]
                    failed_fetch=word==0xD50041BF;break
                continue
            if word==0xD518C009:
                operand=cpu.reg_read(f.rid(9));answer=source.vbar(pc,operand)
                event=dict(kind=13,pc=pc,word=word,operand=operand,known=answer["completed"],
                    value=answer["result"],execution="original guest_vbar and sprr_update_vbar",
                    source_events=answer["events"],source_after=answer["source_after"],
                    new_maintenance=answer["new_maintenance"])
                events.append(event)
                if not answer["completed"]:
                    missing=[3,pc,word,0];detail=answer["pending"];break
                host_writes=[r for r in answer["events"] if r["kind"]=="msr"]
                if host_writes:
                    assert host_writes==[dict(kind="msr",name="SYS_VBAR_EL12",operand=operand,
                        value=True,provenance=host_writes[0]["provenance"])]
                    cpu.emu_start(pc,0,count=1)
                    assert cpu.cpr_read(3,0,12,0,0)==operand
                    event["actual_projection"]="bound KC MSR VBAR_EL1 matches original HOST SYS_VBAR_EL12"
                else:
                    assert not answer["events"] and not answer["new_maintenance"]
                    cpu.reg_write(A.UC_ARM64_REG_PC,pc+4)
                    row=code.rows[-1]
                    d.pac_fetches.append(dict(pc=pc,physical=row["physical"],word=row["word"],path=row["path"]))
                    event["actual_projection"]="original XNU exc.vbar store; SPRR enabled, no HOST update"
            elif op=="msr" and word in (0xD50041BF,0xD50040BF):
                before=cpu.reg_read(A.UC_ARM64_REG_PSTATE)
                cpu.emu_start(pc,0,count=1)
                events.append(dict(kind=13,pc=pc,word=word,operand=(word>>8)&1,value=0,known=True,
                    execution="actual retained-CPU SPSel; selected SP overwritten before use",
                    pstate_before=before,pstate_after=cpu.reg_read(A.UC_ARM64_REG_PSTATE)))
            elif op in ("mrs","msr","sys","tlbi","unknown"):
                missing=[3,pc,word,0];detail=dict(kind="architecture-input",instruction=op,
                    assembly=inst.op_str if inst else"unknown");
                events.append(dict(kind=12 if op=="mrs" else 13,pc=pc,word=word,operand=word,
                    value=0,known=False,pending=detail));break
            else:
                lr,sp=cpu.reg_read(f.rid(30)),cpu.reg_read(A.UC_ARM64_REG_SP)
                try:cpu.emu_start(pc,0,count=1)
                except Exception as exc:
                    missing=[1,pc,word,0];detail=dict(kind="memory-or-native-context",error=repr(exc))
                    failed_fetch=True;break
                if op in ("pacibsp","retab"):
                    kind=17 if op=="pacibsp" else 18
                    value=cpu.reg_read(f.rid(30)if kind==17 else A.UC_ARM64_REG_PC)
                    events.append(stacks.dt.event(d,pc,kind,lr,sp,value))
                elif op in ("isb","dsb","dmb"):
                    events.append(dict(kind=11,pc=pc,word=word,operand=word,value=0,known=True,
                        execution="actual retained-CPU new KC ordering instruction"))
            assert len(d.pac_fetches)<10000
        frame=stacks.live.cpu_frame(cpu)
        data=stacks.snapshot(d,saved,rows,paths,events,frame["nzcv"])
        data.update(frame=frame,stop=pc,status=missing[0],strict=[missing],
            instructions=len(d.pac_fetches)-int(failed_fetch),raw_fetch_records=len(d.pac_fetches),
            dependency=detail,post_guard=copy.deepcopy(source.p.state()),
            source_return_state=copy.deepcopy(saved["source_return_state"]),
            xnu_source_state=source.state(),actual_main=False,source_PC_selected=False,
            caller_ABI_gap=["750DC","75D50"],old_guest_words_reexecuted=0)
        save(out/"code-binding.json",dict(runtime_base=runtime,words=code.rows))
        return data
    finally:
        if source:source.close()
        code.file.close();d.main_reader.close()


def vbar_reference(case,saved,out,exit_dir):
    from sptm_xnu_entry_source import Source
    d=restore(case,saved)
    runtime=d.cpu.reg_read(A.UC_ARM64_REG_PC)-0xA8C4040
    code=KCWords(case,d,runtime)
    rows,paths,events,errors=[],[],[],[]
    source=None
    try:
        source=Source(case,saved,True,d,out/"source",exit_dir)
        @Action
        def action(_,kind,pc,operand,value):
            try:
                code.bind(pc)
                d.cpu.reg_write(A.UC_ARM64_REG_PC,pc)
                ok,v,event=vbar_action(source,code,kind,pc,operand)
                events.append(event);value[0]=v
                return int(ok)
            except BaseException as exc:
                errors.append([hex(pc),repr(exc)]);return 0
        bus=stacks.live.data_bus(d,rows,paths,errors,action)
        lib=body.io.inventory.build(out,("xnu_entry",))
        fn=lib.vm_sptm_xnu_entry_reference
        result_type=body.dispatch.prior.parse.Result
        state=C.POINTER(stacks.serial.State)
        fn.argtypes=[C.POINTER(Bus),U,U,state,C.POINTER(result_type),state]
        initial=stacks.live.regions.state_from(saved["final_state"],stacks.serial.State)
        result,final=result_type(),stacks.serial.State()
        status=fn(C.byref(bus),runtime,d.cpu.reg_read(A.UC_ARM64_REG_PC),C.byref(initial),
            C.byref(result),C.byref(final))
        data=stacks.snapshot(d,saved,rows,paths,events,final.nzcv)
        dump=f.main.image.vr.pl.serial
        data.update(result=dump(result),final_state=dump(final),errors=errors,
            strict=[[status,result.stop,result.missing,result.width]] if status else [],
            post_guard=copy.deepcopy(source.p.state()),xnu_source_state=source.state(),
            source_return_state=copy.deepcopy(saved["source_return_state"]),
            actual_main=False,source_PC_selected=False,caller_ABI_gap=["750DC","75D50"],
            old_guest_words_reexecuted=0,original_state_imported=False)
        save(out/"code-binding.json",dict(runtime_base=runtime,words=code.rows))
        return data
    finally:
        if source:source.close()
        code.file.close();d.main_reader.close()


def restore(case, saved):
    pc = saved.get("stop", saved.get("result", {}).get("stop"))
    d = stacks.restore(case, saved, pc-f.base(case))
    assert d.cpu.reg_read(A.UC_ARM64_REG_PC) == pc
    return d


def bind(case, saved, d, actor, out):
    pc = d.cpu.reg_read(A.UC_ARM64_REG_PC)
    runtime = pc-START
    expected_words = {int(a,16):int(b,16) for a,b in re.findall(
        r"case 0x([0-9a-f]+): /\* ([0-9A-F]{8})", (HERE/"sptm_xnu_entry.c").read_text())}
    image = case["plan"]["images"]["BootKC"]
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    rows = []
    with Path(image["path"]).open("rb") as firmware:
        for off in range(START, LIMIT, 4):
            va = runtime+off
            pa,path = stacks.live.translate(d,va)
            raw = d.main_reader.read(pa,4)
            image_offset = image["entry"]+off-START
            extent, = [r for r in image["extents"]
                if r["image_offset"] <= image_offset < image_offset+4 <= r["image_offset"]+r["length"]]
            file_offset = extent["file_offset"]+image_offset-extent["image_offset"]
            firmware.seek(file_offset)
            assert raw == firmware.read(4)
            assert int.from_bytes(raw,"little") == expected_words[off]
            # Transport only this actor's known KC words into its CPU backing.
            # No synthesized surrounding page is exposed as a supported word.
            page=pa&~0xFFF
            if page not in d.main_physical_pages:
                d.cpu.mem_map(page,0x1000)
                d.main_physical_pages.add(page)
            d.cpu.mem_write(pa,raw)
            inst, = decoder.disasm(raw,va)
            d.main_words[va] = raw
            d.main_decoded[va] = (inst.mnemonic,inst.op_str)
            rows.append(dict(offset=hex(off),pc=hex(va),physical=hex(pa),path=path,
                file_offset=hex(file_offset),word=raw.hex(),assembly=inst.mnemonic+" "+inst.op_str))
    receipt = dict(actor=actor,entry_PC=pc,runtime_base=runtime,source_PC_selected=False,
        code_source="own retained post-GEXIT mapping read against same firmware file",
        firmware=image["path"],words=rows,
        public_source="xnu-10063.141.1/osfmk/arm64/sptm/start_sptm.s:69..122",
        caller_ABI_gap=["750DC","75D50"],main_caller_connected=False)
    save(out/"code-binding.json",receipt)
    return runtime


class Architecture:
    def __init__(self,saved,d):
        self.saved,self.d=saved,d
        self.host=RuntimeArchInputs(registers=copy.deepcopy(saved["post_guard"]["host_registers"]),
            writable={"TPIDR_EL1","TPIDRRO_EL0"},
            provenance="actual post-GEXIT KC ordinary unpatched thread-register MSR",
            events=copy.deepcopy(saved["post_guard"]["host_events"]))
        assert saved["source_return_state"]["post_guard"]["source"]["context"] == "XNU"
        self.before=copy.deepcopy(self.host.registers)
        self.written={}

    def call(self,kind,pc,operand):
        d,cpu=self.d,self.d.cpu
        raw=d.main_words[pc];word=int.from_bytes(raw,"little")
        pa,path=stacks.live.translate(d,pc)
        assert d.main_reader.read(pa,4)==raw
        event=dict(kind=kind,pc=pc,word=word,operand=operand,physical=pa,path=path)
        assert kind==13
        if word not in REGS:
            assert word==0xD518C009
            event.update(known=False,value=0,source_register="VBAR_EL1",
                pending=dict(kind="source-context",name="POST_GEXIT_SOURCE_HANDLE_REQUIRED",
                    context="XNU",operation="guest_vbar",
                    handler="src_hv_hv_sprr.c:1747..1754",
                    dependency="rehydrate this actor's source through own GEXIT before original VBAR case"))
            return False,0,event
        name,encoding=REGS[word]
        assert operand==0 and cpu.reg_read(A.UC_ARM64_REG_PC)==pc
        roots=stacks.live.context.banks(cpu)
        start=len(self.host.events)
        assert self.host.event("msr",name,operand)==1
        cpu.emu_start(pc,0,count=1)
        assert cpu.reg_read(A.UC_ARM64_REG_PC)==pc+4
        assert cpu.cpr_read(*encoding)==operand and stacks.live.context.banks(cpu)==roots
        self.written[name.lower()]=operand
        event.update(known=True,value=0,source_register=name,
            execution="actual retained-CPU standard MSR; absent from pinned patcher's interception sets",
            host_events=self.host.events[start:],current_roots_unchanged=True)
        return True,0,event

    def carry(self,data):
        result=body.io.carry(self.saved,data,self.saved["explicit_defaults_input_at_8A004"])
        result["post_guard"]=copy.deepcopy(self.saved["post_guard"])
        result["post_guard"].update(host_registers=copy.deepcopy(self.host.registers),
                                  host_events=copy.deepcopy(self.host.events))
        result["architecture"]["registers"].update(self.written)
        result.update(xnu_entry_continuation=True,source_PC_selected=False,
            actual_main=False,function_ABI_chain=True,
            constructor_caller_ABI_gap=["750DC","75D50"],main_caller_connected=False,
            original_prefix_words_reexecuted=0,
            xnu_thread_registers=copy.deepcopy(self.written),
            source_return_state=copy.deepcopy(self.saved["source_return_state"]),
            source_return_reconstruction=copy.deepcopy(self.saved["source_return_reconstruction"]),
            post_GEXIT_source_context="XNU")
        return result


def actor(case,saved,own,out):
    d=restore(case,saved)
    rows,paths,events,errors=[],[],[],[]
    try:
        runtime=bind(case,saved,d,"C" if own else "original",out)
        arch=Architecture(saved,d)
        if own:
            @Action
            def action(_,kind,pc,operand,value):
                try:
                    d.cpu.reg_write(A.UC_ARM64_REG_PC,pc)
                    ok,v,event=arch.call(kind,pc,operand)
                    events.append(event);value[0]=v
                    return int(ok)
                except Exception as e:
                    errors.append([hex(pc),repr(e)]);return 0
            bus=stacks.live.data_bus(d,rows,paths,errors,action)
            lib=body.io.inventory.build(out,("xnu_entry",))
            fn=lib.vm_sptm_xnu_entry_reference
            state=C.POINTER(stacks.serial.State)
            result_type=body.dispatch.prior.parse.Result
            fn.argtypes=[C.POINTER(Bus),U,U,state,C.POINTER(result_type),state]
            initial=stacks.live.regions.state_from(saved["final_state"],stacks.serial.State)
            result,final=result_type(),stacks.serial.State()
            status=fn(C.byref(bus),runtime,d.cpu.reg_read(A.UC_ARM64_REG_PC),C.byref(initial),
                C.byref(result),C.byref(final))
            data=stacks.snapshot(d,saved,rows,paths,events,final.nzcv)
            dump=f.main.image.vr.pl.serial
            data.update(result=dump(result),final_state=dump(final),errors=errors,
                strict=[[status,result.stop,result.missing,result.width]] if status else [],
                original_state_imported=False)
        else:
            cpu=d.cpu;stacks.live.track_memory(d,rows,paths)
            while True:
                pc=cpu.reg_read(A.UC_ARM64_REG_PC)
                if pc not in d.main_words:
                    strict=[[4,pc,pc,0]];break
                op,_=d.main_decoded[pc]
                if op=="msr":
                    word=int.from_bytes(d.main_words[pc],"little")
                    operand=0 if word&31==31 else cpu.reg_read(f.rid(word&31))
                    ok,_,event=arch.call(13,pc,operand);events.append(event)
                    if not ok:
                        strict=[[3,pc,word,0]];break
                else:
                    cpu.emu_start(pc,0,count=1)
                assert len(d.pac_fetches)<100
            frame=stacks.live.cpu_frame(cpu)
            data=stacks.snapshot(d,saved,rows,paths,events,frame["nzcv"])
            data.update(frame=frame,stop=pc,status=strict[0][0],strict=strict,
                        instructions=len(d.pac_fetches))
        return arch.carry(data)
    finally:
        d.main_reader.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent",type=Path,default=PARENT)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--source-vbar",action="store_true")
    parser.add_argument("--cold-stacks",action="store_true")
    parser.add_argument("--prepare-only",action="store_true")
    parser.add_argument("--targets-only",action="store_true")
    args=parser.parse_args()
    if args.cold_stacks:
        parent=PARENT/"xnu-entry/vbar-source" if args.parent==PARENT else args.parent
        out=args.output or parent/"cold-stacks"
        (out/"C-v1").mkdir(parents=True,exist_ok=True)
        case=copy.deepcopy(load(parent/"input.json.gz"))
        case["xnu_cold_stacks"]=dict(parent=str(parent),entry=COLD_START,
            source_PC_selected=False,unselected_SP_EL1_initial_known=False,
            transient_unknown_SP_overwritten_before_use=True)
        compressed(out/"input.json.gz",case)
        for own,path,folder in ((False,out/"target.json.gz",out),(True,out/"C-v1/C.json.gz",out/"C-v1")):
            saved=load(parent/("C-v1/C.json.gz" if own else "target.json.gz"))
            compressed(folder/"input-state.json.gz",saved)
            cold_prepare(case,saved,own,folder)
            if args.prepare_only:continue
            if not path.exists():compressed(path,cold_actor(case,saved,own,folder))
        if args.prepare_only:
            body.io.inventory.build(out/"C-v1",("xnu_entry",))
            save(out/"preparation.json",dict(status="PREPARED_COLD_STACKS_AWAITING_REFRESH",
                actual_words_bound=12,guest_words_executed=0,source_bank_calls=0,
                expected_new_retirements=11,expected_pending_callee=hex(COLD_CALLEE)))
            print("PREPARED_COLD_STACKS_AWAITING_REFRESH",flush=True)
            return
        target,own=load(out/"target.json.gz"),load(out/"C-v1/C.json.gz")
        assert not own["errors"],own["errors"]
        report=stacks.init.cpu.compare_state(target,own)
        assert target["cold_SP_banks"]==own["cold_SP_banks"]
        for key in ("post_guard","xnu_source_state","source_return_state"):
            assert target[key]==own[key]
        report.update(status="PASS_XNU_COLD_SP_PRODUCERS",SP_banks=target["cold_SP_banks"],
            pending=own["result"]["pending"],source_bank_calls=0,source_PC_selected=False,
            old_guest_words_reexecuted=0,caller_ABI_gap=["750DC","75D50"])
        save(out/"checks.json",report);save(out/"C-v1/checks.json",report)
        print(report["status"],report["instructions"],report["accesses"],report["stop"],flush=True)
        return
    if args.source_vbar:
        parent=args.parent/"xnu-entry" if args.parent==PARENT else args.parent
        out=args.output or parent/"vbar-source"
        (out/"C-v1").mkdir(parents=True,exist_ok=True)
        case=copy.deepcopy(load(parent/"input.json.gz"))
        case["xnu_vbar_source"]=dict(parent=str(parent),exit_parent=str(parent.parent),
            old_CPU_maintenance_reexecuted=0,old_guest_words_reexecuted=0)
        compressed(out/"input.json.gz",case)
        if not(out/"target.json.gz").exists():
            saved=load(parent/"target.json.gz")
            compressed(out/"input-state.json.gz",saved)
            compressed(out/"target.json.gz",vbar_original(case,saved,out,parent.parent))
        if args.targets_only:return
        if not(out/"C-v1/C.json.gz").exists():
            saved=load(parent/"C-v1/C.json.gz")
            compressed(out/"C-v1/input-state.json.gz",saved)
            compressed(out/"C-v1/C.json.gz",vbar_reference(case,saved,out/"C-v1",parent.parent))
        target,own=load(out/"target.json.gz"),load(out/"C-v1/C.json.gz")
        assert not own["errors"],own["errors"]
        report=stacks.init.cpu.compare_state(target,own)
        for key in ("post_guard","xnu_source_state","source_return_state"):
            assert target[key]==own[key],key
        report.update(status="PASS_XNU_VBAR_SOURCE_NATIVE_BOUNDARY",actual_boundary=hex(target["stop"]),
            first_gap=target["dependency"],source_PC_selected=False,
            native_boundary_event=target["architecture_events"][-1],
            source_fields_assigned=0,old_guest_words_reexecuted=0,old_CPU_maintenance_reexecuted=0,
            constructor_ABI_gap=["750DC","75D50"],main_caller_connected=False,
            VBAR_readback=target["architecture_events"][0]["operand"],
            new_source_maintenance=target["architecture_events"][0]["new_maintenance"])
        save(out/"checks.json",report);save(out/"C-v1/checks.json",report)
        print(report["status"],report["instructions"],report["accesses"],report["architecture_events"],
              report["actual_boundary"],flush=True)
        return
    out=args.output or args.parent/"xnu-entry"
    (out/"C-v1").mkdir(parents=True,exist_ok=True)
    case=copy.deepcopy(load(args.parent/"input.json.gz"))
    case["xnu_entry_continuation"]=dict(parent=str(args.parent),selected_PC=False,
        code_binding="each own exit mapping and same21G93 KC",caller_ABI_gap=["750DC","75D50"])
    compressed(out/"input.json.gz",case)
    primary=(SOURCE_DIR/"proxyclient_m1n1_hv_sprr.py").read_text()
    assert "TPIDRRO_EL0" not in primary and "sysreg.TPIDR_EL1:" not in primary
    save(out/"experiment.json",dict(hypothesis="actual GEXIT target executes its own KC cold-entry prefix",
        expected="original/C CPU/RAM/thread-register effects match until first unadmitted source context operation",
        reject="PC/argument/stack replacement, old AP frame, firmware patch or default source bank"))
    for own,path,folder in ((False,out/"target.json.gz",out),(True,out/"C-v1/C.json.gz",out/"C-v1")):
        if path.exists():continue
        saved=load(args.parent/("C-v1/C.json.gz" if own else "target.json.gz"))
        compressed(folder/"input-state.json.gz",saved)
        compressed(path,actor(case,saved,own,folder))
    target,own=load(out/"target.json.gz"),load(out/"C-v1/C.json.gz")
    assert not own["errors"],own["errors"]
    report=stacks.init.cpu.compare_state(target,own)
    for key in ("post_guard","source_return_state","xnu_thread_registers"):
        assert target[key]==own[key],key
    report.update(status="PASS_XNU_ENTRY_STRICT_CONTEXT_BOUNDARY",source_PC_selected=False,
        offset=hex(START+target["stop"]-load(args.parent/"target.json.gz")["stop"]),
        actual_boundary=hex(target["stop"]),first_gap=target["architecture_events"][-1],
        current_source_context="XNU",caller_ABI_gap=["750DC","75D50"],main_caller_connected=False,
        old_guest_words_reexecuted=0)
    save(out/"checks.json",report);save(out/"C-v1/checks.json",report)
    print(report["status"],report["instructions"],report["accesses"],report["architecture_events"],
          report["offset"],report["actual_boundary"],flush=True)


if __name__=="__main__":main()
