"""Reconstruct one actor's completed KC GENTER bank, then read guarded MRS.

SourceAfterGENTER(case,before,completed,own,d,out,*,exit_dir=None,vbar_dir=None)
borrows the CURRENT post-GENTER CPU, never restoring historical XNU SP banks.
before is that actor's GENTER input-state; completed is its saved checker output.
The current CPU may have advanced beyond GENTER. Its PC, frame, SP banks and
roots remain untouched; the caller replays any later own source-read journal.
call(12,pc,raw_word)->(known,value,event) is source-only: no GPR/PC/fetch change.
ESR_GL1, SPSR_GL1, ELR_GL1 and TPIDR_GL1 use original stored cases.
GXF_STATUS_EL1 uses the original sprr_guarded(cpu) case. D53EFB2x words encode
TPIDR_GL2, whose original patcher REMAP reads the own SCXTNUM_EL1 HOST bank.
"""
from __future__ import annotations

import argparse
import ast
import copy
import ctypes as C
import json
from pathlib import Path
import subprocess

import sptm_xnu_genter_source as prior
import sptm_xnu_fetch_journal as traces
import sptm_entry_sprr_source as raw_source
from sptm_genter_source import build as build_genter, genter_abi
from sptm_loader_backing import LoaderBacking
from sptm_xnu_indexed_writes import enable as indexed_enable
from vnode_reference_check import U,load,save

stacks,f,A = prior.stacks,prior.f,prior.A
REGISTERS = {0xD53EFAA0:"ESR_GL1",0xD53EFA20:"TPIDR_GL1",0xD53EFB20:"TPIDR_GL2",
    0xD53EFA60:"SPSR_GL1",0xD53EFAC0:"ELR_GL1",0xD53EF800:"GXF_STATUS_EL1"}


def _build(unit,out):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    primary=(raw_source.SOURCE_DIR/"src_hv_hv_sprr.c").read_text()
    start=primary.index("    enum hv_sprr_context guarded_context = HV_SPRR_SPTM;")
    selector=primary[start:primary.index("    switch (vreg)",start)]
    names=("ESR_GL1","TPIDR_GL1","GXF_STATUS_EL1")
    lines=[next(line for line in primary.splitlines()if "VREG_STORED(HV_VREG_"+name+","in line)for name in names[:-1]]
    status_start=primary.index("        case HV_VREG_GXF_STATUS_EL1:")
    lines.append(primary[status_start:primary.index("        case ",status_start+1)].rstrip())
    text="#include "+json.dumps(str(Path(unit).resolve()))+"\n"
    text+='int fixups_source_read(void*p,unsigned vreg,u64*out){struct hv_sprr_cpu*cpu=&((struct adapter_state*)p)->cpus[0];bool is_read=true;u64 wval=0,rval=0;\n'
    text+=selector+'switch(vreg){\n'+"\n".join(lines)+'\ndefault:return 0;}*out=rval;return 1;}\n'
    text+='const unsigned fixups_source_ids[]={'+','.join('HV_VREG_'+name for name in names)+'};\n'
    src,library=out/"fixups_read_source.c",out/"fixups_read_source.so"
    src.write_text(text)
    command=["cc","-shared","-fPIC","-std=gnu11","-O2","-Wall","-Wextra","-Werror",
             "-Wno-unused-parameter","-Wno-unused-function","-Wl,--no-undefined",str(src),"-o",str(library)]
    result=subprocess.run(command,capture_output=True,text=True)
    save(out/"build.json",dict(command=command,returncode=result.returncode,stderr=result.stderr,
        source_pin=raw_source.PIN,original_case_lines={name:primary[:primary.index(line)].count("\n")+1
            for name,line in zip(names,lines)},new_CPU_or_host=False,read_only=True))
    result.check_returncode()
    lib=C.CDLL(str(library.resolve()))
    lib.fixups_source_read.argtypes=[C.c_void_p,C.c_uint,C.POINTER(U)]
    lib.fixups_source_read.restype=C.c_int
    lib.adapter_genter_layout.argtypes=[C.c_void_p,C.POINTER(U)]
    lib.adapter_get.argtypes=[C.c_void_p,C.c_uint];lib.adapter_get.restype=U
    ids=(C.c_uint*len(names)).in_dll(lib,"fixups_source_ids")
    return lib,dict(zip(names,ids)),library


def prepare(out):
    """Compile only; no handle, source callback, CPU or guest execution."""
    out=Path(out);build_genter(out/"genter-source")
    _,ids,library=_build(out/"genter-source/genter_source_adapter.c",out/"read-source")
    receipt=dict(compiled=True,library=str(library.resolve()),source_pin=raw_source.PIN,
        register_ids=ids,register_word_bases={name:hex(word)for word,name in REGISTERS.items()},
        source_calls_executed=0,guest_words_executed=0,
        GL2_mapping="proxyclient_m1n1_hv_sprr.py REMAP[TPIDR_GL2]=SCXTNUM_EL1")
    save(out/"preparation.json",receipt)
    return receipt


def check_reconstruction(parent,out):
    """New source-only check: restore actual actors, execute no guest word."""
    from sptm_fixups_complete_check import restore as restore_current
    parent,out=Path(parent),Path(out)
    case=load(parent/"input.json.gz")
    receipts=[]
    for own,label,name,input_name in (
        (False,"original","target.json.gz","input-state.json.gz"),
        (True,"C","C-v1/C.json.gz","C-v1/input-state.json.gz")):
        before,completed=load(parent/input_name),load(parent/name)
        d,refresh=restore_current(case,completed)
        provider=None
        try:
            frame=stacks.live.cpu_frame(d.cpu)
            pstate=d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)
            banks=[d.cpu.reg_read(A.UC_ARM64_REG_SP_EL0),d.cpu.reg_read(A.UC_ARM64_REG_SP_EL1)]
            roots=stacks.live.context.banks(d.cpu)
            keys={key:d.cpu.cpr_read(*enc)for key,enc in f.mmu.prior.KEY_ENCODINGS.items()}
            provider=SourceAfterGENTER(case,before,completed,own,d,out/label)
            assert provider.failure is None
            assert provider.state()["source_state"]==completed["source_after"]
            assert stacks.live.cpu_frame(d.cpu)==frame
            assert d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)==pstate
            assert [d.cpu.reg_read(A.UC_ARM64_REG_SP_EL0),d.cpu.reg_read(A.UC_ARM64_REG_SP_EL1)]==banks
            assert stacks.live.context.banks(d.cpu)==roots
            assert {key:d.cpu.cpr_read(*enc)for key,enc in f.mmu.prior.KEY_ENCODINGS.items()}==keys
            assert not d.pac_fetches and not provider.replay_d.pac_fetches
            receipts.append(dict(actor=label,current_EL_mode=pstate&15,
                scratch_EL_mode=provider.replay_d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)&15,
                own_completed_source_reproduced=True,current_full_frame_SP_roots_keys_preserved=True,
                old_guest_words_executed=0,old_maintenance_words_executed=0,
                restore_refresh=refresh))
            print("SOURCE_ONLY_RECONSTRUCTION_PASS",label,pstate&15,flush=True)
        finally:
            if provider is not None:provider.close()
            d.main_reader.close()
    result=dict(status="PASS_OWN_GENTER_SOURCE_RECONSTRUCTION",actors=receipts,
        guest_words_executed=0,maintenance_words_executed=0)
    save(out/"checks.json",result)
    return result


class _Replay:
    def __init__(self,owner,event):
        self.owner,self.host=owner,owner.host
        self.expected=iter(event["source_events"])
        self.helpers=iter(event["maintenance_helpers"])
        self.receipts=[]

    @property
    def events(self):return self.host.events
    @property
    def pending(self):return self.host.pending
    @pending.setter
    def pending(self,value):self.host.pending=value

    def event(self,kind,name,operand):
        old=next(self.expected)
        assert (kind,name,operand)==(old["kind"],old["name"],old["operand"])
        if kind=="sysop":
            helper=next(self.helpers)
            assert helper["operation"]==name
            pa,path=stacks.live.translate(self.owner.d,helper["helper_pc"])
            assert (pa,path)==(helper["physical"],helper["path"])
            assert int.from_bytes(self.owner.d.main_reader.read(pa,4),"little")==helper["word"]
            self.owner.p.prior.maintenance_events.append(copy.deepcopy(helper))
            self.receipts.append(dict(operation=name,pc=helper["helper_pc"],physical=pa,
                word=helper["word"],path=path,execution="own old helper word/PTE readproof; no CPU execution"))
        provenance=self.host.provenance
        try:
            self.host.provenance=old["provenance"]
            value=self.host.event(kind,name,operand)
        finally:self.host.provenance=provenance
        assert value==old["value"] and self.host.events[-1]==old
        return value

    def finish(self):assert list(self.expected)==[] and list(self.helpers)==[]


class SourceAfterGENTER:
    def __init__(self,case,before,completed,own,d,out,*,exit_dir=None,vbar_dir=None):
        self.d,self.out,self.failure,self.cold=d,Path(out),None,None
        self.replay_d=None
        self.out.mkdir(parents=True,exist_ok=True)
        event=completed.get("GENTER_event")
        if not event or not event.get("completed"):
            self.failure=dict(kind="continuation",name="COMPLETED_OWN_GENTER_REQUIRED",
                saved_pending=completed.get("pending"),partial_source_after_preserved=True)
            save(self.out/"dependency.json",self.failure);return
        cpu_before=stacks.live.cpu_frame(d.cpu)
        pstate_before=d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)
        banks_before=[d.cpu.reg_read(A.UC_ARM64_REG_SP_EL0),d.cpu.reg_read(A.UC_ARM64_REG_SP_EL1)]
        roots_before=stacks.live.context.banks(d.cpu)
        journal=d.pac_fetches;count=len(journal)
        try:
            # Old source providers require their historical EL1t context.
            # Restore a separate CPU from this actor's actual pre-GENTER state;
            # never change the live, already valid SPTM EL1h recipient to EL1t.
            def reader_factory(plan):
                reader=LoaderBacking(plan)
                reader._xnu_indexed_receipt=indexed_enable(reader)
                return reader
            self.replay_d,replay_refresh,replay_restore=traces.restore(case,before,
                reader_factory=reader_factory)
            replay_cpu_before=stacks.live.cpu_frame(self.replay_d.cpu)
            replay_pstate_before=self.replay_d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)
            replay_roots_before=stacks.live.context.banks(self.replay_d.cpu)
            assert replay_pstate_before&15==4
            self.cold=prior.Source(case,before,own,self.replay_d,self.out/"own-pre-GENTER",
                exit_dir=exit_dir,vbar_dir=vbar_dir)
            self.p,self.host=self.cold.p,self.cold.host
            restored_before=self.cold.state()
            assert restored_before==before["xnu_source_state"]
            # The frozen GENTER receipt held HOST.events by reference: its
            # serialized source_before log includes that GENTER's callbacks.
            # Compare all bank fields and verify the precise journal suffix;
            # never assign a saved bank/log into the live source object.
            bank_before=copy.deepcopy(restored_before)
            recorded_before=copy.deepcopy(event["source_before"])
            restored_log=bank_before["post_guard"].pop("host_events")
            recorded_log=recorded_before["post_guard"].pop("host_events")
            assert bank_before==recorded_before
            aliased_log=recorded_log!=restored_log
            assert recorded_log==(restored_log+event["source_events"] if aliased_log else restored_log)
            abi=genter_abi(event["pc"],event["word"])
            assert event["word"]==prior.WORD and abi==event["ABI"]
            assert event["input_SP_EL1"]==before["cold_SP_banks"]["sp"][1]
            runtime=_Replay(self,event)
            answer=self.cold.backend.call(runtime,spsr=event["frame_in"]["pstate"],
                elr=abi["elr"],sp_el1=event["input_SP_EL1"],immediate=abi["immediate"])
            runtime.finish()
            assert answer["completed"] and answer["pending"] is None
            assert answer["events"]==event["source_events"]
            assert answer["frame"]==event["source_frame"]
            assert self.cold.state()==event["source_after"]==completed["source_after"]
            assert self.p.source.state()["context"]=="SPTM"
            returned=answer["frame"]
            assert (returned["elr"],returned["spsr"],returned["sp_el1"])==(
                event["frame_out"]["pc"],event["frame_out"]["pstate"],event["frame_out"]["sp"])
            # d belongs to the current consumer and can already have retired
            # SPTM instructions. Only the independent historical replay CPU
            # provides the old context; never project that frame back to d.
            assert stacks.live.cpu_frame(d.cpu)==cpu_before
            assert d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)==pstate_before
            assert [d.cpu.reg_read(A.UC_ARM64_REG_SP_EL0),d.cpu.reg_read(A.UC_ARM64_REG_SP_EL1)]==banks_before
            assert stacks.live.context.banks(d.cpu)==roots_before
            assert d.pac_fetches is journal and len(journal)==count
            assert stacks.live.cpu_frame(self.replay_d.cpu)==replay_cpu_before
            assert self.replay_d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)==replay_pstate_before
            assert stacks.live.context.banks(self.replay_d.cpu)==replay_roots_before
            assert not self.replay_d.pac_fetches
            self.world=self.cold.rebuilt.original
            self.lib,self.ids,_=_build(self.cold.backend.out/"genter_source_adapter.c",self.out/"read-source")
            layout=(U*6)();self.lib.adapter_genter_layout(self.p.source.handle,layout)
            assert layout[3]==self.p.source.handle and layout[4]+layout[5]==1
            indices=[0,1,2]+[100+j*100+i for j in range(2)for i in range(len(raw_source.MMU_FIELDS))]
            indices += [400+i for i in range(len(raw_source.SHADOW_FIELDS))]
            indices += [500+j*16+i for j in range(3)for i in range(len(raw_source.EXC_FIELDS))]
            assert all(self.p.source.lib.adapter_get(self.p.source.handle,i)==
                       self.lib.adapter_get(self.p.source.handle,i)for i in indices)
            patcher=(raw_source.SOURCE_DIR/"proxyclient_m1n1_hv_sprr.py").read_text()
            table=next(n.value for n in ast.parse(patcher).body if isinstance(n,ast.Assign)
                and any(isinstance(t,ast.Name)and t.id=="REMAP"for t in n.targets))
            remaps={k.attr:v.attr for k,v in zip(table.keys,table.values)}
            assert remaps["TPIDR_GL2"]=="SCXTNUM_EL1"
            self.initial=copy.deepcopy(self.cold.state())
            save(self.out/"reconstruction.json",dict(actor="C"if own else"original",
                source_pin=raw_source.PIN,own_GENTER_frame_reproduced=True,
                own_source_after_reproduced=True,old_maintenance_readproof=runtime.receipts,
                source_before_callback_log=dict(serialized_log_alias=aliased_log,
                    restored_prefix_events=len(restored_log),recorded_events=len(recorded_log),
                    verified_new_callback_suffix=len(event["source_events"])),
                actual_old_CPU_maintenance_reexecuted=0,old_guest_words_reexecuted=0,
                current_CPU_frame_unchanged=True,current_SP_banks_unchanged=True,
                current_roots_unchanged=True,completed_source_fields_assigned=0,
                replay_CPU_origin="same actor's own GENTER input-state argument",
                replay_CPU_distinct_from_current=self.replay_d.cpu is not d.cpu,
                replay_PSTATE=replay_pstate_before,current_PSTATE=pstate_before,
                replay_CPU_frame_unchanged=True,replay_CPU_roots_unchanged=True,
                replay_backend_refresh=replay_refresh,replay_fetch_restore=replay_restore,
                replay_indexed_writes=self.replay_d.main_reader._xnu_indexed_receipt,
                exception_readers="existing world.Source.exc.return_exc/ids[ESR_GL1,SPSR_GL1,ELR_GL1]",
                TPIDR_GL1_reader="original VREG_STORED tpidr_gl1; same-handle sidecar",
                TPIDR_GL2_reader="original patcher REMAP to own HOST SCXTNUM_EL1",
                GXF_STATUS_EL1_reader="original guarded-status case/sprr_guarded(cpu)",
                later_source_reads_replayed_by="caller; own archived read journal"))
        except BaseException:
            if self.cold is not None:self.cold.close()
            if self.replay_d is not None:self.replay_d.main_reader.close()
            raise

    def state(self):
        return copy.deepcopy(dict(source_state=None if self.cold is None else self.cold.state(),failure=self.failure))

    def call(self,kind,pc,operand):
        reason=copy.deepcopy(self.failure)
        event=dict(kind=kind,pc=pc,word=operand,operand=operand,known=False,value=0,
            execution="same-handle original-source read-only MRS",native_hardware_completion=False)
        if reason is None and (kind!=12 or operand&0xFFFFFFE0 not in REGISTERS):
            reason=dict(kind="instruction",name="UNSUPPORTED_FIXUPS_SOURCE_MRS",word=operand)
        if reason is not None:
            event["pending"]=reason;return False,0,event
        d=self.d
        cpu_before=stacks.live.cpu_frame(d.cpu)
        pstate=d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)
        banks=[d.cpu.reg_read(A.UC_ARM64_REG_SP_EL0),d.cpu.reg_read(A.UC_ARM64_REG_SP_EL1)]
        roots=stacks.live.context.banks(d.cpu)
        pa,path=stacks.live.translate(d,pc);raw=d.main_reader.read(pa,4)
        assert int.from_bytes(raw,"little")==operand==int.from_bytes(d.main_words[pc],"little")
        name=REGISTERS[operand&0xFFFFFFE0]
        before=copy.deepcopy(self.cold.state());value=U();start=len(self.host.events)
        if name in ("ESR_GL1","SPSR_GL1","ELR_GL1"):
            assert self.world.exc.return_exc(self.p.source.handle,self.world.ids[name],True,0,C.byref(value))
            field={"ESR_GL1":"esr","SPSR_GL1":"spsr","ELR_GL1":"elr"}[name]
            route="existing original return_exc VREG_STORED exc[guarded_context]."+field
        elif name in ("TPIDR_GL1","GXF_STATUS_EL1"):
            assert self.lib.fixups_source_read(self.p.source.handle,self.ids[name],C.byref(value))
            route=("original VREG_STORED cpu.tpidr_gl1"if name=="TPIDR_GL1"else
                "original GXF_STATUS_EL1 case: sprr_guarded(cpu) ? GXF_STATUS_GUARDED : 0")
        else:
            answer=self.host.event("mrs","SCXTNUM_EL1",0)
            if answer is None:reason=copy.deepcopy(self.host.pending)
            else:value.value=answer
            route="original REMAP TPIDR_GL2 -> HOST SCXTNUM_EL1"
        if name!="TPIDR_GL2":assert self.cold.state()==before
        assert stacks.live.cpu_frame(d.cpu)==cpu_before
        assert d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)==pstate
        assert [d.cpu.reg_read(A.UC_ARM64_REG_SP_EL0),d.cpu.reg_read(A.UC_ARM64_REG_SP_EL1)]==banks
        assert stacks.live.context.banks(d.cpu)==roots
        event.update(known=reason is None,value=int(value.value),source_register=name,reader=route,
            physical=pa,path=copy.deepcopy(path),source_events=copy.deepcopy(self.host.events[start:]),
            source_after=copy.deepcopy(self.cold.state()),
            CPU_GPR_PC_projected=False,instruction_retired=False)
        if reason is not None:event["pending"]=reason
        return reason is None,int(value.value),event

    def close(self):
        if self.cold is not None:self.cold.close()
        if self.replay_d is not None:
            self.replay_d.main_reader.close()
            self.replay_d=None


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    actions=parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--prepare-only",type=Path)
    actions.add_argument("--replay-check",type=Path,help="completed actual GENTER scope; source-only")
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    if args.prepare_only:
        receipt=prepare(args.prepare_only)
        print("PREPARED_FIXUPS_SOURCE_READS",receipt["library"],flush=True)
    else:
        receipt=check_reconstruction(args.replay_check,args.output or args.replay_check/"source-reconstruction-check")
        print(receipt["status"],flush=True)
