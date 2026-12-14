"""Reconstruct one actor's completed KC GENTER bank, then read guarded MRS.

SourceAfterGENTER(case,before,completed,own,d,out,*,exit_dir=None,vbar_dir=None)
borrows the CURRENT post-GENTER CPU, never restoring historical XNU SP banks.
before is that actor's GENTER input-state; completed is its saved checker output.
call(12,pc,raw_word)->(known,value,event) is source-only: no GPR/PC/fetch change.
ESR_GL1 and TPIDR_GL1 use original stored cases. Actual D53EFB2x words encode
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
import sptm_entry_sprr_source as raw_source
from sptm_genter_source import build as build_genter, genter_abi
from vnode_reference_check import U,save

stacks,f,A = prior.stacks,prior.f,prior.A
REGISTERS = {0xD53EFAA0:"ESR_GL1",0xD53EFA20:"TPIDR_GL1",0xD53EFB20:"TPIDR_GL2"}


def _build(unit,out):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    primary=(raw_source.SOURCE_DIR/"src_hv_hv_sprr.c").read_text()
    start=primary.index("    enum hv_sprr_context guarded_context = HV_SPRR_SPTM;")
    selector=primary[start:primary.index("    switch (vreg)",start)]
    names=("ESR_GL1","TPIDR_GL1")
    lines=[next(line for line in primary.splitlines()if "VREG_STORED(HV_VREG_"+name+","in line)for name in names]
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
            self.cold=prior.Source(case,before,own,d,self.out/"own-pre-GENTER",exit_dir=exit_dir,vbar_dir=vbar_dir)
            self.p,self.host=self.cold.p,self.cold.host
            assert self.cold.state()==event["source_before"]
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
            assert (cpu_before["pc"],pstate_before,cpu_before["sp"])==(
                returned["elr"],returned["spsr"],returned["sp_el1"])
            assert banks_before==completed["current_SP_banks"]["sp"]
            assert stacks.live.cpu_frame(d.cpu)==cpu_before
            assert d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)==pstate_before
            assert [d.cpu.reg_read(A.UC_ARM64_REG_SP_EL0),d.cpu.reg_read(A.UC_ARM64_REG_SP_EL1)]==banks_before
            assert stacks.live.context.banks(d.cpu)==roots_before
            assert d.pac_fetches is journal and len(journal)==count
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
            self.initial=self.cold.state()
            save(self.out/"reconstruction.json",dict(actor="C"if own else"original",
                source_pin=raw_source.PIN,own_GENTER_frame_reproduced=True,
                own_source_after_reproduced=True,old_maintenance_readproof=runtime.receipts,
                actual_old_CPU_maintenance_reexecuted=0,old_guest_words_reexecuted=0,
                current_CPU_frame_unchanged=True,current_SP_banks_unchanged=True,
                current_roots_unchanged=True,completed_source_fields_assigned=0,
                ESR_reader="existing world.Source.exc.return_exc/ids[ESR_GL1]",
                TPIDR_GL1_reader="original VREG_STORED tpidr_gl1; same-handle sidecar",
                TPIDR_GL2_reader="original patcher REMAP to own HOST SCXTNUM_EL1"))
        except BaseException:
            if self.cold is not None:self.cold.close()
            raise

    def state(self):
        return dict(source_state=None if self.cold is None else self.cold.state(),failure=copy.deepcopy(self.failure))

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
        before=self.cold.state();value=U();start=len(self.host.events)
        if name=="ESR_GL1":
            assert self.world.exc.return_exc(self.p.source.handle,self.world.ids[name],True,0,C.byref(value))
            route="existing original return_exc VREG_STORED exc[guarded_context].esr"
        elif name=="TPIDR_GL1":
            assert self.lib.fixups_source_read(self.p.source.handle,self.ids[name],C.byref(value))
            route="original VREG_STORED cpu.tpidr_gl1"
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
            physical=pa,path=path,source_events=self.host.events[start:],source_after=self.cold.state(),
            CPU_GPR_PC_projected=False,instruction_retired=False)
        if reason is not None:event["pending"]=reason
        return reason is None,int(value.value),event

    def close(self):
        if self.cold is not None:self.cold.close()


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare-only",type=Path,required=True)
    receipt=prepare(parser.parse_args().prepare_only)
    print("PREPARED_FIXUPS_SOURCE_READS",receipt["library"],flush=True)
