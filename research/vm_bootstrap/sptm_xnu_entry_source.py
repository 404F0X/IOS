"""Rebuild one actor's original source through its saved GEXIT, source-only."""
from __future__ import annotations
import copy
import ctypes as C
from pathlib import Path

import sptm_boot_args_return_check as world
from sptm_entry_sprr_source import CALLBACK, EVENTS
from sptm_guarded_entry_domain import Runtime
from vnode_reference_check import U, load, save

stacks,f,A=world.stacks,world.f,world.A


class Source:
    def __init__(self,case,saved,own,d,out,exit_dir):
        self.d,self.saved,self.out=d,saved,Path(out)
        self.out.mkdir(parents=True,exist_ok=True)
        name="C-v1/C.json.gz" if own else "target.json.gz"
        exit_dir=Path(exit_dir)
        before_input=load(exit_dir/("C-v1/input-state.json.gz" if own else "input-state.json.gz"))
        completed=load(exit_dir/name)
        self.return_pstate=next(e for e in completed["architecture_events"]
            if e["kind"]=="GEXIT")["frame_in"]["pstate"]
        before=stacks.live.cpu_frame(d.cpu)
        roots=stacks.live.context.banks(d.cpu)
        # This constructor already replays cold/control/guarded histories by
        # source calls, borrowing HOST directly for their old sysops.
        self.original=world.Source(case,before_input,own,d,self.out/"pre-return")
        self.p=self.original.p
        self.host=self.original.host
        self.readproof=[]
        try:
            for old in completed["architecture_events"]:
                if old["kind"]=="GEXIT":
                    self._gexit(old)
                    continue
                offset=old["pc"]-f.base(case)
                register=old.get("source_register")
                if offset==0x75DF4:
                    answer=self.p.source.call("sysreg",self.host,register="SPRR_PERM_EL0",
                        value=old["operand"],spsr=self.return_pstate)
                    assert answer["completed"] and answer["events"]==old["source_events"]
                    assert answer["result"]==old["value"]
                elif register in self.original.ids:
                    value=U()
                    assert self.original.exc.return_exc(self.p.source.handle,self.original.ids[register],
                        old["kind"]==12,0 if old["kind"]==12 else old["operand"],C.byref(value))
                    assert value.value==old["value"]
                elif register=="TPIDR_GL2":
                    assert self.host.event("mrs","SCXTNUM_EL1",0)==old["value"]
                elif register in ("GXF_STATUS_EL1","TPIDR_EL2"):
                    pass # Read-only CPU projections: no source storage effect.
                else:
                    assert old.get("execution")=="actual retained-CPU MSR PAN0",old
                self.readproof.append(dict(pc=old["pc"],kind=old["kind"],register=register))
            assert self.original.state()==completed["source_return_state"]
            # The ten retired KC words changed only two ordinary HOST thread
            # registers. Reapply their own events after the original GEXIT.
            history=saved["post_guard"]["host_events"]
            assert history[:len(self.host.events)]==self.host.events
            for old in history[len(self.host.events):]:
                assert old["kind"]=="msr" and old["name"] in ("TPIDR_EL1","TPIDRRO_EL0")
                self.host.writable.add(old["name"])
                provenance=self.host.provenance
                self.host.provenance=old["provenance"]
                assert self.host.event(old["kind"],old["name"],old["operand"])==old["value"]
                self.host.provenance=provenance
                assert self.host.events[-1]==old
            assert self.p.state()==saved["post_guard"]
            assert stacks.live.cpu_frame(d.cpu)==before and stacks.live.context.banks(d.cpu)==roots
            assert not d.pac_fetches
            self.initial=self.state()
            save(self.out/"reconstruction.json",dict(actor="C" if own else "original",
                exit_parent=str(exit_dir),source_matches_own_GEXIT=True,
                source_matches_own_KC_parent=True,readproof=self.readproof,
                current_CPU_frame_unchanged=True,current_roots_unchanged=True,
                old_guest_words_reexecuted=0,old_CPU_maintenance_reexecuted=0,
                completed_source_fields_assigned=0))
        except BaseException:
            self.original.close()
            raise

    def _gexit(self,old):
        original=self.original
        expected=iter(old["source_events"])
        maintenance=iter(old["maintenance_helpers"])
        bridge_errors=[]
        @CALLBACK
        def bridge(kind,name,operand,output):
            try:
                event=next(expected)
                operation,register=EVENTS[kind],name.decode()
                assert (operation,register,int(operand))==(event["kind"],event["name"],event["operand"])
                if operation=="sysop":
                    helper=next(maintenance)
                    assert helper["operation"]==register
                    pa,path=stacks.live.translate(self.d,helper["helper_pc"])
                    assert (pa,path)==(helper["physical"],helper["path"])
                    assert int.from_bytes(self.d.main_reader.read(pa,4),"little")==helper["word"]
                    # Receipt reconstruction, not a source/completed-bank write.
                    self.p.prior.maintenance_events.append(copy.deepcopy(helper))
                value=self.host.event(operation,register,int(operand))
                assert value==event["value"] and self.host.events[-1]==event
                output[0]=value
                return 1
            except BaseException as exc:
                bridge_errors.append(repr(exc));return 0
        frame=old["frame_in"]
        context=C.create_string_buffer(self.p.prior.backend._context_bytes)
        result=(U*3)()
        status=original.exc.return_gexit(self.p.source.handle,context,frame["pstate"],old["pc"]+4,
                                        frame["sp"],bridge,result)
        assert status==0 and not bridge_errors,(status,bridge_errors,self.host.pending)
        assert list(expected)==[] and list(maintenance)==[]
        assert dict(pstate=int(result[0]),pc=int(result[1]),sp=int(result[2]))==old["frame_out"]
        assert original.state()==old["source_after"]
        self.readproof.append(dict(pc=old["pc"],kind="GEXIT",frame=old["frame_out"],
            source_callbacks=len(old["source_events"]),old_maintenance_readproof=len(old["maintenance_helpers"])))

    def vbar(self,pc,operand):
        d=self.d
        cpu_before=stacks.live.cpu_frame(d.cpu)
        roots=stacks.live.context.banks(d.cpu)
        count=len(self.p.prior.maintenance_events)
        answer=self.p.source.call("guest_vbar",Runtime(self.p.prior),register="VBAR_EL1",
            value=operand,spsr=d.cpu.reg_read(A.UC_ARM64_REG_PSTATE))
        answer["new_maintenance"]=self.p.prior.maintenance_events[count:]
        if answer["completed"]:
            read=self.p.source.call("guest_vbar",self.host,register="VBAR_EL1",is_read=True)
            assert read["completed"] and read["result"]==operand and not read["events"]
            answer["readback"]=read["result"]
        assert stacks.live.cpu_frame(d.cpu)==cpu_before and stacks.live.context.banks(d.cpu)==roots
        answer["source_after"]=self.state()
        return answer

    def state(self):
        return self.original.state()

    def close(self):
        self.original.close()
