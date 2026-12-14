"""Actual75D54 caller on retained independent constructor-ABI actors.

Source-only journals reconstruct each actor's bank; actual new GEXIT uses
that same handle and projects its frame on the retained software CPU.
"""
from __future__ import annotations

import argparse
import ast
import copy
import ctypes as C
from pathlib import Path
import re
import subprocess

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_REG, ARM64_OP_MEM
import sptm_boot_args_state_check as body
import sptm_io_source_guarded_check as lineage
from sptm_post_guard_registers import Registers
from vnode_reference_check import Action, Bus, U, compressed, load, save

io, stacks, f, A = body.io, body.stacks, body.f, body.A
HERE = Path(__file__).resolve().parent
START, GEXIT, WORD = 0x75D54, 0x60EB0, 0x00201400
RANGES = ((START, 0x75E14), (0x60E50, 0x60EB4))


class Frame(C.Structure):
    _fields_ = [(name,U) for name in ("pc","sp","pstate")]


World = C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.POINTER(Frame),C.POINTER(Frame))


def instructions():
    raw = body.FIRMWARE.read_bytes()
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True
    rows = []
    for lo, hi in RANGES:
        for pc in range(lo, hi, 4):
            word = raw[pc - 0x4000:pc - 0x3FFC]
            row = next(iter(cs.disasm(word, pc)), None)
            assert row is not None or (pc == GEXIT and word == bytes.fromhex("00142000"))
            rows.append((pc, word, row))
    return rows


def emit():
    def number(i, n):
        name = i.reg_name(n)
        if name in ("sp", "wsp"): return 31
        if name in ("xzr", "wzr"): return 32
        if name == "fp": return 29
        if name == "lr": return 30
        return int(name[1:])

    def value(i, op):
        if op.type == ARM64_OP_IMM:
            text = "UINT64_C(0x%x)" % (op.imm & f.M)
        else:
            assert op.type == ARM64_OP_REG
            text = "reg(h,%d)" % number(i, op.reg)
            if i.reg_name(op.reg).startswith("w"): text = "(uint32_t)" + text
        if op.shift.value: text = "(%s<<%d)" % (text, op.shift.value)
        return text

    def dest(i, text):
        if i.reg_name(i.operands[0].reg).startswith("w"): text = "(uint32_t)(%s)" % text
        return "set(h,%d,%s);" % (number(i, i.operands[0].reg), text)

    def addr(i, op):
        assert op.type == ARM64_OP_MEM and not op.mem.index
        return "reg(h,%d)%+d" % (number(i, op.mem.base), op.mem.disp)

    def arm(pc, raw, i):
        if i is None: return "next=world(h,UINT64_C(0x201400));"
        m, a = i.mnemonic, i.operands
        if m == "nop": return ""
        if m in ("adr", "adrp"): return dest(i, "S(%x)" % a[1].imm)
        if m == "mov": return dest(i, value(i, a[1]))
        if m == "movk": return "movk(h,%d,UINT64_C(0x%x),%d);" % (
                number(i, a[0].reg), a[1].imm, a[1].shift.value)
        if m in ("add", "sub", "and", "orr"):
            return dest(i, value(i, a[1]) + dict(add="+", sub="-", **{"and": "&", "orr": "|"})[m] + value(i, a[2]))
        if m == "cmp": return "(void)sub_flags(h,%s,%s);" % (value(i, a[0]), value(i, a[1]))
        if m == "b": return "next=S(%x);" % a[0].imm
        if m.startswith("b."): return "if(cond(h,%d))next=S(%x);" % ({"eq": 0, "ne": 1, "gt": 12}[m[2:]], a[0].imm)
        if m in ("cbz", "cbnz"): return "if(%s%s0)next=S(%x);" % (value(i,a[0]), "==" if m=="cbz" else "!=", a[1].imm)
        if m == "tbz": return "if(!(%s&BIT(%d)))next=S(%x);" % (value(i,a[0]),a[1].imm,a[2].imm)
        if m in ("ldr", "ldrh"):
            return dest(i, "read_word(h,%s,%d)" % (addr(i,a[1]), 2 if m=="ldrh" else 4 if i.reg_name(a[0].reg).startswith("w") else 8))
        if m in ("str", "strb"):
            return "write_word(h,%s,%d,%s);" % (addr(i,a[1]), 1 if m=="strb" else 8, value(i,a[0]))
        if m == "stp":
            base=number(i,a[2].mem.base)
            pre="set(h,%d,reg(h,%d)%+d);" % (base,base,a[2].mem.disp) if i.writeback else ""
            address="reg(h,%d)" % base if i.writeback else addr(i,a[2])
            return pre+"{U first=%s,second=%s,address=%s;write_word(h,address,8,first);write_word(h,address+8,8,second);}" % (value(i,a[0]),value(i,a[1]),address)
        if m == "mrs": return dest(i, "action(h,12,UINT64_C(0x%x),UINT64_C(0x%x))" % (int.from_bytes(raw,"little"),int.from_bytes(raw,"little")))
        if m == "msr":
            return "(void)action(h,13,UINT64_C(0x%x),%s);" % (int.from_bytes(raw,"little"),value(i,a[1]))
        if m == "bl":
            return "set(h,30,next);next=S(%x);" % a[0].imm if a[0].imm==0x60E50 else "pending(h,S(%x));" % a[0].imm
        if m in ("wfe", "brk"): return "halt(h,4,h->pc,UINT64_C(0x%x),0);" % int.from_bytes(raw,"little")
        raise ValueError((hex(pc),m,i.op_str))

    path = HERE / "sptm_boot_args_return.c"
    before, rest = path.read_text().split("/* BEGIN FIXED WORDS */")
    _, after = rest.split("/* END FIXED WORDS */")
    lines = ["        case 0x%x: /* %s %s */ %s break;" %
             (pc, raw[::-1].hex().upper(), (i.mnemonic+" "+i.op_str) if i else "GEXIT", arm(pc,raw,i))
             for pc,raw,i in instructions()]
    path.write_text(before+"/* BEGIN FIXED WORDS */\n"+"\n".join(lines)+"\n/* END FIXED WORDS */"+after)
    print("emitted",len(lines),flush=True)


class Source:
    def __init__(self, case, saved, own, d, out):
        self.saved, self.d, self.base, self.out = saved, d, f.base(case), out
        root = Path(case["io_source_guarded_lineage"]["output"])
        tree = lineage.paths(root)
        name = "C-v1/C.json.gz" if own else "target.json.gz"
        sources = {key: Path(value) for key,value in load(root/"source-paths.json")["paths"].items()}
        before, roots = stacks.live.cpu_frame(d.cpu), stacks.live.context.banks(d.cpu)
        with lineage.providers(sources):
            p = lineage.nxs.reconstruct(case, tree["post-guard"],
                load(tree["post-guard"] / name), own, d, out / "reconstruction")
        self.p, self.host = p, p.host
        self.registers = Registers(p, out / "reconstruction")
        self.replayed = []
        try:
            for stage in ("thread-pointer", "controls"):
                state = load(tree[stage]/name)
                for event in state["architecture_events"]:
                    if not event.get("known", True):
                        continue
                    for row in event.get("host_remap", []):
                        if row["kind"] == "msr":
                            assert row["name"] == "TPIDR_EL1"
                            self.host.writable.add(row["name"])
                        v = self.host.event(row["kind"],row["name"],row["operand"])
                        assert v == row["value"]
                    operation, register = event.get("execution"), event.get("source_register")
                    read = event["kind"] == 12
                    if operation == "pinned guarded register handler":
                        v = self.registers.access(register, 4, write=None if read else event["operand"])
                    elif operation == "pinned control shadow":
                        result = p.control.call(self.host,register=register,is_read=read,value=0 if read else event["operand"])
                        assert result["completed"]
                        v = result["result"]
                    elif operation in ("guest_gxf_stored", "sysreg", "guest_vbar"):
                        result = p.source.call(operation,self.host,register=register,value=event["operand"],spsr=4)
                        assert result["completed"] and result["events"] == event["source_events"]
                        v = result["result"]
                    else:
                        continue
                    assert v == event["value"],(stage,register,v,event["value"])
                    self.replayed.append(dict(stage=stage,pc=event["pc"],register=register,value=v))
                assert p.state() == state["post_guard"],stage
                assert self.registers.snapshot() == state["guarded_slots"]
                assert p.control.state() == state["control_slots"]
            history = saved["post_guard"]["host_events"]
            assert history[:len(self.host.events)] == self.host.events
            for event in history[len(self.host.events):]:
                provenance=self.host.provenance
                self.host.provenance=event["provenance"]
                value = self.host.event(event["kind"],event["name"],event["operand"])
                self.host.provenance=provenance
                assert value == event["value"] and self.host.events[-1] == event
            assert p.state() == saved["post_guard"]
            assert self.registers.snapshot() == saved["guarded_slots"]
            assert p.control.state() == saved["control_slots"]
            assert stacks.live.cpu_frame(d.cpu) == before and stacks.live.context.banks(d.cpu) == roots
            save(out/"source-reconstruction.json",dict(actor="C" if own else "original",
                scope_root=str(root),replayed=self.replayed,source_matches_own_parent=True,
                current_CPU_unchanged=True,current_roots_unchanged=True,old_guest_words_reexecuted=0))
            self.exc = self._exception_adapter()
        except BaseException:
            p.close()
            raise
        self.initial = self.state()

    def _exception_adapter(self):
        from sptm_entry_sprr_source import SOURCE_DIR, _function
        primary = (SOURCE_DIR/"src_hv_hv_sprr.c").read_text()
        start = primary.index("    enum hv_sprr_context guarded_context = HV_SPRR_SPTM;")
        selector = primary[start:primary.index("    switch (vreg)", start)]
        names = ("ELR_GL1", "SPSR_GL1", "ASPSR_GL1", "ESR_GL1")
        lines = [next(row for row in primary.splitlines() if "VREG_STORED(HV_VREG_"+n+"," in row) for n in names]
        unit = self.p.prior.backend.out/"genter_source_adapter.c"
        text = '#include "'+str(unit.resolve())+'"\n'
        text += 'int return_exc(void*p,unsigned vreg,bool is_read,u64 wval,u64*out){struct hv_sprr_cpu*cpu=&((struct adapter_state*)p)->cpus[0];u64 rval=0;\n'
        text += selector+'switch(vreg){\n'+"\n".join(lines)+'\ndefault:return 0;}*out=rval;return 1;}\n'
        text += 'const unsigned return_exc_ids[]={'+','.join("HV_VREG_"+n for n in names)+'};\n'
        line,body_text=_function(primary,"hv_gxf_gexit")
        text += '#line %d "src/hv/hv_sprr.c"\n'%line+body_text
        text += r'''
int return_gexit(void*p,void*context,u64 spsr,u64 elr,u64 sp,
                 event_cb callback,u64*frame) {
    active=p;runtime_event=callback;
    struct exc_info*ctx=context;
    memset(ctx,0,sizeof(*ctx));ctx->spsr=spsr;ctx->elr=elr;ctx->sp[1]=sp;
    int status=setjmp(stop_at_dependency);bool handled=false;
    if(!status)handled=hv_gxf_gexit(ctx);
    frame[0]=ctx->spsr;frame[1]=ctx->elr;frame[2]=ctx->sp[1];
    runtime_event=NULL;return status?1:handled?0:2;
}
'''
        src, lib = self.out/"exception-source.c", self.out/"exception-source.so"
        src.write_text(text)
        command = ["cc","-shared","-fPIC","-std=gnu11","-O2","-Wall","-Wextra","-Werror",
                   "-Wno-unused-parameter","-Wno-unused-function","-Wl,--no-undefined",str(src),"-o",str(lib)]
        proc=subprocess.run(command,capture_output=True,text=True)
        save(self.out/"exception-build.json",dict(command=command,returncode=proc.returncode,stderr=proc.stderr,
            original_case_lines=[primary[:primary.index(row)].count("\n")+1 for row in lines],
            handler="original VREG_STORED and guarded_context selector",new_CPU_or_host=False))
        proc.check_returncode()
        result=C.CDLL(str(lib.resolve()))
        result.return_exc.argtypes=[C.c_void_p,C.c_uint,C.c_bool,U,C.POINTER(U)]
        from sptm_entry_sprr_source import CALLBACK
        result.return_gexit.argtypes=[C.c_void_p,C.c_void_p,U,U,U,CALLBACK,C.POINTER(U)]
        patcher=(SOURCE_DIR/"proxyclient_m1n1_hv_sprr.py").read_text()
        tree=ast.parse(patcher)
        constant=next(n for n in tree.body if isinstance(n,ast.Assign)
            and any(isinstance(t,ast.Name) and t.id=="GEXIT" for t in n.targets))
        assert ast.literal_eval(constant.value)==WORD
        assert 'elif w == GEXIT:\n            a[i] = _hvc(GEXIT & 0xffff)' in patcher
        hvc=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="_hvc")
        namespace={}
        exec(compile(ast.Module(body=[hvc],type_ignores=[]),"pinned:_hvc","exec"),namespace)
        self.exit_abi=dict(word=WORD,patched_hvc_word=namespace["_hvc"](WORD&0xffff),
            immediate=WORD&0xffff,source_dispatch="src/hv/hv_sprr.c:2002..2003",
            original_body_line=line,patcher="proxyclient_m1n1_hv_sprr.py:313,353..354")
        ids=(C.c_uint*len(names)).in_dll(result,"return_exc_ids")
        self.ids=dict(zip(names,ids))
        return result

    def state(self):
        slots={}
        for name in ("VBAR_GL1","S3_6_C15_C8_5","PMCR1_GL1","GXF_STATUS_EL1"):
            value=U()
            assert self.registers.lib.post_guard_case(self.p.source.handle,self.registers.ids[name],
                self.d.cpu.reg_read(A.UC_ARM64_REG_PSTATE),True,0,C.byref(value))
            slots[name]=value.value
        return dict(post_guard=self.p.state(),guarded_slots=slots,
                    control_slots=self.p.control.state(),
                    actual_source_maintenance=list(self.p.prior.maintenance_events))

    def exit(self,pc,word,frame):
        from sptm_entry_sprr_source import CALLBACK,EVENTS
        d,p=self.d,self.p
        assert pc==self.base+GEXIT and word==WORD
        pa,path=stacks.live.translate(d,pc)
        raw=d.main_reader.read(pa,4)
        assert raw==WORD.to_bytes(4,"little")
        before_roots=stacks.live.context.banks(d.cpu)
        before=self.state();start=len(self.host.events)
        helpers=len(p.prior.maintenance_events)
        @CALLBACK
        def bridge(kind,name,operand,out):
            try:
                operation,register=EVENTS[kind],name.decode()
                if operation=="sysop":
                    assert p.ordering_reason(14 if register.startswith("tlbi ") else 11) is None
                    p.prior.maintenance(register)
                    p.prior.maintenance_events[-1]["induced_by"]="original m1n1 GEXIT source; new helper, no guest prefix replay"
                value=self.host.event(operation,register,int(operand))
                if value is None:return 0
                out[0]=value;return 1
            except Exception as error:
                self.host.pending=dict(kind="callback-error",name=type(error).__name__,error=str(error))
                return 0
        context=C.create_string_buffer(p.prior.backend._context_bytes)
        result=(U*3)()
        status=self.exc.return_gexit(p.source.handle,context,frame["pstate"],pc+4,
                                    frame["sp"],bridge,result)
        source_frame=dict(pstate=int(result[0]),pc=int(result[1]),sp=int(result[2]))
        completed=status==0
        pending=None if completed else self.host.pending or dict(kind="source",
            name="GEXIT_NOT_HANDLED_CURRENT_CONTEXT" if status==2 else "SOURCE_GEXIT_PENDING")
        if status==1:p.source.terminal=pending
        event=dict(kind="GEXIT",pc=pc,word=word,operand=word,known=completed,value=source_frame["pc"],
            physical=pa,path=path,frame_in=frame,source_frame=source_frame,
            completed=completed,pending=pending,source_events=self.host.events[start:],
            source_before=before,source_after=self.state(),GEXIT_ABI=self.exit_abi,
            maintenance_helpers=p.prior.maintenance_events[helpers:],
            native_hardware_completion=False)
        if completed:
            d.cpu.reg_write(A.UC_ARM64_REG_PSTATE,source_frame["pstate"])
            d.cpu.reg_write(A.UC_ARM64_REG_SP,source_frame["sp"])
            d.cpu.reg_write(A.UC_ARM64_REG_PC,source_frame["pc"])
            event["frame_out"]=dict(source_frame)
            d.pac_fetches.append(dict(pc=pc,physical=pa,word=raw.hex(),path=path))
        assert stacks.live.context.banks(d.cpu)==before_roots
        event["current_roots_unchanged"]=True
        return completed,source_frame,event

    def control(self, kind, pc, operand):
        d, cpu, p = self.d, self.d.cpu, self.p
        raw=d.main_words[pc];word=int.from_bytes(raw,"little");offset=pc-self.base
        pa,path=stacks.live.translate(d,pc)
        assert d.main_reader.read(pa,4)==raw
        before=stacks.live.context.banks(cpu)
        event=dict(kind=kind,pc=pc,word=word,operand=operand,known=True,value=0,
                   physical=pa,path=path,native_hardware_completion=False)
        read=kind==12
        source_events=[]
        if word in (0xD53EF808,0xD53EFB28,0xD53CD048):
            assert read and operand==word
            if word==0xD53EF808:
                name="GXF_STATUS_EL1";value=self.registers.access(name,cpu.reg_read(A.UC_ARM64_REG_PSTATE))
            elif word==0xD53EFB28:
                name="TPIDR_GL2";value=self.host.event("mrs","SCXTNUM_EL1",0)
            else:
                name="TPIDR_EL2";value=cpu.cpr_read(*stacks.TPIDR)
            assert value is not None
            cpu.reg_write(f.rid(word&31),value)
            event.update(source_register=name,value=value)
        elif offset==0x75DF4:
            assert kind==13 and word==0xD51EF1A8
            answer=p.source.call("sysreg",self.host,register="SPRR_PERM_EL0",value=operand,
                                 spsr=cpu.reg_read(A.UC_ARM64_REG_PSTATE))
            event.update(source_register="SPRR_PERM_EL0",source_events=answer["events"],
                         source_after=self.state())
            if not answer["completed"]:
                event.update(known=False,pending=answer["pending"])
                return False,0,event
            value=answer["result"]
        elif offset in (0x60E74,0x60E78,0x60EA4,0x60EAC,0x603FC):
            name={0x60E74:"ELR_GL1",0x60E78:"SPSR_GL1",0x60EA4:"SPSR_GL1",0x60EAC:"ASPSR_GL1",0x603FC:"ESR_GL1"}[offset]
            v=U()
            assert self.exc.return_exc(p.source.handle,self.ids[name],read,0 if read else operand,C.byref(v))
            value=v.value
            if read:cpu.reg_write(f.rid(word&31),value)
            event.update(source_register=name,value=value,source_after=self.state(),
                         execution="original VREG_STORED on same reconstructed source CPU")
        elif offset==0x603F8:
            assert kind==13 and word==0xD500409F and operand==0
            cpu.emu_start(pc,0,count=1)
            assert cpu.reg_read(A.UC_ARM64_REG_PC)==pc+4
            value=0
            event.update(execution="actual retained-CPU MSR PAN0",value=0)
        else:
            event.update(known=False,pending="unadmitted original register or context operation")
            return False,0,event
        cpu.reg_write(A.UC_ARM64_REG_PC,pc+4)
        event["value"]=value
        assert stacks.live.context.banks(cpu)==before
        d.pac_fetches.append(dict(pc=pc,physical=pa,word=raw.hex(),path=path))
        return True,value,event

    def finish(self,data):
        data=body.carry(self.saved,data,body.Reads(self.saved))
        data.update(self.state(),constructor_return=True,function_ABI=True,actual_main=False,
            constructor_caller_connected=False,original_prefix_words_reexecuted=0,
            native_counter_sample=False,source_return_reconstruction=self.initial,
            source_return_state=self.state())
        data["architecture"]["PSTATE"]=self.d.cpu.reg_read(A.UC_ARM64_REG_PSTATE)
        return data

    def close(self):
        self.p.close()


def actor(case,saved,own,out,fn=None):
    d=stacks.restore(case,saved,START)
    rows,paths,events,errors=[],[],[],[]
    provider=None
    try:
        provider=Source(case,saved,own,d,out)
        if own:
            @Action
            def action(_,kind,pc,operand,value):
                try:
                    known,result,event=provider.control(kind,pc,operand)
                    events.append(event);value[0]=result
                    return int(known)
                except Exception as exc:
                    errors.append([hex(pc),repr(exc)]);return 0
            @World
            def exit(_,pc,word,initial,output):
                try:
                    known,frame,event=provider.exit(pc,word,{name:getattr(initial.contents,name)
                        for name in ("pc","sp","pstate")})
                    events.append(event)
                    if known:
                        for name,value in frame.items():setattr(output.contents,name,value)
                    return int(known)
                except Exception as exc:
                    errors.append([hex(pc),repr(exc)]);return 0
            bus=stacks.live.data_bus(d,rows,paths,errors,action)
            initial=stacks.live.regions.state_from(saved["final_state"],stacks.serial.State)
            result,final=body.dispatch.prior.parse.Result(),stacks.serial.State()
            pstate=U(d.cpu.reg_read(A.UC_ARM64_REG_PSTATE))
            status=fn(C.byref(bus),f.base(case),C.byref(initial),C.byref(pstate),exit,None,
                      C.byref(result),C.byref(final))
            dump=f.main.image.vr.pl.serial
            data=stacks.snapshot(d,saved,rows,paths,events,final.nzcv)
            data.update(result=dump(result),final_state=dump(final),errors=errors,
                strict=[[status,result.stop,result.missing,result.width]] if status else [],original_state_imported=False)
        else:
            cpu,base=d.cpu,f.base(case)
            stacks.live.track_memory(d,rows,paths)
            strict=[]
            while True:
                pc=cpu.reg_read(A.UC_ARM64_REG_PC)
                if pc not in d.main_words and pc!=base+GEXIT:
                    strict=[[4,pc,pc,0]];break
                if pc==base+GEXIT:
                    known,frame,event=provider.exit(pc,WORD,dict(pc=pc,
                        pstate=cpu.reg_read(A.UC_ARM64_REG_PSTATE),sp=cpu.reg_read(A.UC_ARM64_REG_SP)))
                    events.append(event)
                    if not known:strict=[[3,pc,WORD,0]];break
                    continue
                else:
                    raw=d.main_words[pc]
                    op,_=d.main_decoded[pc]
                    if op not in ("mrs","msr"):
                        cpu.emu_start(pc,0,count=1)
                        assert len(d.pac_fetches)<500,hex(pc-base)
                        continue
                    kind=12 if op=="mrs" else 13
                    word=int.from_bytes(raw,"little")
                    operand=word if kind==12 else (0 if pc-base==0x603F8 else cpu.reg_read(f.rid(word&31)))
                known,value,event=provider.control(kind,pc,operand)
                events.append(event)
                if not known:
                    strict=[[3,pc,int.from_bytes(raw,"little"),0]];break
            frame=stacks.live.cpu_frame(cpu)
            data=stacks.snapshot(d,saved,rows,paths,events,frame["nzcv"])
            data.update(frame=frame,stop=pc,status=strict[0][0] if strict else 0,
                        strict=strict,instructions=len(d.pac_fetches))
        return provider.finish(data)
    finally:
        if provider:provider.close()
        d.main_reader.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent",type=Path,default=body.OUT/"tail")
    parser.add_argument("--output",type=Path)
    parser.add_argument("--emit",action="store_true")
    args=parser.parse_args()
    if args.emit:emit();return
    out=args.output or args.parent/"return/actual-source-maintenance"
    co=out/"C-v1";co.mkdir(parents=True,exist_ok=True)
    case=copy.deepcopy(load(args.parent/"input.json.gz"))
    assert case["constructor_tail_ABI"]["native_counter_sample"] is False
    case["helper_ranges"] += [list(row)for row in RANGES]
    case["context_scope"]="constructor function ABI real75D54 caller, pinned same-handle GEXIT"
    ip=out/"input.json.gz"
    if not ip.exists() or not (out/"target.json.gz").exists() and not (co/"C.json.gz").exists():compressed(ip,case)
    assert load(ip)==case
    own_words={int(pc,16):int(word,16)for pc,word in re.findall(r"case 0x([0-9a-f]+): /\* ([0-9A-F]{8})",(HERE/"sptm_boot_args_return.c").read_text())}
    for pc,raw,_ in instructions():assert own_words[pc]==int.from_bytes(raw,"little")
    save(out/"source.json",dict(firmware=str(body.FIRMWARE),file_offset_bias=-0x4000,
        words=[[pc,raw.hex(),i.mnemonic+" "+i.op_str if i else "GEXIT"]for pc,raw,i in instructions()],
        parent=str(args.parent),source="own new-source guarded journals, original m1n1 stored cases/GEXIT",
        counter_input=case["constructor_tail_ABI"],main_caller_connected=False,
        world_word="60EB0 raw00142000 = word00201400 GEXIT; distinct from GENTER00201420"))
    save(out/"experiment.json",dict(hypothesis="own retained constructor return reaches original world/context dependency",
        expected="source-backed caller/MSR/context stores and GEXIT agree through first missing typed input",
        reject="caller-register/key/root/frame replacement, MMU-on shadow builder, native handoff claim"))
    fn=None
    if not (co/"C.json.gz").exists():
        fn=io.inventory.build(co,("boot_args_return",)).vm_sptm_boot_args_return_reference
        state=C.POINTER(stacks.serial.State)
        fn.argtypes=[C.POINTER(Bus),U,state,C.POINTER(U),World,C.c_void_p,
                     C.POINTER(body.dispatch.prior.parse.Result),state]
    for own,path,dest in ((False,out/"target.json.gz",out),(True,co/"C.json.gz",co)):
        if path.exists():continue
        saved=load(args.parent/("C-v1/C.json.gz" if own else "target.json.gz"))
        assert (saved["result"]["stop"] if own else saved["stop"])==f.base(case)+START
        if own:assert not saved["final_state"]["known_mask"]&(3<<6)
        compressed(dest/"input-state.json.gz",saved)
        compressed(path,actor(case,saved,own,dest,fn if own else None))
    target,own=load(out/"target.json.gz"),load(co/"C.json.gz")
    # maintenance() preserves both the real Unicorn hook fetch and its own
    # explicit binding receipt. They are two annotations of one retirement.
    # Keep the raw log intact and count the actual helper once.
    for saved,path,original in ((target,out/"target.json.gz",True),(own,co/"C.json.gz",False)):
        helpers=saved["source_return_state"]["actual_source_maintenance"]
        saved.update(raw_fetch_records=len(saved["fetches"]),
            manual_helper_fetch_annotations=len(helpers),
            retirement_count_origin="raw fetches minus explicit maintenance binding annotations; raw log preserved")
        if original:saved["instructions"]=len(saved["fetches"])-len(helpers)
        compressed(path,saved)
    assert not own["errors"],own["errors"]
    report=stacks.init.cpu.compare_state(target,own)
    for key in ("post_guard","guarded_slots","control_slots","source_return_state","source_return_reconstruction"):
        assert target[key]==own[key],key
    for saved,path in ((target,"target.json.gz"),(own,"C-v1/C.json.gz")):
        parent=load(args.parent/path)
        assert saved["standard_pauth_keys"]==parent["standard_pauth_keys"]
        assert saved["software_cpu_bank_after"]==parent["software_cpu_bank_after"]
        assert body.fields(case,saved)["bytes"]==body.fields(case,parent)["bytes"]
    base=f.base(case)
    elr_reads=[row for row in target["accesses"] if row[:4]==["r",base+0x60E70,base+0x586F0,8]]
    assert elr_reads==[["r",base+0x60E70,base+0x586F0,8,"0000000000000000"]]
    helpers=target["source_return_state"]["actual_source_maintenance"]
    assert [row["operation"]for row in helpers]==["dsb ishst","tlbi vmalle1","dsb nsh","isb","isb"]
    assert report["instructions"]==54
    report.update(status="PASS_CONSTRUCTOR_RETURN_ABI",function_ABI=True,main_caller_connected=False,
        counter_input=case["constructor_tail_ABI"],native_counter_sample=False,
        actual_boundary=hex(target["stop"]),
        actual_boundary_offset=hex(target["stop"]-f.base(case)) if target["stop"]>=f.base(case) else None,
        new_source_maintenance=len(target["source_return_state"]["actual_source_maintenance"]),
        guest_instructions=report["instructions"]-len(target["source_return_state"]["actual_source_maintenance"]),
        zero_ELR_origin="existing constructor function-ABI inventory global586F0; upstream producer not connected",
        ELR_read=elr_reads[0],handoff_argument_registers=own["final_state"]["x"][:3],
        Args_bytes_preserved=True,current_CPU_keys_and_roots_preserved=True,
        native_fault_diagnosis=False,
        GEXIT=[e for e in target["architecture_events"]if e["kind"]=="GEXIT"],
        original_prefix_words_reexecuted=0)
    save(out/"checks.json",report);save(co/"checks.json",report)
    print(report["status"],report["instructions"],report["accesses"],report["architecture_events"],
          report["actual_boundary"],target["strict"],flush=True)


if __name__=="__main__":main()
