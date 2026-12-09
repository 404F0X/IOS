"""Finite architecture inputs plus actual AArch64 EL1h -> EL1t ERET semantics."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ane_thread_switch.machine import SwitchState


class WorkerState(SwitchState):
    def operation(self,pc,word,a,b):
        if (pc,word)==(0x93588,0xD50B7423):
            result=64
        elif (pc,word) in ((0x9B3A0,0xD5384248),(0x94754,0xD5384248)):
            result=self.current_el<<2
        elif (pc,word)==(0x94760,0xD5384208):
            result=self.spsel
        elif (pc,word)==(0x9B6D8,0xD53B4237):
            result=self.daif
        elif (pc,word) in ((0xA4540,0xD53B423B),(0xA4564,0xD53B4228)):
            result=self.daif
        elif (pc,word) in ((0xA4544,0xD50341DF),(0xA4574,0xD50341DF)):
            self.daif|=0x40
            result=0
        elif (pc,word)==(0xA456C,0xD50341FF):
            self.daif&=~0x40
            result=0
        else:
            return super().operation(pc,word,a,b)
        self.operations.append(dict(pc=hex(pc),word=hex(word),a=hex(a),b=hex(b),result=hex(result)))
        return result

    def eret(self,frame,word):
        saved=self.spsr_el1
        if self.current_el!=1 or self.spsel!=1 or word!=0xD69F03E0:
            raise ValueError('ERET requires exact A64 instruction at EL1h')
        if self.profile!='armv8.0-aarch64-el1t-no-routing' or saved&~0xF00003CF or saved&15!=4:
            raise ValueError('unsupported saved PSTATE: only bounded AArch64 EL1t profile')
        if self.elr_el1&3 or not self.sp_el0 or self.sp_el0&15:
            raise ValueError('missing/alignment-invalid return PC or SP_EL0')
        before=dict(pc=hex(frame.pc),sp=hex(frame.sp),spsr=hex(saved))
        self.sp_el1=int(frame.sp)
        self.current_el,self.spsel=1,0
        self.daif=saved&0x3C0
        frame.nzcv=(saved>>28)&15
        frame.pc,frame.sp=self.elr_el1,self.sp_el0
        return dict(before=before,pc=hex(frame.pc),sp=hex(frame.sp),daif=hex(self.daif))
