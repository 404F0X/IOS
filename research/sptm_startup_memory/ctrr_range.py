"""Real76524 producer and its DT-dependent74db0 caller, on the same Bus."""
from .counter_setup import CounterSetupArch,B
from .mapped_view import PABackedMappedView,ViewBoundary
from .ctrr_range_words import WORDS
ENTRY=B+0x74db0
PRODUCER=B+0x76524
WRITER=B+0x765a4
FIELDS=tuple(B+i for i in range(0x58818,0x58878,8))
INPUTS=(('CTRR-C','CL4-rx','SPTM-rx'),('CTRR-D','TXM-ro','BootKC-rs'),
    ('CTXR-A','SPTM-rx','SPTM-rx'),('CTXR-B','CL4-rx','CL4-rx'),
    ('CTXR-C','TXM-rx','TXM-bx'),('CTXR-D','BootKC-rx','BootKC-bx'))

class ProjectedLoaderView(PABackedMappedView):
    """One explicit immutable loader interval; no identity/missing-VA fallback."""
    def __init__(self,backing,address,data,source):
        self.__dict__.update(backing.__dict__)
        if any(not(address+len(data)<=r['virtual']or address>=r['virtual']+(r['pages']<<14))for r in self.regions):
            raise ValueError('loader interval overlaps a PA-backed VA region')
        if any(not(address+len(data)<=s['virtual']or address>=s['virtual']+len(s['data']))for s in self.storages):
            raise ValueError('loader interval overlaps existing independent storage')
        self.loader=dict(name='explicit-readonly-runtime-DT',virtual=address,data=bytes(data),
            provenance='existing firmware template; only length-bit31 projection',source=source)
        self.storages=list(self.storages)+[self.loader]
    def write(self,pc,address,value):
        if not(address+len(value)<=self.loader['virtual']or address>=self.loader['virtual']+len(self.loader['data'])):
            raise ViewBoundary(pc,'READ_ONLY_EXPLICIT_LOADER_DT')
        return super().write(pc,address,value)

class CTRRRangeArch(CounterSetupArch):
    def __init__(self,*args,ctrr_context=None,**kwargs):
        super().__init__(*args,**kwargs);self.code_words=dict(self.code_words);self.code_words.update(WORDS)
        self.function_entries=tuple(sorted(set(self.function_entries)|{0x76524}))
        self.ctrr_context=ctrr_context;self.ctrr_registers={}

    def target_msr(self,pc,word,register,value):
        if not B+0x766c0<=pc<=B+0x76718:return super().target_msr(pc,word,register,value)
        self._bound(pc)
        sites={B+off:WORDS[off]for off in(0x766c0,0x766c8,0x766d0,0x766d8,0x766e0,0x766e8,0x766f0,0x766f8,0x76700,0x76708,0x76710,0x76718)}
        if pc not in sites or sites[pc]!=(word,'msr '+register+', '+('x0'if pc==B+0x766c0 else'x8')):
            self._stop(pc,'NEED_BOUND_CTRR_RANGE_REGISTER_WORD')
        if self.ctrr_context!=dict(complete=True,provenance='LAB',semantics='pinned-m1n1-shadow-mask-low12',hardware_protection=False):
            self._stop(pc,'NEED_EXPLICIT_CTRR_HARDWARE_OR_M1N1_COMPONENT_CONTEXT')
        if value!=self.state['x'][word&31]:self._stop(pc,'NEED_ACTUAL_CTRR_RANGE_MSR_OPERAND')
        self.ctrr_registers[register]=value&~0xfff
        self.memory.domain._record(self.memory.actor,'ctrr-range-shadow-register',pc,None,8,
            word=word,register=register,operand=value,value=value&~0xfff,hardware_protection=False)

    def target_mrs(self,pc,word,register):
        if register in self.ctrr_registers:
            self._bound(pc)
            if self.code_words.get(pc-B)!=(word,'mrs '+('xzr'if word&31==31 else'x'+str(word&31))+', '+register):
                self._stop(pc,'NEED_ORIGINAL_CTRR_PRODUCED_REGISTER_READ')
            value=self.ctrr_registers[register]
            self.memory.domain._record(self.memory.actor,'ctrr-range-produced-register-read',pc,None,8,
                word=word,register=register,value=value,source='actual prior target MSR in same component bank')
            return value
        return super().target_mrs(pc,word,register)

    def barrier_at(self,pc,name):
        if B+0x7671c<=pc<=B+0x76728:self._stop(pc,'NEED_CTRR_RANGE_MAINTENANCE_SCOPE')
        return super().barrier_at(pc,name)
