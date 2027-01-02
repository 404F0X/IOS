"""Boot-CPU AMX and SME configuration, with explicit simulated CPU inputs."""
import ctypes as C

import monitor_arm_timer as timer
from monitor_cpu_first import U,I

AMXIDR,MPIDR,ACTLR,PFR1,CPACR,APPLE_WRITES,SME_WRITES=(1,2,4,8,16,32,64)


class Input(C.Structure):
    _fields_=[(k,U) for k in ('amxidr','mpidr','actlr','pfr1','cpacr')]+[('supplied',I)]

    @classmethod
    def profile(cls,spec):
        if spec=='strict': return cls()
        value=int(spec,0)
        if not 0<=value<1<<64: raise ValueError('AMXIDR must fit in 64 bits')
        # Explicit Apple feature input. The architectural values match the
        # original reference run on the Unicorn ARM64 MAX CPU in this WSL.
        return cls(value,0x80000000,0,1,0,AMXIDR|MPIDR|ACTLR|PFR1|CPACR|APPLE_WRITES)


class Result(C.Structure):
    _fields_=[('actions',timer.Action*16)]+[
        (k,U) for k in ('stop','missing','sp','boot','actlr_after','cpacr_after')]+[
        (k,I) for k in ('action_count','amx_level','amx_second','amx_published','returned',
                        'option_present','enable_sme','sme_field','sme_published','completed')
        ]+[('status',C.c_int)]

    def summary(self):
        x=dict(status=self.status,stop=hex(self.stop),actions=self.action_count,
               amx_published=bool(self.amx_published),misc_returned=bool(self.returned),
               sme_published=bool(self.sme_published),completed=bool(self.completed),
               native_cpu=False)
        if self.status==1:
            x['dependency']={0xd53ef2e8:'AMXIDR_EL1',0xd53800a8:'MPIDR_EL1',
                0xd5381028:'ACTLR_EL1',0xd5380428:'ID_AA64PFR1_EL1',
                0xd5381048:'CPACR_EL1',0xd51812c8:'SME register writes'}.get(
                    self.missing,'Apple register write')
        if self.status==2:
            x['diagnostic']='unrecognized AMX feature' if self.stop&0xffff==0xe3a8 else 'no AMX version'
        if self.amx_published:
            x.update(software_amx_level=self.amx_level,second_word=self.amx_second)
        if self.returned and self.status>=0:
            x.update(sme_option_present=bool(self.option_present),enable_sme_byte=self.enable_sme)
        if self.sme_published: x['software_sme_field']=self.sme_field
        return x


def bind(lib):
    fn=lib.vm_monitor_arm_matrix
    fn.argtypes=[C.POINTER(timer.Result),C.POINTER(timer.Platform),C.POINTER(timer.Recipient),
                 C.POINTER(Input),C.POINTER(Result)]
    return fn
