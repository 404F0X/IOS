"""Bindings for arm_init's timer setup and its explicit software inputs."""
import ctypes as C

from monitor_cpu_first import U,I
from monitor_cpu_pe import Platform,Identity
from monitor_boot_recipient_check import Result as Recipient


class Input(C.Structure):
    _fields_=[('cntkctl',U),('record_vendor',I),('have_cntkctl',I)]

    @classmethod
    def profile(cls,name):
        if name=='strict': return cls()
        if name=='record': return cls(0,1,0)
        if name=='software': return cls(0,1,1)
        raise ValueError('unknown timer profile')


class Choice(C.Structure):
    _fields_=[('timebase',U),('rate',U),('ticks',U),('index',I),('present',I)]


class Action(C.Structure):
    _fields_=[('pc',U),('value',U),('word',I),('accepted',I)]


class Result(C.Structure):
    _fields_=[('choice',Choice),('actions',Action*5)]+[
        (key,U) for key in ('stop','missing','width','sp','boot','required_bits')]+[
        (key,I) for key in ('action_count','eventi','published','completed')]+[('status',C.c_int)]

    def summary(self):
        r=dict(status=self.status,stop=hex(self.stop),actions=self.action_count,
               software_vendor_writes=sum(bool(a.accepted) for a in self.actions[:2]),
               index_published=bool(self.published),completed=bool(self.completed))
        if self.status==1:
            r['dependency']='CNTKCTL_EL1' if self.published else 'Apple timer register write'
        if self.published:
            r.update(timebase_hz=self.choice.timebase,boot_option_present=bool(self.choice.present),
                     requested_events_per_second=self.choice.rate,ticks_per_event=self.choice.ticks,
                     arm64_eventi=self.eventi)
            if self.eventi<64: r['required_or_mask']=hex(self.required_bits)
        if self.completed:
            r.update(software_cntkctl_before=hex(self.actions[3].value),
                     software_cntkctl_after=hex(self.actions[4].value))
        return r


def bind(lib):
    run=lib.vm_monitor_arm_timer
    run.argtypes=[C.POINTER(Platform),C.POINTER(Recipient),C.POINTER(Identity),
                  C.POINTER(Input),C.POINTER(Result)]
    run.select=lib.vm_monitor_wfe_select
    run.select.argtypes=[C.c_char_p,C.c_size_t,U,C.POINTER(Choice)]
    return run
