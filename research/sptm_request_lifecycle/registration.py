"""Real 750dc caller and 8ed24 registration on the existing Frame/RAM.

The three zero cells, current CPU byte410, flags and pointer profile are
entry data. The original instructions choose and publish handlers/masks.
"""
from research.sptm import startup, event5
from research.sptm.owner_pac import LOW, HIGH
from .registration_words import WORDS

B=startup.B
ENTRY=B+0x750dc
END=B+0x7511c


class RegistrationArch(startup.StartupArch):
    function_entries=(0x8ed24,)

    def __init__(self,*args,pointer_profile=None,**kwargs):
        super().__init__(*args,**kwargs)
        self.code_words=dict(self.code_words)
        self.code_words.update(WORDS)
        self.pointer_profile=pointer_profile

    def sign_zero_code_pointer(self,pc,word,pointer,state):
        if (pc,word)!=(B+0x750e4,0xdac123f0) or state is not self.state:
            self._stop(pc,'NEED_BOUND_REGISTRATION_PACIZA')
        a=self._apia_context(pc)
        result=event5.qarma.sign_canonical48(pointer,0,a['key_lo'],a['key_hi'],
            algorithm=a['algorithm'],version=a['version'])
        self.events.append(self.memory.domain._record(self.memory.actor,'registration-paciza',
            pc,None,8,pointer=pointer,modifier=0,result=result,key_name='APIA'))
        return result

    def strip_code_pointer(self,pc,word,pointer,state):
        if (pc,word)!=(B+0x8eda4,0xdac143e1) or state is not self.state:
            self._stop(pc,'NEED_BOUND_REGISTRATION_XPACI')
        self._bound(pc)
        if self.pointer_profile!=dict(complete=True,va_bits=48,tbi=False,address_type='instruction'):
            self._stop(pc,'NEED_EXPLICIT_REGISTRATION_STRIP_PROFILE')
        # QEMU pauth_original_ptr with TBI disabled: bit55 selects extension.
        # XPACI strips; it does not authenticate the supplied signature.
        result=(pointer&LOW)|(HIGH if pointer&(1<<55) else 0)
        self.events.append(self.memory.domain._record(self.memory.actor,'registration-xpaci',
            pc,None,8,pointer=pointer,result=result,authenticated=False))
        return result


def resume(route,token):
    if route.s['pc']!=ENTRY:
        raise startup.OwnerPACError(route.s['pc'],'NEED_ACTUAL_750DC_REGISTRATION_ENTRY')
    return startup.execute(route,token,ENTRY-B,return_pc=END)
