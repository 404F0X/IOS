# SPDX-License-Identifier: LGPL-2.1-or-later
# APIA authentication reuses QEMU-derived owner_pac.py; see owner-pac-source.md.
"""Actual 8efc8 request selection and 602cc authenticated callback call bank."""
if __package__:
    from . import startup, dispatch_words
    from .owner_pac import authenticate48, LOW, HIGH
else:
    import startup, dispatch_words
    from owner_pac import authenticate48, LOW, HIGH
B=startup.B
SLOT=B+0x5b938
ENTRY=B+0x76300
RAW_FIXUP=0x8010000000072300
REQUEST=0x100000001


class DispatchArch(startup.StartupArch):
    function_entries=(0x602cc,0x6be10,0x75cc8,0x76300,0x86c4c,0x87100,
                      0x877a8,0x87b68,0x884c8,0x8b044,0x8c08c,0x8efc8)

    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.code_words=dict(self.code_words)
        self.code_words.update(dispatch_words.WORDS)

    def authenticated_callback(self,pc,word,pointer,state):
        if (pc,word)!=(B+0x60320,0xd63f097f) or state is not self.state:
            self._stop(pc,'NEED_BOUND_DISPATCH_BLRAAZ_SITE')
        if self.memory.read(pc,pc,4)!=word.to_bytes(4,'little'):
            self._stop(pc,'NEED_TARGET_DISPATCH_BLRAAZ_WORD')
        a=self._apia_context(pc)
        try:
            result,matched=authenticate48(pointer,0,a['key_lo'],a['key_hi'],
                algorithm=a['algorithm'],version=a['version'])
        except ValueError as exc:self._stop(pc,'UNSUPPORTED_DISPATCH_APIA_INPUT: '+str(exc))
        if not matched:
            if a['version']=='base':
                original=(pointer&LOW)|(HIGH if pointer&(1<<55) else 0)
                result=(original&~(3<<61))|(1<<61)
            self.events.append(dict(kind='dispatch-callback-auth-failed',pc=pc,
                signed_pointer=pointer,modifier=0,qemu_auth_result=result))
            self._stop(pc,'UNSUPPORTED_DISPATCH_BLRAAZ_AUTH_FAILURE')
        self.events.append(self.memory.domain._record(self.memory.actor,'dispatch-callback-authenticated',
            pc,None,8,signed_pointer=pointer,modifier=0,target=result,continuation=B+0x60324,
            key_name='APIA',key_material_logged=False))
        return result

    def target_msr(self,pc,word,name,value):
        expected={B+0x6031c:(0xd51b4228,'daif'),B+0x60324:(0xd5034fdf,'daifset')}
        if expected.get(pc)!=(word,name):self._stop(pc,'NEED_DISPATCH_ARCH_WRITE_'+name)
        if pc==B+0x60324:return self.caller.write(pc,name,value)
        if type(value) is not int or value<0 or value&~0x3c0:
            self._stop(pc,'NEED_DISPATCH_DAIF_MASK')
        self._bound(pc)
        with self.memory.domain.serial_section():
            c,bank=self.caller._selected(pc);before=bank['daif']
            bank['daif']=self.state['daif']=value
            self.events.append(self.memory.domain._record(self.memory.actor,'dispatch-daif-write',
                pc,None,0,bank=c['bank'],before=before,after=value))


def run(route,token,*,return_pc):
    if route.s['pc']!=B+0x8efc8:
        raise startup.OwnerPACError(route.s['pc'],'NEED_ACTUAL_REQUEST_DISPATCH_ENTRY')
    return startup.execute(route,token,0x8efc8,return_pc=return_pc)
