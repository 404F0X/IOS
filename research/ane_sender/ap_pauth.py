"""Optional LAB AP PAuth; exact sites, explicit controls and scoped keys.

Uses the existing QEMU-derived QARMA/sign/auth subset.  No LAB configuration
is selected implicitly, and these software values are not hardware PACs.
"""
from copy import deepcopy
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from sptm.owner_pac import qarma,authenticate48

SITES={
    0xFFFFFE0008EB1308:(0xD503237F,'PACIBSP','APIB','SP'),
    0xFFFFFE0008EB18E8:(0xD65F0FFF,'RETAB','APIB','SP'),
    0xFFFFFE0008EB168C:(0xDAC10230,'PACIA','APIA','X17'),
    0xFFFFFE0008EB30A4:(0xD503237F,'PACIBSP','APIB','SP'),
    0xFFFFFE0008EB3138:(0xD73F0911,'BLRAA','APIA','X17'),
}
SCOPE='public-LAB-effective-key-for-AP-kernel-world'


def lab_profile():
    """Public experiment patterns from the existing SPTM/TXM LAB profile."""
    return dict(kind='LAB',label='AP-LAB-QARMA5-base-VA48-v1',
        algorithm='qarma5',version='base',va_bits=48,tbi=False,el=1,
        enia=True,enib=True,el2_enabled=True,hcr_api=True,
        el3_present=False,scr_api=True,fpac=False,fpaccombined=False,
        bti=False,gcs=False,pauth_lr=False,
        keys=dict(APIB=dict(lo=0x0123456789ABCDEF,hi=0xFEDCBA9876543210,scope=SCOPE),
            APIA=dict(lo=0x1032547698BADCFE,hi=0xDCFE98BA54761032,scope=SCOPE)))


class APInstructionPAuth:
    def __init__(self,provider,bus,*,config=None):
        self.provider,self.bus,self.config=provider,bus,deepcopy(config)
        self.events=[]

    def _stop(self,pc,why):
        self.events.append(dict(pc=hex(pc),status='STOP',reason=why))
        raise KeyError((why,hex(pc)))

    def _context(self,pc,key_name):
        c=self.config
        required={'kind','label','algorithm','version','va_bits','tbi','el',
            'enia','enib','el2_enabled','hcr_api','el3_present','scr_api',
            'fpac','fpaccombined','bti','gcs','pauth_lr','keys'}
        if not isinstance(c,dict) or set(c)!=required:
            self._stop(pc,'NEED_EXPLICIT_AP_PAUTH_CONTEXT')
        bools=('tbi','enia','enib','el2_enabled','hcr_api','el3_present','scr_api',
               'fpac','fpaccombined','bti','gcs','pauth_lr')
        if (c['kind']!='LAB' or not isinstance(c['label'],str) or not c['label'] or
            c['algorithm'] not in ('qarma3','qarma5') or c['version'] not in ('base','v2') or
            type(c['va_bits']) is not int or c['va_bits']!=48 or
            type(c['el']) is not int or c['el']!=1 or
            any(type(c[k]) is not bool for k in bools) or
            any(c[k] for k in ('tbi','fpac','fpaccombined','bti','gcs','pauth_lr'))):
            self._stop(pc,'UNSUPPORTED_AP_LAB_PAUTH_CONTEXT')
        if (not c['enia' if key_name=='APIA' else 'enib'] or
            (c['el2_enabled'] and not c['hcr_api']) or
            (c['el3_present'] and not c['scr_api'])):
            self._stop(pc,'NEED_ENABLED_UNTRAPPED_AP_PAUTH')
        keys=c['keys']
        if not isinstance(keys,dict) or set(keys)!={'APIA','APIB'}:
            self._stop(pc,'NEED_EXPLICIT_AP_KEY_SCOPES')
        k=keys[key_name]
        if not isinstance(k,dict) or set(k)!={'lo','hi','scope'} or k['scope']!=SCOPE:
            self._stop(pc,'NEED_EXPLICIT_AP_KEY_SCOPES')
        try:qarma.u64(k['lo']);qarma.u64(k['hi'])
        except ValueError:self._stop(pc,'NEED_EXPLICIT_AP_LAB_KEY')
        return c,k

    def operation(self,pc,word,pointer,modifier):
        if pc not in SITES:
            return self.provider.operation(pc,word,pointer,modifier)
        expected,operation,key_name,modifier_source=SITES[pc]
        if word!=expected or self.bus.code.get(pc)!=word.to_bytes(4,'little'):
            self._stop(pc,'NEED_BOUND_AP_TARGET_WORD')
        c,k=self._context(pc,key_name)
        try:
            qarma.u64(pointer);qarma.u64(modifier)
            if modifier_source=='SP' and modifier%16:
                self._stop(pc,'UNSUPPORTED_UNALIGNED_AP_SP')
            args=dict(algorithm=c['algorithm'],version=c['version'])
            if operation in ('PACIBSP','PACIA'):
                result=qarma.sign_canonical48(pointer,modifier,k['lo'],k['hi'],**args)
            else:
                result,matched=authenticate48(pointer,modifier,k['lo'],k['hi'],**args)
                if not matched:
                    # Stop before a combined auth/branch commits; no invented
                    # hardware exception delivery or corrupted target execution.
                    self._stop(pc,'AP_LAB_AUTHENTICATION_FAILURE')
        except ValueError as exc:
            self._stop(pc,'UNSUPPORTED_AP_PAUTH_INPUT: '+str(exc))
        self.events.append(dict(pc=hex(pc),word=hex(word),operation=operation,
            pointer=hex(pointer),modifier=hex(modifier),modifier_source=modifier_source,
            result=hex(result),key_name=key_name,key_scope=k['scope'],
            profile=c['label'],software_LAB=True,key_material_logged=False))
        return result

    def report(self):
        controls=deepcopy(self.config)
        if controls is not None:
            controls['keys']={name:dict(scope=value['scope']) for name,value in controls['keys'].items()}
        return dict(profile=None if self.config is None else self.config['label'],
            controls=controls,software_LAB=self.config is not None,
            hardware_binding=False,events=self.events)
