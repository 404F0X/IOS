"""Bounded architectural AT S1E1R, using only the supplied physical Bus/bank.

Arm DDI0601(2024-03-26)64-bit PAR fields and MAIR rules; classic EL1&0,
Non-secure, stage1-only,16KiB/IPS40, T0SZ24 or T1SZ22, L2-block or L3-page walks.
No absent physical byte, register, or CPU feature is replaced by a fault/result.
"""
from __future__ import annotations
from dataclasses import asdict,dataclass

REGIME='EXPLICIT_EL1_NS_S1_CLASSIC64_16K_T0SZ24_IPS40'
HIGH_REGIME='EXPLICIT_EL1_NS_S1_CLASSIC64_16K_T1SZ22_IPS40'
PAGE_MASK=((1<<48)-1)&~0x3FFF
SYS_AT=0xD5087808


class MissingInput(KeyError):
    """Software input is absent; this is not an architectural translation fault."""


class UnsupportedRegime(ValueError):
    """The bounded model declines a feature, encoding or translation regime."""


@dataclass(frozen=True)
class ClassicEL1NS:
    """An explicit ABI, not discovery of this CPU's implementation choices.

    Declares stage1 EL1&0 NS, no EL2 routing/stage2, no D128/LPA2/RME,
    AIE/PIE/POE/XS/MTE or hardware AF updates. The permitted PAR reporting
    choice is effective attributes (including SCTLR.C), with no extra override.
    Arm CreateAccDescAT(ATAccess_Read) explicitly has pan=FALSE.
    NS is architecturally UNKNOWN in NS translations; success bit10 and fault
    high16 are IMPLEMENTATION DEFINED. Callers explicitly select these bits.
    """
    source:str
    ns_unknown_bit:int
    success_impl_bit10:int
    fault_impl_high16:int
    regime:str=REGIME

    def input(self):return asdict(self)


def _profile(arch,regime=REGIME):
    inputs=getattr(arch,'inputs',None)
    if not isinstance(inputs,dict)or'mmu_at_profile'not in inputs:
        raise MissingInput('explicit mmu_at_profile')
    source=inputs['mmu_at_profile']
    if isinstance(source,ClassicEL1NS):source=source.input()
    if not isinstance(source,dict):raise UnsupportedRegime('mmu_at_profile must be explicit named ABI')
    required={'source','regime','ns_unknown_bit','success_impl_bit10','fault_impl_high16'}
    if set(source)!=required or source['regime']!=regime or not isinstance(source['source'],str)or not source['source']:
        raise UnsupportedRegime(('unsupported/unsourced mmu_at_profile',source))
    for name in('ns_unknown_bit','success_impl_bit10'):
        if type(source[name])is not int or source[name]not in(0,1):raise UnsupportedRegime(('invalid explicit policy bit',name))
    if type(source['fault_impl_high16'])is not int or not 0<=source['fault_impl_high16']<1<<16:
        raise UnsupportedRegime('invalid explicit fault implementation bits')
    return source


def _reg(arch,name):
    for field in('values','inputs'):
        bank=getattr(arch,field,None)
        if isinstance(bank,dict)and name in bank:
            value=bank[name]
            if type(value)is not int or not 0<=value<1<<64:raise MissingInput(('unknown/non64-bit register',name,value))
            return value
    raise MissingInput(('missing register',name))


def _fault(profile,status):
    # Arm PAR64.F=1, FST[6:1],stage1 S/PTW=0,RES1[11].
    return(profile['fault_impl_high16']<<48)|(1<<11)|(status<<1)|1


def _physical_u64(bus,address):
    if not callable(getattr(bus,'physical',None)):raise MissingInput('Bus.physical(address,width) required')
    try:data=bus.physical(address,8)
    except KeyError as exc:raise MissingInput(('missing physical descriptor bytes',hex(address),8))from exc
    if not isinstance(data,(bytes,bytearray))or len(data)!=8:
        raise MissingInput(('incomplete physical descriptor',hex(address)))
    return int.from_bytes(data,'little')


def translate_s1e1r(bus,arch,va):
    """Return a64-bit PAR using this Bus's own physical descriptors and bank.

    arch.values holds target MSR outputs; arch.inputs may hold explicit inputs.
    Both use lower-case system-register names. arch.inputs['mmu_at_profile']
    must be a ClassicEL1NS or its input() dict. No register has a default.
    The function does not mutate any architectural register or descriptor.
    MissingInput/UnsupportedRegime leave PAR unpublished. A valid mapping does
    not require data backing at its output PA: AT reads only translation tables.
    """
    profile=_profile(arch)
    sctlr,tcr,ttbr,mair=(_reg(arch,name)for name in('sctlr_el1','tcr_el1','ttbr0_el1','mair_el1'))
    if type(va)is not int or not 0<=va<1<<40:raise UnsupportedRegime(('outside low40-bit VA scope',va))
    if not sctlr&1:raise UnsupportedRegime('SCTLR.M=0; identity/disabled-MMU attributes not modeled')
    if sctlr&(1<<25):raise UnsupportedRegime('SCTLR.EE=1 table-endianness not modeled')
    if(tcr&63)!=24 or(tcr>>14&3)!=2 or(tcr>>32&7)!=2:
        raise UnsupportedRegime('require T0SZ24/TG0=16KiB/IPS40')
    if tcr&((1<<7)|(1<<37)|(1<<39)|(1<<40)|(1<<41)|(1<<59)):
        raise UnsupportedRegime('EPD0/TBI0/HA/HD/HPD0/DS outside profile')
    # With40 input bits and16KiB granules the initial L1 has16 entries:
    # TTBR BADDR therefore needs128-byte alignment, not16KiB alignment.
    if ttbr&0x7F:raise UnsupportedRegime('unaligned initial root or unsupported CnP')
    table=(ttbr&((1<<48)-1))&~0x7F # upper16 ASID is not PA
    if table>=1<<40:return _fault(profile,0) # address size fault in TTBR
    return _walk(bus,profile,sctlr,mair,va,table,16)


def translate_ttbr1_s1e1r(bus,arch,va):
    """Classic 42-bit high VA, 16 KiB granule, 40-bit PA, EL1 NS stage 1."""
    profile=_profile(arch,HIGH_REGIME)
    sctlr,tcr,ttbr,mair=(_reg(arch,n) for n in ('sctlr_el1','tcr_el1','ttbr1_el1','mair_el1'))
    if type(va) is not int or not (1<<64)-(1<<42)<=va<1<<64:
        raise UnsupportedRegime(('outside high42-bit VA scope',va))
    if not sctlr&1 or sctlr&(1<<25):
        raise UnsupportedRegime('TTBR1 requires enabled MMU and little-endian tables')
    if (tcr>>16&63)!=22 or (tcr>>30&3)!=1 or (tcr>>32&7)!=2:
        raise UnsupportedRegime('require T1SZ22/TG1=16KiB/IPS40')
    if tcr&((1<<23)|(1<<38)|(1<<39)|(1<<40)|(1<<42)|(1<<59)):
        raise UnsupportedRegime('EPD1/TBI1/HA/HD/HPD1/DS outside profile')
    if ttbr&0x1ff:
        raise UnsupportedRegime('unaligned 64-entry TTBR1 root or unsupported CnP')
    table=ttbr&((1<<48)-1)
    if table>=1<<40:return _fault(profile,0)
    return _walk(bus,profile,sctlr,mair,va,table,64)


def _walk(bus,profile,sctlr,mair,va,table,root_entries):
    for level,shift,entries in((1,36,root_entries),(2,25,2048),(3,14,2048)):
        descriptor=_physical_u64(bus,table+((va>>shift)&(entries-1))*8)
        if not descriptor&1:return _fault(profile,4+level)
        block=level==2 and descriptor&3==1
        if descriptor&3!=3 and not block:
            if level==3:return _fault(profile,7) # L3 has pages, not blocks
            raise UnsupportedRegime(('valid block descriptor not modeled',level,hex(descriptor)))
        if descriptor&0x3000:raise UnsupportedRegime(('unmodeled descriptor alignment/reserved bits13:12',level))
        if descriptor&(15<<48):raise UnsupportedRegime(('extended/reserved descriptor bits51:48',level))
        base=descriptor&PAGE_MASK
        if base>=1<<40:return _fault(profile,level) # descriptor OA address-size fault
        if level<3 and not block:
            table=base;continue
        if block and base&((1<<25)-1):
            raise UnsupportedRegime('L2 block has nonzero reserved output bits24:14')
        if descriptor>>59:raise UnsupportedRegime('extended leaf attributes outside profile')
        if not descriptor&(1<<10):return _fault(profile,8+level) # leaf AF fault; no HA update
        shareability=descriptor>>8&3
        if shareability==1:raise UnsupportedRegime('reserved leaf SH=01')
        attribute=mair>>((descriptor>>2&7)*8)&255
        device=attribute in(0,4,8,12)
        if not device and not(attribute>>4 and attribute&15):
            raise UnsupportedRegime(('MAIR attribute requires unsupported feature/UNPREDICTABLE encoding',hex(attribute)))
        if not device and not sctlr&4:attribute=0x44 # S1Translate: SCTLR.C=0 -> Normal NC
        if device or attribute==0x44:shareability=2 # mandatory Device and inner+outer NC
        pa=base|(va&((1<<shift)-1))
        # PAR reports OA[47:12], including VA offset bits13:12 for16KiB pages.
        return(attribute<<56)|(pa&0xFFFFFFFFF000)|(1<<11)|(profile['success_impl_bit10']<<10)|(profile['ns_unknown_bit']<<9)|(shareability<<7)
    raise AssertionError('unreachable walk termination')


def install_s1e1r(bus,arch):
    """Install the exact target967E8 AT; existing MRS PAR reads the real bank.

    The caller's emitter must pass the actual X8 value as archop argument a,
    as config_native_chain.build already does. A failed software/model lookup
    leaves an older PAR bank value untouched and propagates the strict error.
    Unsupported adapter regimes use KeyError for the existing Native callback
    ABI; direct translate_s1e1r callers still receive UnsupportedRegime.
    """
    if getattr(arch,'mmu_at_installed',False):raise ValueError('AT handler already installed on this architecture')
    if not isinstance(getattr(arch,'values',None),dict):raise MissingInput('mutable arch.values register bank required')
    previous=arch.operation
    def operation(pc,word,a,b):
        if(pc,word)!=(0x967E8,SYS_AT):return previous(pc,word,a,b)
        try:par=translate_s1e1r(bus,arch,int(a))
        except UnsupportedRegime as exc:
            raise KeyError(('unsupported AT regime',exc.args))from exc
        arch.values['par_el1']=par
        if isinstance(getattr(arch,'events',None),list):
            arch.events.append(dict(pc=hex(pc),word=hex(word),va=hex(a),par_el1=hex(par),
                source='same-Bus physical walk; explicit classic EL1 NS profile',instruction='AT S1E1R,X8'))
        return 0
    arch.operation=operation;arch.mmu_at_installed=True
