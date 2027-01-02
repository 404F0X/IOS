"""Strict same-Bus EL1 stage-1 16KiB block/page walks, without a TLB.

The caller supplies the existing mmu_at.ClassicEL1NS profile. This models an
ordinary privileged r/w/x access, including hierarchical permissions and PAN;
AT S1E1R's deliberately PAN-free access descriptor is not used here.
"""
from __future__ import annotations

try:
    from .mmu_at import MissingInput, UnsupportedRegime, _physical_u64, _profile, _reg
except ImportError:
    from mmu_at import MissingInput, UnsupportedRegime, _physical_u64, _profile, _reg


class TranslationFault(RuntimeError):
    """Known architectural fault, separate from absent model inputs.

    status is the six-bit FSC: address size 0+level, translation 4+level,
    access flag 8+level, permission 12+level. No exception is delivered here.
    """
    def __init__(self, reason, level, address, descriptor_address=None, descriptor=None):
        self.reason, self.level, self.address = reason, level, address
        self.status = {'address-size': 0, 'translation': 4,
                       'access-flag': 8, 'permission': 12}[reason] + level
        self.descriptor_address, self.descriptor = descriptor_address, descriptor
        super().__init__((reason, level, hex(address), descriptor_address, descriptor))


def walk_s1e1(bus, arch, address, kind):
    """Return integer PA/range/descriptor fields for one privileged access.

    Only bus.physical is read; arch.values overrides arch.inputs. The existing
    explicit mmu_at_profile declares classic EL1&0 NS, stage1-only, no extended
    descriptor/permission features. PAN is consumed only for a user-accessible
    data mapping. This is an uncached walk: the caller owns TLBI/barrier state.
    No memory/register/event is written, and output backing is not fabricated.
    """
    _profile(arch)
    if kind not in ('r', 'w', 'x'):
        raise UnsupportedRegime(('ordinary EL1 access kind required', kind))
    if type(address) is not int or not 0 <= address < 1 << 40:
        raise UnsupportedRegime(('outside low40-bit VA scope', address))
    sctlr, tcr, ttbr, mair = (_reg(arch, n) for n in
                            ('sctlr_el1', 'tcr_el1', 'ttbr0_el1', 'mair_el1'))
    if not sctlr & 1 or sctlr & ((1 << 25) | (1 << 57)):
        raise UnsupportedRegime('require MMU on, little-endian tables, EPAN disabled')
    if (tcr & 63, tcr >> 14 & 3, tcr >> 32 & 7) != (24, 2, 2):
        raise UnsupportedRegime('require T0SZ24/TG0=16KiB/IPS40')
    if tcr & sum(1 << b for b in (7, 37, 39, 40, 41, 59)):
        raise UnsupportedRegime('EPD0/TBI0/HA/HD/HPD0/DS outside profile')
    if ttbr & 127:
        raise UnsupportedRegime('initial root requires 128-byte alignment; CnP unsupported')
    table = ttbr & 0x0000FFFFFFFFFF80  # ASID is not part of the PA.
    if table >= 1 << 40:
        raise TranslationFault('address-size', 0, address)
    deny_user = read_only = pxn_table = False
    for level, shift, mask in ((1, 36, 15), (2, 25, 2047), (3, 14, 2047)):
        slot = table + ((address >> shift) & mask) * 8
        desc = _physical_u64(bus, slot)
        if not desc & 1 or (level == 3 and desc & 3 != 3):
            raise TranslationFault('translation', level, address, slot, desc)
        if desc & 0x3000 or desc & (15 << 48):
            raise UnsupportedRegime(('reserved/extended descriptor address bits', level, hex(desc)))
        oa = desc & 0x0000FFFFFFFFC000
        if oa >= 1 << 40:
            raise TranslationFault('address-size', level, address, slot, desc)
        if level != 3 and desc & 3 == 3:
            # APTable[0] removes EL0 access, APTable[1] removes write access.
            deny_user |= bool(desc & (1 << 61))
            read_only |= bool(desc & (1 << 62))
            pxn_table |= bool(desc & (1 << 59))
            # UXNTable concerns EL0 fetch; with EPAN=0 it does not forbid EL1.
            table = oa
            continue
        if level == 1:
            raise UnsupportedRegime('L1 block is outside this bounded walker')
        if level == 2 and oa & ((1 << 25) - 1):
            raise UnsupportedRegime('L2 block has nonzero reserved output bits24:14')
        if desc >> 59:
            raise UnsupportedRegime('extended/reserved leaf attributes outside profile')
        if not desc & 1024:
            raise TranslationFault('access-flag', level, address, slot, desc)
        if desc >> 8 & 3 == 1:
            raise UnsupportedRegime('reserved leaf SH=01')
        attr = mair >> ((desc >> 2 & 7) * 8) & 255
        device = attr in (0, 4, 8, 12)
        if not device and not (attr >> 4 and attr & 15):
            raise UnsupportedRegime(('unsupported MAIR encoding', attr))
        user = bool(desc & 64) and not deny_user
        writable = not (desc & 128 or read_only)
        if kind == 'x':
            # Arm S1DirectBasePermissions: EL0-writable also denies EL1 fetch.
            allowed = not (desc & (1 << 53) or pxn_table or user and writable
                           or sctlr & (1 << 19) and writable)
            if device and allowed:
                raise UnsupportedRegime('Device instruction fetch requires explicit INSTRDEVICE choice')
        else:
            allowed = kind == 'r' or writable
            if user:
                pan = _reg(arch, 'pan')
                if pan not in (0, 1):
                    raise UnsupportedRegime('PSTATE.PAN must be a known bit')
                allowed &= not pan
        if not allowed:
            raise TranslationFault('permission', level, address, slot, desc)
        size = 1 << shift
        va_base, pa_base = address & -size, oa & -size
        return dict(pa=pa_base | (address & (size - 1)), va_base=va_base,
                    pa_base=pa_base, size=size, level=level,
                    descriptor_address=slot, descriptor=desc)
    raise AssertionError('walk did not terminate')
