# SPDX-License-Identifier: LGPL-2.1-or-later
# Authentication adapted from QEMU v9.2.0 target/arm/tcg/pauth_helper.c.
# Original Copyright (c) 2019 Linaro, Ltd. See owner-pac-source.md.
# Modified 2026-12-09: Python VA48 authentication and explicit owner context.
# Distributed WITHOUT ANY WARRANTY; see ../txm_pacia/COPYING.LESSER.
"""Explicit experimental APIB/SP authentication at the two owner target sites."""
import copy
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location('sptm_owner_qarma',
    Path(__file__).resolve().parents[1] / 'txm_pacia/qarma.py')
qarma = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(qarma)
B = 0xfffffff027000000
SIGN = B + 0x8f7a8
AUTH = B + 0x8fbec
WORDS = {SIGN: 0xd503237f, AUTH: 0xd65f0fff}
LOW = (1 << 48) - 1
HIGH = qarma.MASK ^ LOW
CMP = HIGH & ~(1 << 55)


class OwnerPACError(RuntimeError):
    def __init__(self, pc, why):
        self.pc, self.why = pc, why
        super().__init__(why)


def authenticate48(pointer, modifier, key_lo, key_hi, *, algorithm, version):
    """QEMU pauth_original_ptr/pauth_auth, VA48/TBI-off, APIB, no FPAC.

    Return the original QEMU result even on mismatch; a combined failed branch
    is an explicit unsupported boundary in OwnerPACArch, never an accepted LR.
    """
    qarma.u64(pointer)
    if version not in ('base', 'v2'):
        raise ValueError('explicit supported PAuth version required')
    original = (pointer & LOW) | (HIGH if pointer & (1 << 55) else 0)
    canonical = (original & LOW) | (HIGH if original & (1 << 47) else 0)
    if original != canonical:
        raise ValueError('unsupported pointer range selection: bit55 differs from VA47')
    pac = qarma.compute(original, modifier, key_lo, key_hi, algorithm=algorithm)
    if version == 'v2':
        result = pointer ^ (pac & CMP)
        return result, result == original
    if (pac ^ pointer) & CMP:
        # QEMU keynumber=1, TBI off: error_code=2 into bits[62:61].
        return (original & ~(3 << 61)) | (2 << 61), False
    return original, True


class OwnerPACArch:
    """pac(pc,same_Frame,PACIBSP|RETAB); all other PAC sites delegate.

    The enclosing execution must explicitly provide other callee PAC semantics.
    No signing stack or saved unsigned-LR comparison authenticates the owner.
    """
    SITES = WORDS
    SIGN_PC = SIGN

    def __init__(self, provider, memory, state, *, config=None):
        self.provider, self.memory, self.state = provider, memory, state
        self.config = config
        self.active_context = None
        self.events = []

    def __getattr__(self, method):
        return getattr(self.provider, method)

    def _stop(self, pc, reason, **detail):
        self.events.append(dict(kind='owner-pac-stop', pc=pc, reason=reason, **detail))
        raise OwnerPACError(pc, reason)

    def _context(self, pc):
        c = self.config
        required = {'algorithm', 'version', 'key_lo', 'key_hi', 'key_name', 'va_bits', 'tbi',
                    'el', 'enib', 'el2_enabled', 'hcr_api', 'el3_present', 'scr_api',
                    'fpac', 'fpaccombined', 'bti', 'gcs', 'pauth_lr'}
        if isinstance(c, dict) and type(c.get('el')) is int and c['el'] == 2:
            # EL does not select or reconstruct Apple's guarded effective key.
            # EL2 admission additionally requires that world/key binding as input.
            required |= {'guarded', 'key_scope'}
        if not isinstance(c, dict) or set(c) != required:
            self._stop(pc, 'NEED_EXPLICIT_OWNER_APIB_CONTEXT')
        bools = ('tbi', 'enib', 'el2_enabled', 'hcr_api', 'el3_present', 'scr_api',
                 'fpac', 'fpaccombined', 'bti', 'gcs', 'pauth_lr')
        if (any(type(c[k]) is not bool for k in bools) or
            type(c['el']) is not int or c['el'] not in (1, 2) or type(c['va_bits']) is not int or c['va_bits'] != 48 or
            c['key_name'] != 'APIB' or c['algorithm'] not in ('qarma3', 'qarma5') or
            c['version'] not in ('base', 'v2') or
            any(c[k] for k in ('tbi', 'fpac', 'fpaccombined', 'bti', 'gcs', 'pauth_lr'))):
            self._stop(pc, 'UNSUPPORTED_OWNER_APIB_CONTEXT')
        if c['el'] == 2 and (not c['el2_enabled'] or c['guarded'] is not True or
                             c['key_scope'] != 'caller-supplied-effective-APIB-for-selected-world'):
            self._stop(pc, 'NEED_EXPLICIT_GUARDED_EL2_EFFECTIVE_APIB')
        if (not c['enib'] or (c['el'] < 2 and c['el2_enabled'] and not c['hcr_api']) or
            (c['el3_present'] and not c['scr_api'])):
            self._stop(pc, 'NEED_ENABLED_UNTRAPPED_OWNER_APIB')
        try:
            qarma.u64(c['key_lo']); qarma.u64(c['key_hi'])
        except ValueError:
            self._stop(pc, 'NEED_EXPLICIT_OWNER_APIB_KEY')
        return c

    def pac(self, pc, state, operation):
        if pc not in self.SITES:
            return self.provider.pac(pc, state, operation)
        if state is not self.state or operation != ('PACIBSP' if pc == self.SIGN_PC else 'RETAB'):
            self._stop(pc, 'NEED_BOUND_OWNER_PAC_SITE_AND_FRAME')
        c = self._context(pc)
        if self.memory.read(pc, pc, 4) != self.SITES[pc].to_bytes(4, 'little'):
            self._stop(pc, 'NEED_TARGET_OWNER_PAC_WORD')
        pointer, modifier = state['x'][30], state['sp']
        try:
            qarma.u64(modifier)
            if modifier % 16:
                raise ValueError('SP must be aligned to 16 bytes in this subset')
            args = dict(algorithm=c['algorithm'], version=c['version'])
            if pc == self.SIGN_PC:
                result = qarma.sign_canonical48(pointer, modifier, c['key_lo'], c['key_hi'], **args)
            else:
                if self.active_context is None or c != self.active_context:
                    self._stop(pc, 'NEED_SAME_OWNER_SIGN_AUTH_CONTEXT')
                result, matched = authenticate48(pointer, modifier, c['key_lo'], c['key_hi'], **args)
                if not matched:
                    self._stop(pc, 'UNSUPPORTED_OWNER_RETAB_AUTH_FAILURE_BRANCH',
                               qemu_auth_result=result, modifier=modifier, signed_pointer=pointer)
        except ValueError as exc:
            self._stop(pc, 'UNSUPPORTED_OWNER_PAC_INPUT: ' + str(exc))
        if pc == self.SIGN_PC:
            state['x'][30] = result
            self.active_context = copy.deepcopy(c)
        else:
            self.active_context = None
        self.events.append(dict(kind='owner-pac-signed' if pc == self.SIGN_PC else 'owner-pac-authenticated',
                                pc=pc, word=self.SITES[pc], pointer=pointer, modifier=modifier, result=result,
                                algorithm=c['algorithm'], version=c['version'], key_name='APIB',
                                el=c['el'], guarded=c.get('guarded'),
                                key_scope=c.get('key_scope', 'explicit-EL1-experiment'),
                                key_material_logged=False))
        # Combined RETAB authenticates a branch destination, preserving signed
        # X30. The owner continuation consumes this returned target.
        return None if pc == self.SIGN_PC else result

    def write(self, pc, name, value):
        if pc == B + 0x60324:
            self._stop(pc, 'NEED_EXPLICIT_CALLER_DAIFSET_STATE')
        return self.provider.write(pc, name, value)


def resume_caller_60324(route, token):
    """Actual next caller instruction; its DAIF bank is a new explicit boundary."""
    pc = B + 0x60324
    if route.s['pc'] != pc or route.m.read(pc, pc, 4) != bytes.fromhex('df4f03d5'):
        raise OwnerPACError(pc, 'NEED_ACTUAL_OWNER_CALLER_RETURN_SITE')
    route.a.admit_compiled_fetch(pc, token, route.s)
    route.need_arch('write', 0x60324, 'daifset', 15)
