"""Target 21G101 SYS obligations, owner callback and local diagnostics.

86eb0 is SYS #0,C9,C3,#5,X9 inside 86c4c, not a function.
Keep the frozen operand construction/dispatch; expose the exact SYS tuple and
current operand to a required system_instruction(pc, operation, same_state).
The finite TLBI provider returns after issue and keeps maintenance completion
in explicit requests. This module implements no TLB/cache hardware effect.
No fallback to an architecture's opaque() exists for
these operations. Other opaque operations retain the frozen strict boundary.

Mac m1n1 hv_sprr.c is background on instruction trapping, not target CPU state
or an imported world-state/PAC implementation. All encodings here are target
SPTM bytes. Real CPU/PA/PAC/barriers/ERET remain external obligations.
"""
import importlib.util
import os
import pathlib
from collections import namedtuple
from types import SimpleNamespace

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

B = 0xfffffff027000000
SystemInstruction = namedtuple('SystemInstruction', 'word op1 crn crm op2 rt operand')

def system_instruction(word, state):
    """Decode architectural SYS fields, without guessing implementation meaning."""
    if word & 0xfff80000 != 0xd5080000:
        raise ValueError('not an AArch64 SYS instruction')
    rt = word & 31
    return SystemInstruction(word, (word >> 16) & 7, (word >> 12) & 15,
                             (word >> 8) & 15, (word >> 5) & 7, rt,
                             state['x'][rt] & ((1 << 64) - 1) if rt != 31 else 0)

def resolve_artifact_root(artifact_root=None):
    """Root is P (containing reconstruction/monitors and firmware), not this repo."""
    value = artifact_root if artifact_root is not None else os.environ.get('APPLE_RESEARCH_ROOT')
    if value is None or not str(value).strip():
        raise ValueError('provide artifact_root=P or set APPLE_RESEARCH_ROOT; '
                         'P must contain reconstruction/monitors')
    root = pathlib.Path(value).expanduser().resolve()
    entry = root / 'reconstruction/monitors/sptm-owner-aux-r183/adapter.py'
    if not entry.is_file():
        raise FileNotFoundError(f'external SPTM artifacts missing: {entry}')
    return root

def load_artifacts(artifact_root=None):
    """Load external frozen providers explicitly; importing this module is inert."""
    root = resolve_artifact_root(artifact_root)
    monitors = root / 'reconstruction/monitors'
    base = load('sptm_tlbi_local_r183', monitors / 'sptm-owner-aux-r183/adapter.py')
    callbacks = load('sptm_target_owner_callbacks', pathlib.Path(__file__).with_name('callbacks.py'))
    authority = load('sptm_metadata_authority', pathlib.Path(__file__).with_name('authority.py'))
    ordered_memory = load('sptm_ordered_memory', pathlib.Path(__file__).with_name('ordered_memory.py'))
    ordered_arch = load('sptm_ordered_arch', pathlib.Path(__file__).with_name('ordered_arch.py'))
    tlbi_va = load('sptm_finite_tlbi_va', pathlib.Path(__file__).with_name('tlbi_va.py'))
    dsb_nxs = load('sptm_successor_dsb_nxs', pathlib.Path(__file__).with_name('dsb_nxs.py'))
    isb_sync = load('sptm_isb_context_sync', pathlib.Path(__file__).with_name('isb_sync.py'))
    owner_successor = load('sptm_owner_after_metadata', pathlib.Path(__file__).with_name('owner_after_metadata.py'))
    operations = dict(base.base.tlbi.OPS)
    operations[0x6b910] = 0xd50b7e20

    class BoundRoute(base.Route):
        def base_owner_diagnostic(self, pc):
            base.base.base.owner.diagnostic(self, pc)

        def acquire_read(self, pc, address, width):
            try:
                return super().acquire_read(pc, address, width)
            except ordered_memory.OrderedMemoryError as exc:
                self.stop(pc - B, str(exc))

        def release_store(self, pc, address, width, value):
            try:
                return self.m.release_store(B + pc, address, width, value)
            except ordered_arch.OrderedArchError as exc:
                self.stop(pc, str(exc))

        def need_arch(self, method, pc, *args):
            if method != 'opaque' or pc not in operations:
                try:
                    return super().need_arch(method, pc, *args)
                except (ordered_arch.OrderedArchError, dsb_nxs.NXSBarrierError, isb_sync.ISBError) as exc:
                    self.stop(pc, str(exc))
            word, state = args
            if word != operations[pc] or state is not self.s:
                raise ValueError('wrong target SYS word or different state')
            self.s['pc'] = B + pc
            operation = system_instruction(word, state)
            if not callable(getattr(self.a, 'system_instruction', None)):
                self.trace.append(dict(kind='system-instruction-authority-required',
                                       pc=hex(B + pc), operation=operation._asdict()))
                self.stop(pc, 'NEED_ARCH_AUTHORITY system_instruction')
            try:
                return self.a.system_instruction(B + pc, operation, state)
            except tlbi_va.TLBIError as exc:
                self.stop(pc, str(exc))

        def invoke(self, pc, target, continuation):
            if target == authority.ENTRY:
                self.trace.append(dict(kind='callback-diagnostic-local-call', pc=hex(B + pc),
                                       target=hex(target), continuation=hex(B + continuation),
                                       arguments=list(self.x[:8])))
                self.x[30] = B + continuation
                self.s['pc'] = target
                authority.diagnostic_94a64(self)
                return
            if target == callbacks.ENTRY:
                self.trace.append(dict(kind='owner-callback-local-call', pc=hex(B + pc),
                                       target=hex(target), continuation=hex(B + continuation),
                                       arguments=list(self.x[:8])))
                self.x[30] = B + continuation
                self.s['pc'] = target
                callbacks.run(self)
                if self.s['pc'] != B + continuation:
                    self.stop(pc, 'callback did not return through actual LR')
                return
            if target != B + 0x94a84:
                return super().invoke(pc, target, continuation)
            self.trace.append(dict(kind='fullstate-local-call', pc=hex(B + pc),
                                   target=hex(target), continuation=hex(B + continuation),
                                   arguments=list(self.x[:8])))
            self.x[30] = B + continuation
            self.s['pc'] = target
            diagnostic_94a84(self)

    return SimpleNamespace(Route=BoundRoute, B=B, TARGET_SYS=operations, base=base,
                           callbacks=callbacks, authority=authority, ordered_memory=ordered_memory,
                           ordered_arch=ordered_arch,
                           tlbi_va=tlbi_va,
                           dsb_nxs=dsb_nxs,
                           isb_sync=isb_sync, owner_successor=owner_successor,
                           artifact_root=root, monitors=monitors,
                           production_admission=base.base.production_admission)

def Route(memory, arch, state, target_calls=None, *, artifact_root=None):
    """Convenience constructor; use load_artifacts(root).Route for repeated use."""
    return load_artifacts(artifact_root).Route(memory, arch, state, target_calls)

def diagnostic_94a84(r):
    """All eight target words 94a84..94aa0; next callee remains explicit.

    This nonreturning varargs wrapper has no RETAB/normal return. If an external
    947d4 service unexpectedly returns, stop before the adjacent function.
    """
    x, s = r.x, r.s
    r.prologue(0x94a84, 0x20, [(0x10, 29, 30)])
    x[8] = (x[29] + 0x10) & ((1 << 64) - 1)
    r.write(0x94a98, s['sp'] + 8, x[8])
    x[1] = (x[29] + 0x10) & ((1 << 64) - 1)
    r.invoke(0x94aa0, B + 0x947d4, 0x94aa4)
    r.stop(0x94aa4, 'nonreturning diagnostic returned; adjacent function outside scope')

def production_admission(artifact_root=None):
    return load_artifacts(artifact_root).production_admission()
