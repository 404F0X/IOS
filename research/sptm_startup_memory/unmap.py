"""8789c unmap architecture additions for AllocationArch.

Use ``class AllocationArch(UnmapMixin, startup.StartupArch)``. Cooperative init
admits both complete function bodies and their PAC owners. Existing 877a8,
87100, 8c08c and 86c4c implementations remain the actual callees. 87a74's
region-table hit returns naturally; an absent region reaches its real 86694
fallback, which remains an original-PC boundary unless separately admitted.

Input protocol is exactly StartupArch's finite TLB/access inventory, live
CompletionMemory/state and current pipeline token. No register/PC remapping.
"""
from research.sptm import startup
from .unmap_words import WORDS

B, M = startup.B, startup.M


class UnmapMixin:
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.code_words = dict(self.code_words)
        self.code_words.update(WORDS)
        self.function_entries = tuple(sorted(set(self.function_entries) | {0x8789c, 0x87a74}))
        self.unmap_window = None

    def atomic_add_half(self, pc, word, address, operand):
        """Actual LDADDH: two-byte wrapping add, zero-extended old halfword."""
        self._bound(pc)
        if (pc != B+0x87918 or word != WORDS[0x87918][0] or
            self.code_words.get(0x87918) != WORDS[0x87918]):
            self._stop(pc, 'NEED_TARGET_UNMAP_LDADDH')
        if (type(address) is not int or not 0 <= address <= M-1 or address % 2 or
            type(operand) is not int or not 0 <= operand <= 0xffffffff or
            self.state['x'][8] != address or self.state['x'][24] & 0xffffffff != operand):
            self._stop(pc, 'NEED_ACTUAL_UNMAP_LDADDH_OPERANDS')
        memory = self.memory
        with memory.domain.serial_section():
            if (memory.completion_contract != 'synchronous-return' or memory.pending or
                memory.unresolved or self.pending_rmw):
                self._stop(pc, 'NEED_COMPLETED_UNMAP_ATOMIC_MEMORY')
            addend = operand & 0xffff
            self.pending_rmw.append(dict(pc=pc, address=address, operand=addend, width=2))
            try:
                old = int.from_bytes(memory.read(pc, address, 2), 'little')
                result = (old+addend) & 0xffff
                memory.write(pc, address, result.to_bytes(2, 'little'))
            finally:
                self.pending_rmw.pop()
            self.events.append(memory.domain._record(memory.actor, 'startup-ldaddh-relaxed',
                pc, address, 2, operand=addend, observed=old, result=result, order='relaxed',
                model='same-domain locked synchronous RMW'))
            return old

    def standard_tlbi(self, pc, word):
        """Actual 86ee0 VAALE1IS: selected VA/VMID/domain, every ASID/XS."""
        if pc != B+0x86ee0:
            return super().standard_tlbi(pc, word)
        self._bound(pc)
        if (word != 0xd50883e9 or
            self.code_words.get(0x86ee0) != (word, 'tlbi vaale1is, x9')):
            self._stop(pc, 'NEED_TARGET_UNMAP_VAALE1IS')
        memory, finite = self.memory, self.finite
        if (finite.memory is not memory or finite.state is not self.state or
            self.pipeline_arch.nxs.tlbi is not finite):
            self._stop(pc, 'NEED_SAME_UNMAP_MEMORY_FINITE_PIPELINE')
        with memory.domain.serial_section():
            ids = finite._validate()
            value = self.state['x'][9]
            if type(value) is not int or not 0 <= value <= M:
                self._stop(pc, 'NEED_ACTUAL_UNMAP_TLBI_OPERAND')
            ttl = (value >> 44) & 15
            if ttl:
                self._stop(pc, 'UNSUPPORTED_STARTUP_TLBI_OPERAND')
            field = (value & ((1 << 44)-1)) & ~3
            va = (field << 12) & M
            if va & (1 << 47): va |= M ^ ((1 << 48)-1)
            if ((va >> 12) & ((1 << 44)-1)) != field:
                self._stop(pc, 'UNSUPPORTED_STARTUP_TLBI_IA')
            # Supplying each entry's own ASID removes only the ASID filter;
            # _match retains stage1/leaf, VA, VMID, regime and shareability.
            matches = lambda entry: finite._match(entry, va, entry['asid'])
            matching = [e for e in finite.entries if matches(e)]
            selected = [e for e in matching if e['valid']]
            if not selected:
                self._stop(pc, 'NEED_NONEMPTY_STARTUP_TLBI_INVALIDATION')
            # Old accesses on already invalid entries still participate in the
            # full following DSB. Standard VAALE1IS includes both XS classes.
            old = [a for a in finite.accesses if matches(ids[a['entry']])]
            xs0 = [a for a in old if a['xs'] == 0]
            request = dict(id=len(finite.requests)+1, pc=pc, word=word,
                operation='VAALE1IS', operand=value, asid=None, asid_scope='all', ttl=ttl,
                va=va, granule=16384, invalidated=[e['id'] for e in selected],
                old_xs0_accesses=[a['id'] for a in xs0],
                old_access_bindings={a['id']:a['entry'] for a in xs0},
                old_all_accesses=[a['id'] for a in old],
                old_accesses_complete=all(a['complete'] for a in old),
                xs1_policy='standard-all-XS', following_dsb='separate startup barrier')
            request['status'] = 'completed' if request['old_accesses_complete'] else 'issued-pending-old-accesses'
            for entry in selected: entry['valid'] = False
            finite.requests.append(request)
            memory.domain._record(memory.actor, 'tlbi-issued', pc, va, 16384, word=word,
                request_id=request['id'], operand=value, invalidated=request['invalidated'],
                scope='inner-shareable', status=request['status'], xs_scope='all',
                asid_scope='all', operation='VAALE1IS')
            return request

    def barrier_at(self, pc, name):
        sites = {B+0x8792c:'dsb ishst', B+0x8794c:'dsb ishst',
                 B+0x87994:'dsb ish', B+0x87998:'isb'}
        if pc not in sites:
            return super().barrier_at(pc, name)
        self._bound(pc)
        if name != sites[pc] or self.code_words.get(pc-B) != WORDS[pc-B]:
            self._stop(pc, 'NEED_TARGET_UNMAP_BARRIER')
        if self.scope_inventory != dict(complete=True,
                ordinary_accesses='same-CompletionMemory-synchronous-return',
                tlbi_requests='same-finite-provider-complete', other_async_operations=[]):
            self._stop(pc, 'NEED_COMPLETE_STARTUP_SCOPE_INVENTORY')
        memory, finite, pipeline = self.memory, self.finite, self.pipeline_arch
        if (finite.memory is not memory or finite.state is not self.state or
            pipeline.nxs.tlbi is not finite):
            self._stop(pc, 'NEED_SAME_UNMAP_MEMORY_FINITE_PIPELINE')
        with memory.domain.serial_section():
            finite._validate()
            if (memory.completion_contract != 'synchronous-return' or memory.unresolved or
                self.pending_rmw or any(p['method'] in ('write','atomic') for p in memory.pending)):
                self._stop(pc, 'NEED_STARTUP_MEMORY_COMPLETION')
            if name == 'dsb ishst':
                if self.window or self.unmap_window is not None:
                    self._stop(pc, 'NEED_PREVIOUS_UNMAP_WINDOW_COMPLETION')
                # Capture the current epoch; old DSB records cannot authorize
                # this window's ISB. A zero-page unmap opens the same protocol.
                if type(self.local_epoch) is not int or not isinstance(self.token, dict):
                    self._stop(pc, 'NEED_CURRENT_UNMAP_FETCH_CONTEXT')
                self.window = True
                self.last_dsb = 0
                self.completed_requests = []
                self.unmap_window = dict(open_pc=pc, epoch=self.local_epoch)
            elif name == 'dsb ish':
                if not self.window or self.unmap_window is None:
                    self._stop(pc, 'NEED_UNMAP_MAINTENANCE_WINDOW')
                accesses = {a['id']:a for a in finite.accesses}
                for request in finite.requests:
                    old = request.get('old_all_accesses', request['old_xs0_accesses'])
                    if any(not accesses[k]['complete'] for k in old) or any(
                            not a['complete'] for a in finite.accesses if a['entry'] in request['invalidated']):
                        self._stop(pc, 'NEED_STARTUP_OLD_ACCESS_COMPLETION')
                for request in finite.requests:
                    request['status'] = 'completed'
                    request['old_accesses_complete'] = True
                self.completed_requests = [r['id'] for r in finite.requests]
            else:
                if (not self.window or self.unmap_window is None or not self.last_dsb or
                    self.completed_requests != [r['id'] for r in finite.requests]):
                    self._stop(pc, 'NEED_STARTUP_DSB_BEFORE_ISB')
                epoch = self.unmap_window['epoch']
                if (self.local_epoch != epoch or self.token.get('epoch') != epoch or
                    pipeline.pipeline['epoch'] != epoch):
                    self._stop(pc, 'NEED_CURRENT_UNMAP_FETCH_CONTEXT')
                self.local_epoch += 1
                self.token['epoch'] = self.local_epoch
                pipeline.pipeline['epoch'] = self.local_epoch
                pipeline.pipeline['prefetched'].clear()
                self.window = False
                self.unmap_window = None
                memory.domain._record(memory.actor, 'startup-context-synchronized', pc, None, 0,
                    epoch=self.local_epoch, dsb_sequence=self.last_dsb,
                    request_ids=list(self.completed_requests), immutable_code=self.token['code_image'])
                return
            event = memory.domain._record(memory.actor, 'startup-completed-barrier', pc, None, 0,
                operation=name, request_ids=list(self.completed_requests))
            if name == 'dsb ish': self.last_dsb = event['sequence']
