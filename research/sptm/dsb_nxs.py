"""86b5c DSB ISHNXS for the explicit synchronous/finite-TLBI backend.

DSB has All access types here. Ordinary memory accesses are synchronous through
one CompletionMemory; old TLBI accesses/completion remain separate finite state.
Only declared old-translation XS1 accesses are excluded from that TLBI wait.
Unlisted devices/async operations are not silently treated as completed.
"""
B = 0xfffffff027000000
PC = B + 0x86b5c
WORD = 0xd5033a3f
OPERATION = 'DSB_ISHNXS'


class NXSBarrierError(RuntimeError):
    pass


class NXSArch:
    def __init__(self, provider, tlbi, memory, state, *, scope_inventory):
        self.provider = provider
        self.tlbi = tlbi
        self.memory = memory
        self.state = state
        self.scope_inventory = scope_inventory
        self.waits = []

    def __getattr__(self, method):
        return getattr(self.provider, method)

    def _stop(self, reason, *, pending=None):
        domain = self.memory.domain
        if domain is not None:
            with domain.serial_section():
                domain._record(self.memory.actor, 'barrier-wait' if pending is not None else 'nxs-barrier-fault',
                               PC, None, 0, operation=OPERATION, reason=reason,
                               pending_requests=list(pending) if pending is not None else [])
        raise NXSBarrierError(reason)

    def barrier(self, pc, operation, state):
        if (pc, operation) != (PC, OPERATION):
            return self.provider.barrier(pc, operation, state)
        if state is not self.state or self.tlbi.state is not state:
            self._stop('NEED_SAME_NXS_STATE')
        memory = self.memory
        domain = memory.domain
        if domain is None or self.tlbi.memory is not memory or domain.backing is not memory.backing:
            self._stop('NEED_SAME_NXS_ORDER_DOMAIN')
        with domain.serial_section():
            inventory = self.scope_inventory
            if not isinstance(inventory, dict) or set(inventory) != {
                'complete', 'ordinary_accesses', 'tlbi_requests', 'other_async_operations'}:
                self._stop('NEED_COMPLETE_NXS_SCOPE_INVENTORY')
            if (inventory['complete'] is not True or
                inventory['ordinary_accesses'] != 'same-CompletionMemory-synchronous-return' or
                inventory['tlbi_requests'] != 'same-finite-provider-complete'):
                self._stop('NEED_COMPLETE_NXS_SCOPE_INVENTORY')
            if not isinstance(inventory['other_async_operations'], list):
                self._stop('NEED_EXPLICIT_NXS_ASYNC_INVENTORY')
            if inventory['other_async_operations']:
                self._stop('UNSUPPORTED_NXS_ASYNC_OPERATIONS')
            if memory.completion_contract != 'synchronous-return':
                self._stop('NEED_SYNCHRONOUS_NXS_BACKING_CONTRACT')
            if memory.pending or memory.unresolved:
                self._stop('NEED_NXS_MEMORY_COMPLETION')
            requests = self.tlbi.requests
            issued = [e for e in domain.events if e['kind'] == 'tlbi-issued' and e['actor'] == memory.actor]
            if not requests or len(requests) != len(issued) or any(
                r['id'] != e['request_id'] or r['pc'] != e['pc'] or r['operand'] != e['operand'] or
                r['invalidated'] != e['invalidated'] for r, e in zip(requests, issued)):
                self._stop('NEED_COMPLETE_NXS_ISSUED_REQUESTS')
            # This validates original access bindings before observing any completion.
            # It never writes access.complete or fabricates an old-access completion.
            try:
                self.tlbi.observe_completions()
            except RuntimeError as exc:
                self._stop('NEED_NXS_TLBI_COMPLETION_INPUT: ' + str(exc))
            pending = [r['id'] for r in requests if r['status'] != 'completed' or
                       r['old_accesses_complete'] is not True]
            if pending:
                self.waits.append(dict(pc=pc, request_ids=pending, status='waiting'))
                self._stop('NEED_TLBI_XS0_COMPLETION DSB_ISHNXS', pending=pending)
            domain._record(memory.actor, 'completed-barrier', pc, None, 0,
                           word=WORD, operation=operation, scope='inner-shareable',
                           access='reads/writes', nxs=True, request_ids=[r['id'] for r in requests],
                           prior_domain_sequence=len(domain.events),
                           completed_store_calls=len(memory.completed_stores),
                           ordinary_completion='same-proxy synchronous-return',
                           tlbi_completion='explicit old-XS0 access state',
                           excluded='declared TLBI old-XS1 accesses only')
            for wait in self.waits:
                wait['status'] = 'completed'


def resume_86b5c(route):
    """Resume the real DSB, then 86b60 B->86c0c ISB, on the existing Frame/Bus."""
    if route.s['pc'] != PC:
        route.stop(route.s['pc'] - B, 'NEED_NXS_RESUME_PC 86b5c')
    route.need_arch('barrier', 0x86b5c, OPERATION, route.s)
    route.s['pc'] = B + 0x86b60
    route.trace.append(dict(kind='target-branch', pc=hex(B + 0x86b60), target=hex(B + 0x86c0c)))
    route.need_arch('barrier', 0x86c0c, 'ISB', route.s)
    route.stop(0x86c10, 'NEED_METADATA_CONTINUATION after ISB')
