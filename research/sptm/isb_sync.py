"""ISB context synchronization for a fixed immutable compiled target stream.

No code/control-register changes or BRBE effects are supported. The caller must
declare that complete scope. A pipeline context is explicit experimental state;
it is not recovered microarchitectural state from the target iPad.
"""
import copy
B = 0xfffffff027000000
PC = B + 0x86c0c
WORD = 0xd5033fdf
IMAGE = 'T8132-21G101-SPTM-immutable'
DISPATCH = 'frozen-SPTM21G101-and-local-ISB-successor'


class ISBError(RuntimeError):
    pass


class ISBArch:
    def __init__(self, provider, nxs, memory, state, *, inventory, pipeline):
        self.provider = provider
        self.nxs = nxs
        self.memory = memory
        self.state = state
        self.inventory = inventory
        self.pipeline = pipeline
        self.synchronized_epoch = None
        self.published_inventory = None

    def __getattr__(self, method):
        return getattr(self.provider, method)

    def _stop(self, reason):
        domain = self.memory.domain
        if domain is not None:
            with domain.serial_section():
                domain._record(self.memory.actor, 'isb-context-fault', PC, None, 0, reason=reason)
        raise ISBError(reason)

    def _frontier(self):
        domain = self.memory.domain
        if (domain is None or domain.backing is not self.memory.backing or
            self.nxs.memory is not self.memory or self.nxs.state is not self.state):
            self._stop('NEED_SAME_ISB_CONTEXT_DOMAIN')
        finite = self.nxs.tlbi
        try:
            finite._validate()
        except RuntimeError as exc:
            self._stop('NEED_VALID_ISB_TRANSLATION_CONTEXT: ' + str(exc))
        accesses = {a['id']: a for a in finite.accesses}
        if (not finite.requests or any(r['status'] != 'completed' or
            any(i not in accesses or accesses[i]['complete'] is not True or accesses[i]['xs'] != 0 or
                accesses[i]['entry'] != r['old_access_bindings'][i] for i in r['old_xs0_accesses'])
            for r in finite.requests)):
            self._stop('NEED_COMPLETED_ISB_TLBI_CONTEXT')
        events = [e for e in domain.events if e['actor'] == self.memory.actor]
        ptes = [e for e in events if e['kind'] == 'write' and e['pc'] == B + 0x86b08]
        issues = [e for e in events if e['kind'] == 'tlbi-issued']
        barriers = [e for e in events if e['kind'] == 'completed-barrier' and e['pc'] == B + 0x86b5c]
        ids = [r['id'] for r in finite.requests]
        # Requests/barrier coverage accumulate on one provider. The publication
        # frontier covers only issues after the latest PTE, rather than requiring
        # that PTE to precede the first issue in the provider's entire history.
        window = [e for e in issues if ptes and e['sequence'] > ptes[-1]['sequence']]
        if (not ptes or not issues or not barriers or barriers[-1]['request_ids'] != ids or
            [e['request_id'] for e in issues] != ids or
            not window or
            not ptes[-1]['sequence'] < window[0]['sequence'] <= window[-1]['sequence'] < barriers[-1]['sequence']):
            self._stop('NEED_COMPLETED_ISB_PTE_TLBI_DSB_FRONTIER')
        if self.memory.pending or self.memory.unresolved:
            self._stop('NEED_COMPLETED_ISB_BACKEND_CONTEXT')
        return dict(pte_sequence=ptes[-1]['sequence'], tlbi_ids=[e['request_id'] for e in window],
                    dsb_sequence=barriers[-1]['sequence'])

    def barrier(self, pc, operation, state):
        if (pc, operation) != (PC, 'ISB'):
            return self.provider.barrier(pc, operation, state)
        if state is not self.state:
            self._stop('NEED_SAME_ISB_STATE')
        domain = self.memory.domain
        if domain is None:
            self._stop('NEED_ISB_ORDER_DOMAIN')
        with domain.serial_section():
            inventory = self.inventory
            if not isinstance(inventory, dict) or set(inventory) != {
                'complete', 'translation_context', 'other_context_changes', 'code_image', 'compiled_dispatch', 'brbe_enabled'}:
                self._stop('NEED_COMPLETE_ISB_CONTEXT_INVENTORY')
            if (inventory['complete'] is not True or inventory['translation_context'] != self.nxs.tlbi.context or
                inventory['code_image'] != IMAGE or inventory['compiled_dispatch'] != DISPATCH):
                self._stop('NEED_BOUND_ISB_CONTEXT_AND_CODE')
            if inventory['other_context_changes'] != [] or inventory['brbe_enabled'] is not False:
                self._stop('UNSUPPORTED_ISB_CONTEXT_CHANGES_OR_BRBE')
            pipeline = self.pipeline
            if (not isinstance(pipeline, dict) or set(pipeline) != {'epoch', 'prefetched', 'visible_frontier'} or
                type(pipeline['epoch']) is not int or pipeline['epoch'] < 0 or
                not isinstance(pipeline['prefetched'], list) or not isinstance(pipeline['visible_frontier'], dict)):
                self._stop('NEED_EXPLICIT_ISB_PIPELINE_CONTEXT')
            visible = pipeline['visible_frontier']
            if (set(visible) != {'pte_sequence', 'tlbi_ids', 'dsb_sequence'} or
                any(type(visible[k]) is not int or visible[k] < 0 for k in ('pte_sequence', 'dsb_sequence')) or
                not isinstance(visible['tlbi_ids'], list) or
                any(type(i) is not int or i < 1 for i in visible['tlbi_ids'])):
                self._stop('NEED_KNOWN_ISB_VISIBLE_FRONTIER')
            for work in pipeline['prefetched']:
                if (not isinstance(work, dict) or set(work) != {'pc', 'epoch', 'code_image'} or
                    type(work['pc']) is not int or not 0 <= work['pc'] < 1 << 64 or
                    work['epoch'] != pipeline['epoch'] or work['code_image'] != IMAGE):
                    self._stop('NEED_BOUND_ISB_PREFETCH_CONTEXT')
            frontier = self._frontier()
            before_epoch = pipeline['epoch']; flushed = copy.deepcopy(pipeline['prefetched'])
            pipeline['prefetched'].clear()
            pipeline['epoch'] += 1
            pipeline['visible_frontier'] = copy.deepcopy(frontier)
            self.synchronized_epoch = pipeline['epoch']
            self.published_inventory = copy.deepcopy(inventory)
            domain._record(self.memory.actor, 'context-synchronized', pc, None, 0,
                           word=WORD, before_epoch=before_epoch, epoch=pipeline['epoch'],
                           flushed=flushed, visible_frontier=frontier, code_image=IMAGE)
            return dict(epoch=pipeline['epoch'], code_image=IMAGE, compiled_dispatch=DISPATCH)

    def admit_compiled_fetch(self, pc, token, state):
        """Consume the ISB epoch before a resumed compiled block/dependency executes."""
        if state is not self.state or self.synchronized_epoch is None:
            self._stop('NEED_CONTEXT_SYNC_BEFORE_COMPILED_FETCH')
        with self.memory.domain.serial_section():
            if (self.inventory != self.published_inventory or
                self.nxs.tlbi.context != self.published_inventory['translation_context']):
                self._stop('NEED_RESYNCHRONIZED_COMPILED_CONTEXT')
            if (token != dict(epoch=self.synchronized_epoch, code_image=IMAGE, compiled_dispatch=DISPATCH) or
                self.pipeline['epoch'] != self.synchronized_epoch or
                self.pipeline['visible_frontier'] != self._frontier()):
                self._stop('NEED_CURRENT_COMPILED_FETCH_EPOCH')
            self.memory.domain._record(self.memory.actor, 'compiled-fetch-admitted', pc, None, 0,
                                       epoch=self.synchronized_epoch, code_image=IMAGE, compiled_dispatch=DISPATCH)


def resume_86c0c(route, owner_successor):
    """Actual ISB and metadata tail; actual return LR selects the owner successor."""
    if route.s['pc'] != PC:
        route.stop(route.s['pc'] - B, 'NEED_ISB_RESUME_PC 86c0c')
    token = route.need_arch('barrier', 0x86c0c, 'ISB', route.s)
    def fetch(pc): route.a.admit_compiled_fetch(B + pc, token, route.s)
    x, state = route.x, route.s
    fetch(0x86c10); x[21] = 0
    fetch(0x86c14)
    if x[19] & (1 << 6):
        fetch(0x86c18); x[0] = x[20]
        fetch(0x86c1c); x[1] = 0x4000
        fetch(0x86c20); route.invoke(0x86c20, B + 0x6b924, 0x86c24)
    fetch(0x86c24); x[0] = x[21]
    for pc, offset, i, j in ((0x86c28, 0x50, 29, 30), (0x86c2c, 0x40, 20, 19),
                              (0x86c30, 0x30, 22, 21), (0x86c34, 0x20, 24, 23)):
        fetch(pc); x[i], x[j] = route.restore(pc, state['sp'] + offset)
    fetch(0x86c38); state['sp'] += 0x60
    fetch(0x86c3c); route.need_arch('pac', 0x86c3c, state, 'RETAB'); state['pc'] = x[30]
    if state['pc'] != B + 0x8f9e8:
        route.stop(state['pc'] - B, 'NEED_METADATA_ACTUAL_RETURN_SUCCESSOR')
    owner_successor.run(route, token)
