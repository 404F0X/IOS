"""DSB ISHST in the explicit synchronous, serial memory execution subset.

The target operation completes prior stores/RMW. Read faults do not block this
store-only gate. The caller's synchronous-return backing contract covers
operations through CompletionMemory, not
asynchronous device activity or accesses that bypass this proxy/domain.
"""
B = 0xfffffff027000000
BARRIER_PC = B + 0x86b38
BARRIER_WORD = 0xd5033a9f
BARRIER_OPERATION = 'DSB_ISHST'


class OrderedArchError(RuntimeError):
    pass


class CompletionMemory:
    """Track synchronous-return Bus calls without replacing their memory effects.

    The same domain lock covers entry, underlying call, and completion. Reentrant
    barrier calls can therefore see a pending store/RMW. Failed writes/RMW retain
    an unresolved record; read failures are faults. Partial writes are not guessed.
    """
    def __init__(self, memory, *, completion_contract=None):
        self.memory = memory
        self.backing = memory.backing
        self.domain = memory.domain
        self.actor = memory.actor
        self.completion_contract = completion_contract
        self.pending = []
        self.unresolved = []
        self.completed_stores = []
        self.faults = []

    def _call(self, method, *args):
        if self.domain is None:
            return getattr(self.memory, method)(*args)
        with self.domain.serial_section():
            operation = dict(method=method, pc=args[0], address=args[1] if method != 'atomic' else args[2])
            self.pending.append(operation)
            try:
                result = getattr(self.memory, method)(*args)
            except BaseException as exc:
                if method in ('write', 'atomic'):
                    self.unresolved.append(dict(operation, failure=type(exc).__name__,
                                                effect='unresolved-partial-write'))
                else:
                    fault = self.domain._record(self.actor, 'memory-fault', args[0], args[1], args[2],
                                                operation=method, failure=type(exc).__name__)
                    self.faults.append(fault)
                raise
            else:
                if method in ('write', 'atomic'):
                    self.completed_stores.append(dict(operation, through_sequence=len(self.domain.events)))
                return result
            finally:
                self.pending.pop()

    def read(self, pc, address, width):
        return self._call('read', pc, address, width)

    def write(self, pc, address, value):
        return self._call('write', pc, address, value)

    def atomic(self, pc, op, address, width, expected, desired, order):
        return self._call('atomic', pc, op, address, width, expected, desired, order)

    def acquire_read(self, pc, address, width):
        return self._call('acquire_read', pc, address, width)

    def release_store(self, pc, address, width, value):
        """Exact owner STLRH, with a same-domain synchronous backing write.

        The release event orders this write after earlier calls in this serial
        domain. It neither completes a DSB nor establishes cross-domain edges.
        A failed backing write retains _call's unresolved-partial-write record.
        """
        domain = self.domain
        if domain is None or domain.backing is not self.backing:
            raise OrderedArchError('NEED_RELEASE_STORE_ORDER_DOMAIN')
        with domain.serial_section():
            def stop(reason):
                domain._record(self.actor, 'release-store-fault', pc, address, width,
                               reason=reason, completed=False)
                raise OrderedArchError(reason)
            if (type(pc) is not int or pc != B + 0x8fbd0 or
                type(width) is not int or width != 2 or type(value) is not int or value != 0):
                stop('UNSUPPORTED_RELEASE_STORE: only owner STLRH WZR is implemented')
            if type(address) is not int or not 0 <= address <= (1 << 64) - width or address % width:
                stop('NEED_ALIGNED_RELEASE_STORE_ADDRESS')
            if self.completion_contract != 'synchronous-return':
                stop('NEED_SYNCHRONOUS_RELEASE_STORE_BACKING')
            if self.pending or self.unresolved:
                stop('NEED_RELEASE_STORE_MEMORY_COMPLETION')
            prior = len(domain.events)
            domain._record(self.actor, 'release-store-attempt', pc, address, width,
                           word=0x489ffe7f, value=value, order='release', prior_domain_sequence=prior)
            try:
                result = self._call('write', pc, address, value.to_bytes(width, 'little'))
            except BaseException as exc:
                stop('NEED_RELEASE_STORE_COMPLETION: ' + type(exc).__name__)
            domain._record(self.actor, 'completed-release-store', pc, address, width,
                           word=0x489ffe7f, value=value, order='release', prior_domain_sequence=prior,
                           completion_contract='same-proxy synchronous-return')
            return result


class OrderedArch:
    """Exact barrier ABI: barrier(pc, operation_name, same_complete_state).

    Other methods retain the supplied provider's implementation/absence.
    Other barriers stop unless their exact (pc,name) is explicitly forwarded.
    """
    def __init__(self, provider, memory, state, *, forward_barriers=()):
        if not isinstance(memory, CompletionMemory):
            raise ValueError('CompletionMemory is required for barrier completion tracking')
        self.provider = provider
        self.memory = memory
        self.state = state
        self.forward_barriers = frozenset(forward_barriers)

    def __getattr__(self, method):
        return getattr(self.provider, method)

    def _fault(self, pc, operation, reason):
        domain = self.memory.domain
        if domain is not None:
            with domain.serial_section():
                domain._record(self.memory.actor, 'barrier-fault', pc, None, 0,
                               operation=operation, reason=reason)
        raise OrderedArchError(reason)

    def barrier(self, pc, operation, state):
        if state is not self.state:
            self._fault(pc, operation, 'NEED_SAME_BARRIER_STATE')
        if (pc, operation) != (BARRIER_PC, BARRIER_OPERATION):
            if (pc, operation) in self.forward_barriers:
                forward = getattr(self.provider, 'barrier', None)
                if not callable(forward):
                    self._fault(pc, operation, 'NEED_ARCH_AUTHORITY forwarded barrier')
                return forward(pc, operation, state)
            self._fault(pc, operation, 'NEED_BARRIER_SCOPE: only 86b38 DSB_ISHST is implemented')
        memory = self.memory
        domain = memory.domain
        if domain is None or domain.backing is not memory.backing:
            self._fault(pc, operation, 'NEED_ORDER_DOMAIN barrier')
        with domain.serial_section():
            if memory.completion_contract != 'synchronous-return':
                self._fault(pc, operation, 'NEED_SYNCHRONOUS_BACKING_COMPLETION_CONTRACT')
            pending_stores = [op for op in memory.pending if op['method'] in ('write', 'atomic')]
            if pending_stores or memory.unresolved:
                self._fault(pc, operation, 'NEED_MEMORY_COMPLETION barrier')
            prior_domain_sequence = len(domain.events)
            domain._record(memory.actor, 'completed-barrier', pc, None, 0,
                           word=BARRIER_WORD, operation=operation, scope='inner-shareable',
                           access='stores', prior_domain_sequence=prior_domain_sequence,
                           completion_contract='same-proxy synchronous-return',
                           completed_store_calls=len(memory.completed_stores),
                           subset='serial; prior stores/RMW completed')
