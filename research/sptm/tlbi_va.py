"""Finite VALE1ISNXS issue/completion state, with explicit experimental inputs.

Supports EL1, enabled EL2, nonsecure EL1&0, 48-bit canonical IA, 16K page
leaves and disabled NV3/FGT/RME. This is not target CPU/TLB state recovery.
Issuing the instruction and completing old XS0 accesses are separate events;
the following target DSB remains a separate architecture operation.
"""
B = 0xfffffff027000000
PC = B + 0x86eb0
WORD = 0xd50893a9
MASK64 = (1 << 64) - 1
MASK44 = (1 << 44) - 1


class TLBIError(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise TLBIError(reason)


def fields(value, names, label):
    require(isinstance(value, dict) and set(value) == set(names.split()),
            'NEED_TLBI_INPUT ' + label)


def uint(value, bits):
    return type(value) is int and 0 <= value < 1 << bits


def canonical48(value):
    low = value & ((1 << 48) - 1)
    return low | (MASK64 ^ ((1 << 48) - 1)) if low & (1 << 47) else low


class FiniteTLBIArch:
    """system_instruction(pc, decoded_SYS, same_state); other methods forward.

    The lists are caller-owned finite architectural state. Entry valid bits are
    changed on issue; accesses are never completed by this provider. The caller
    must explicitly supply the complete inventory for its finite experiment.
    """
    def __init__(self, provider, memory, state, *, context, entries, accesses):
        self.provider = provider
        self.memory = memory
        self.state = state
        self.context = context
        self.entries = entries
        self.accesses = accesses
        self.requests = []

    def __getattr__(self, method):
        return getattr(self.provider, method)

    def _validate(self):
        c = self.context
        fields(c, 'regime vmid vmid_bits security granule ia_bits asid_bits issuer_pe pe_domains '
                  'xs1_policy inventory_complete features controls', 'context')
        require(all(type(c[k]) is int for k in ('granule', 'ia_bits', 'vmid_bits', 'asid_bits')) and
                (c['regime'], c['security'], c['granule'], c['ia_bits'], c['vmid_bits']) ==
                ('EL1&0', 'nonsecure', 16384, 48, 8), 'UNSUPPORTED_TLBI_TRANSLATION_CONTEXT')
        require(uint(c['vmid'], 8) and c['asid_bits'] in (8, 16), 'NEED_TLBI_INPUT VMID/ASID size')
        require(c['inventory_complete'] is True, 'NEED_COMPLETE_FINITE_TLB_INVENTORY')
        require(c['xs1_policy'] in ('retain', 'invalidate'), 'NEED_EXPLICIT_TLBI_XS1_POLICY')
        domains = c['pe_domains']
        require(isinstance(domains, dict) and bool(domains) and
                all(isinstance(k, str) and k and isinstance(v, str) and v for k, v in domains.items())
                and isinstance(c['issuer_pe'], str) and c['issuer_pe'] in domains,
                'NEED_TLBI_INPUT PE/shareability domains')
        f = c['features']
        fields(f, 'aa64 xs ttl rme fgt nv3 d128', 'features')
        require(all(type(v) is bool for v in f.values()), 'NEED_KNOWN_TLBI_FEATURES')
        require(f['aa64'] and f['xs'] and not (f['rme'] or f['fgt'] or f['nv3'] or f['d128']),
                'UNSUPPORTED_TLBI_FEATURES')
        t = c['controls']
        fields(t, 'current_el el2_enabled hcr_ttlb hcr_ttlbis hcr_e2h hcr_tge scr_ns tbi', 'controls')
        require(type(t['current_el']) is int and t['current_el'] == 1 and
                all(type(v) is bool for k, v in t.items() if k != 'current_el'),
                'NEED_KNOWN_TLBI_TRAP_CONTROLS')
        require(t['el2_enabled'] and t['scr_ns'] and not (t['hcr_e2h'] or t['hcr_tge'] or t['tbi']),
                'UNSUPPORTED_TLBI_EXECUTION_CONTEXT')
        require(not t['hcr_ttlb'], 'ARCH_TRAP_EL2 HCR_EL2.TTLB')
        require(not t['hcr_ttlbis'], 'ARCH_TRAP_EL2 HCR_EL2.TTLBIS')
        require(isinstance(self.entries, list) and bool(self.entries), 'NEED_NONEMPTY_TLB_INVENTORY')
        ids = {}
        for e in self.entries:
            fields(e, 'id pe regime vmid security granule size stage leaf va asid global xs valid', 'entry')
            require(isinstance(e['id'], str) and e['id'] and e['id'] not in ids, 'NEED_UNIQUE_TLB_IDS')
            require(isinstance(e['pe'], str) and e['pe'] in domains and e['regime'] in ('EL1&0', 'EL2&0') and
                    e['security'] in ('nonsecure', 'secure') and uint(e['vmid'], 8),
                    'NEED_KNOWN_TLB_ENTRY_CONTEXT')
            require(all(type(e[k]) is int for k in ('granule', 'size', 'stage')) and
                    e['granule'] == e['size'] == 16384 and e['stage'] in (1, 2) and
                    type(e['leaf']) is bool, 'UNSUPPORTED_TLB_ENTRY_GEOMETRY')
            require(uint(e['va'], 64) and canonical48(e['va']) == e['va'] and e['va'] % 16384 == 0,
                    'UNSUPPORTED_TLB_ENTRY_IA')
            require(uint(e['asid'], c['asid_bits']) and type(e['global']) is bool and
                    type(e['valid']) is bool and type(e['xs']) is int and e['xs'] in (0, 1),
                    'NEED_KNOWN_TLB_ENTRY_ATTRIBUTES')
            ids[e['id']] = e
        require(isinstance(self.accesses, list), 'NEED_EXPLICIT_OLD_TRANSLATION_ACCESSES')
        access_ids = set()
        for a in self.accesses:
            fields(a, 'id entry xs complete', 'old access')
            require(isinstance(a['id'], str) and a['id'] and a['id'] not in access_ids and
                    isinstance(a['entry'], str) and a['entry'] in ids and type(a['xs']) is int and a['xs'] in (0, 1) and
                    a['xs'] == ids[a['entry']]['xs'] and type(a['complete']) is bool,
                    'NEED_KNOWN_OLD_TRANSLATION_ACCESS')
            access_ids.add(a['id'])
        return ids

    def _match(self, e, va, asid):
        c = self.context
        return (e['stage'] == 1 and e['leaf'] and e['regime'] == c['regime'] and
                e['security'] == c['security'] and e['vmid'] == c['vmid'] and
                c['pe_domains'][e['pe']] == c['pe_domains'][c['issuer_pe']] and
                e['va'] == va and (e['global'] or e['asid'] == asid))

    def system_instruction(self, pc, operation, state):
        require(state is self.state, 'NEED_SAME_TLBI_STATE')
        require(pc == PC and (operation.word, operation.op1, operation.crn, operation.crm,
                              operation.op2, operation.rt) == (WORD, 0, 9, 3, 5, 9),
                'NEED_ARCH_AUTHORITY unsupported system_instruction')
        require(uint(operation.operand, 64) and operation.operand == (state['x'][9] & MASK64),
                'NEED_ACTUAL_TLBI_X9_OPERAND')
        domain = self.memory.domain
        require(domain is not None and domain.backing is self.memory.backing, 'NEED_ORDER_DOMAIN TLBI')
        with domain.serial_section():
            try:
                ids = self._validate()  # All entries/accesses checked before any mutation.
                value = operation.operand
                asid, ttl = value >> 48, (value >> 44) & 15
                require(ttl == 0, 'UNSUPPORTED_TLBI_TTL_HINT')
                require(uint(asid, self.context['asid_bits']), 'UNSUPPORTED_TLBI_ASID')
                field = (value & MASK44) & ~3  # VA[13:12] ignored for 16K granules.
                va = canonical48(field << 12)
                require(((va >> 12) & MASK44) == field, 'UNSUPPORTED_TLBI_IA_FIELD')
                matching = [e for e in self.entries if self._match(e, va, asid)]
                selected = [e for e in matching if e['valid'] and
                            (e['xs'] == 0 or self.context['xs1_policy'] == 'invalidate')]
                require(bool(selected), 'NEED_NONEMPTY_TLBI_INVALIDATION')
                old = [a for a in self.accesses if a['xs'] == 0 and
                       self._match(ids[a['entry']], va, asid)]
                request = dict(id=len(self.requests) + 1, pc=pc, word=WORD, operand=value,
                               asid=asid, ttl=ttl, va=va, granule=16384,
                               invalidated=[e['id'] for e in selected],
                               old_xs0_accesses=[a['id'] for a in old],
                               old_access_bindings={a['id']: a['entry'] for a in old},
                               old_accesses_complete=all(a['complete'] for a in old),
                               xs1_policy=self.context['xs1_policy'],
                               following_dsb='not implemented by this operation')
            except TLBIError as exc:
                domain._record(self.memory.actor, 'tlbi-fault', pc, None, 0, reason=str(exc))
                raise
            for e in selected:
                e['valid'] = False
            request['status'] = ('completed' if request['old_accesses_complete'] else
                                 'issued-pending-old-accesses')
            self.requests.append(request)
            domain._record(self.memory.actor, 'tlbi-issued', pc, va, 16384,
                           request_id=request['id'], operand=value, invalidated=list(request['invalidated']),
                           scope='inner-shareable', status=request['status'])
            if request['old_accesses_complete']:
                domain._record(self.memory.actor, 'tlbi-completed', pc, va, 16384,
                               request_id=request['id'], source='explicit old-XS0 access state')
            return request

    def observe_completions(self):
        """Observe caller-updated access state; never manufacture access completion."""
        domain = self.memory.domain
        require(domain is not None, 'NEED_ORDER_DOMAIN TLBI')
        with domain.serial_section():
            self._validate()
            accesses = {a['id']: a for a in self.accesses}
            require(all(i in accesses for r in self.requests for i in r['old_xs0_accesses']),
                    'NEED_ORIGINAL_TLBI_OLD_ACCESSES')
            require(all(accesses[i]['xs'] == 0 and accesses[i]['entry'] == entry
                        for r in self.requests for i, entry in r['old_access_bindings'].items()),
                    'NEED_ORIGINAL_TLBI_OLD_ACCESS_BINDINGS')
            for request in self.requests:
                if request['status'] != 'completed' and all(accesses[i]['complete']
                                                          for i in request['old_xs0_accesses']):
                    request['old_accesses_complete'] = True
                    request['status'] = 'completed'
                    domain._record(self.memory.actor, 'tlbi-completed', None, request['va'], 16384,
                                   request_id=request['id'], source='caller-updated old-XS0 access state')
