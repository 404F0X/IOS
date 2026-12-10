"""Finite target startup executor on the existing full Frame/ordered Bus.

Only startup_words' original functions are admitted. Unimplemented instructions
stop at their original PC with the complete already executed state preserved.
"""
import re
if __package__:
    from . import event5, adapter
    from .startup_words import WORDS
    from .owner_pac import OwnerPACArch, OwnerPACError, authenticate48
else:
    import event5, adapter
    from startup_words import WORDS
    from owner_pac import OwnerPACArch, OwnerPACError, authenticate48
B, M = event5.B, event5.M


class StartupArch(event5.Event5Arch):
    """Explicit serial startup context, with real PAC and maintenance windows.

    A maintenance window retains the admitted immutable instruction stream while
    stores/TLBI are in progress; ISB publishes the completed new fetch epoch.
    Scope inventory is explicit and covers only this synchronous finite backend.
    """
    def __init__(self, *args, finite, pipeline_arch, scope_inventory=None, first_avail_range=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.finite, self.pipeline_arch, self.scope_inventory = finite, pipeline_arch, scope_inventory
        self.local_signers = {}; self.local_epoch = None; self.token = None
        self.window = False; self.last_dsb = 0; self.completed_requests = []
        self.first_avail_range=first_avail_range
        self.pending_rmw=[]
        self.code_words=WORDS

    def admit_75cc8_entry(self, pc):
        bound=self.first_avail_range;value=self.state['x'][0]
        if (not isinstance(bound,tuple) or len(bound)!=2 or type(value) is not int or
            any(type(v) is not int or not 0<=v<=M for v in bound) or
            not bound[0]<=value<=bound[1] or value%16384):
            self._stop(pc,'NEED_EXPLICIT_PHYSICAL_FIRST_AVAIL_PARAMETER')

    def begin(self, pc, token):
        self.provider.admit_compiled_fetch(pc, token, self.state)
        self.local_epoch = token['epoch']; self.token = token

    def admit_compiled_fetch(self, pc, token, state):
        if self.local_epoch is None:
            return self.provider.admit_compiled_fetch(pc, token, state)
        self._bound(pc)
        a = self.pipeline_arch
        if (state is not self.state or token is not self.token or token != dict(epoch=self.local_epoch,
            code_image=a.inventory['code_image'], compiled_dispatch=a.inventory['compiled_dispatch']) or
            a.inventory != a.published_inventory or a.nxs.tlbi.context != a.inventory['translation_context'] or
            a.pipeline['epoch'] != self.local_epoch):
            self._stop(pc, 'NEED_CURRENT_STARTUP_FETCH_CONTEXT')
        self.finite._validate()
        if not self.window and any(r['status'] != 'completed' for r in self.finite.requests):
            self._stop(pc, 'NEED_STARTUP_MAINTENANCE_WINDOW')
        self.memory.domain._record(self.memory.actor, 'compiled-fetch-admitted', pc, None, 0,
            epoch=self.local_epoch, code_image=token['code_image'], compiled_dispatch=token['compiled_dispatch'])

    def set_sp(self, pc, value):
        if pc - B not in self.code_words:
            return super().set_sp(pc, value)
        if type(value) is not int or not 0 <= value <= M or value % 16:
            self._stop(pc, 'NEED_ALIGNED_STARTUP_SP')
        self._bound(pc)
        with self.memory.domain.serial_section():
            k, bank, _ = self.caller._stack(pc); old = self.state['sp']
            k['sp_banks'][bank] = self.state['sp'] = value
            self.memory.domain._record(self.memory.actor, 'startup-live-sp-write', pc, None, 8,
                before=old, after=value, bank=bank)

    def pac(self, pc, state, operation):
        if pc - B not in self.code_words or self.code_words[pc - B][1] != 'pacibsp':
            return super().pac(pc, state, operation)
        self._bound(pc)
        if self.key_b != self.caller.config or operation != 'PACIBSP':
            self._stop(pc, 'NEED_SAME_STARTUP_APIB_CONTEXT')
        signer = OwnerPACArch(self.provider, self.memory, self.state, config=self.key_b)
        signer.SIGN_PC = pc; signer.SITES = {pc: self.code_words[pc - B][0]}
        signer.pac(pc, state, operation)
        self.local_signers.setdefault(pc, []).append(signer)

    def authenticate_return(self, pc, entry, *, combined):
        signers = self.local_signers.get(B + entry, [])
        if not signers: self._stop(pc, 'NEED_STARTUP_FUNCTION_PAC_CONTEXT')
        signer = signers[-1]; config = signer._context(pc)
        if config != signer.active_context or config != self.caller.config:
            self._stop(pc, 'NEED_SAME_STARTUP_SIGN_AUTH_CONTEXT')
        result, ok = authenticate48(self.state['x'][30], self.state['sp'], config['key_lo'], config['key_hi'],
            algorithm=config['algorithm'], version=config['version'])
        if not ok: self._stop(pc, 'UNSUPPORTED_STARTUP_RETURN_AUTH_FAILURE')
        self.events.append(self.memory.domain._record(self.memory.actor, 'startup-pac-authenticated', pc,
            None, 8, entry=B + entry, target=result, modifier=self.state['sp'], combined=combined))
        signers.pop()
        if not combined: self.state['x'][30] = result
        return result

    def rmw_release(self, pc, address, value):
        self._bound(pc)
        if pc not in (B + 0x7633c, B + 0x75cf0) or address != B + 0xa53f8:
            self._stop(pc, 'UNSUPPORTED_STARTUP_LDSETL')
        if self.memory.completion_contract != 'synchronous-return':
            self._stop(pc, 'NEED_SYNCHRONOUS_STARTUP_RMW')
        with self.memory.domain.serial_section():
            if self.memory.pending or self.memory.unresolved:
                self._stop(pc, 'NEED_COMPLETED_STARTUP_RMW_MEMORY')
            # A software atomic in the explicitly shared serial schedule. All
            # accesses to this backing must use that same caller-selected lock.
            self.pending_rmw.append(dict(pc=pc,address=address,operand=value))
            try:
                old = int.from_bytes(self.memory.read(pc, address, 8), 'little')
                self.memory.write(pc, address, (old | value).to_bytes(8, 'little'))
            finally:self.pending_rmw.pop()
            self.events.append(self.memory.domain._record(self.memory.actor, 'startup-ldsetl-release',
                pc, address, 8, observed=old, operand=value, result=old | value,
                model='same-domain locked synchronous read-modify-write'))
            return old

    def standard_tlbi(self, pc, word):
        if (pc,word)!=(B+0x86ed4,0xd50883a9):self._stop(pc,'UNSUPPORTED_STARTUP_STANDARD_TLBI')
        finite=self.finite;value=self.state['x'][9]
        self._bound(pc)
        with self.memory.domain.serial_section():
            ids=finite._validate();asid=value>>48;ttl=(value>>44)&15
            if ttl or asid >= 1<<finite.context['asid_bits']:
                self._stop(pc,'UNSUPPORTED_STARTUP_TLBI_OPERAND')
            field=(value&((1<<44)-1))&~3
            va=(field<<12)&M
            if va&(1<<47):va|=M^((1<<48)-1)
            if ((va>>12)&((1<<44)-1))!=field:self._stop(pc,'UNSUPPORTED_STARTUP_TLBI_IA')
            matching=[e for e in finite.entries if finite._match(e,va,asid)]
            selected=[e for e in matching if e['valid']]
            if not selected:self._stop(pc,'NEED_NONEMPTY_STARTUP_TLBI_INVALIDATION')
            old=[a for a in finite.accesses if finite._match(ids[a['entry']],va,asid)]
            xs0=[a for a in old if a['xs']==0]
            request=dict(id=len(finite.requests)+1,pc=pc,word=word,operand=value,asid=asid,ttl=ttl,
                va=va,granule=16384,invalidated=[e['id'] for e in selected],
                old_xs0_accesses=[a['id'] for a in xs0],old_access_bindings={a['id']:a['entry'] for a in xs0},
                old_all_accesses=[a['id'] for a in old],old_accesses_complete=all(a['complete'] for a in old),
                xs1_policy='standard-all-XS',following_dsb='separate startup barrier')
            request['status']='completed' if request['old_accesses_complete'] else 'issued-pending-old-accesses'
            for entry in selected:entry['valid']=False
            finite.requests.append(request)
            self.memory.domain._record(self.memory.actor,'tlbi-issued',pc,va,16384,word=word,
                request_id=request['id'],operand=value,invalidated=request['invalidated'],scope='inner-shareable',
                status=request['status'],xs_scope='all')
            return request

    def barrier_at(self, pc, name):
        inventory = self.scope_inventory
        if inventory != dict(complete=True, ordinary_accesses='same-CompletionMemory-synchronous-return',
                             tlbi_requests='same-finite-provider-complete', other_async_operations=[]):
            self._stop(pc, 'NEED_COMPLETE_STARTUP_SCOPE_INVENTORY')
        with self.memory.domain.serial_section():
            if self.memory.completion_contract != 'synchronous-return' or self.memory.unresolved or self.pending_rmw or any(
                p['method'] in ('write', 'atomic') for p in self.memory.pending):
                self._stop(pc, 'NEED_STARTUP_MEMORY_COMPLETION')
            if (pc, name) == (B + 0x87824, 'dsb ishst'):
                self.window = True
            elif (pc, name) == (B + 0x87840, 'dsb ish'):
                accesses = {a['id']: a for a in self.finite.accesses}
                # Full DSB includes both XS classes; unlike earlier NXS it may
                # not discard explicitly outstanding old XS1 accesses.
                for request in self.finite.requests:
                    # Standard TLBI includes accesses on initially invalid
                    # entries whose originating request is outside this history.
                    old_accesses = request.get('old_all_accesses', request['old_xs0_accesses'])
                    if any(not accesses[i]['complete'] for i in old_accesses):
                        self._stop(pc, 'NEED_STARTUP_OLD_ACCESS_COMPLETION')
                    if any(not a['complete'] for a in self.finite.accesses if a['entry'] in request['invalidated']):
                        self._stop(pc, 'NEED_STARTUP_OLD_ACCESS_COMPLETION')
                for request in self.finite.requests:
                    request['status'] = 'completed';request['old_accesses_complete']=True
                self.completed_requests = [r['id'] for r in self.finite.requests]
            elif (pc, name) == (B + 0x87844, 'isb'):
                if not self.window or self.completed_requests != [r['id'] for r in self.finite.requests] or not self.last_dsb:
                    self._stop(pc, 'NEED_STARTUP_DSB_BEFORE_ISB')
                self.local_epoch += 1; self.token['epoch'] = self.local_epoch
                self.pipeline_arch.pipeline['epoch'] = self.local_epoch
                self.pipeline_arch.pipeline['prefetched'].clear()
                self.window = False
                self.memory.domain._record(self.memory.actor, 'startup-context-synchronized', pc, None, 0,
                    epoch=self.local_epoch, dsb_sequence=self.last_dsb, request_ids=self.completed_requests,
                    immutable_code=self.token['code_image'])
                return
            else: self._stop(pc, 'UNSUPPORTED_STARTUP_BARRIER_SCOPE')
            event = self.memory.domain._record(self.memory.actor, 'startup-completed-barrier', pc, None, 0,
                operation=name, request_ids=list(self.completed_requests))
            if pc == B + 0x87840: self.last_dsb = event['sequence']

    def run_75cec(self, route, token):
        return execute(route, token, 0x75cec)


def execute(r, token, entry, *, return_pc=None, limit=20000):
    """Execute actual bounded local function words, preserving every live reg."""
    s, x, arch = r.s, r.x, r.a
    pc = entry
    words=arch.code_words
    functions = getattr(arch, 'function_entries', (0x76300, 0x884c8, 0x87b68, 0x877a8, 0x87100, 0x6be10, 0x86c4c, 0x8c08c, 0x8b044, 0x75cc8))
    def val(t):
        t = t.strip()
        if t.startswith('#'): return int(t[1:], 0) & M
        if t in ('xzr', 'wzr'): return 0
        if t == 'sp': return s['sp']
        if t == 'fp': return x[29]
        if t == 'lr': return x[30]
        if re.fullmatch('[xw][0-9]+', t): return x[int(t[1:])] & (0xffffffff if t[0] == 'w' else M)
        raise ValueError('unsupported operand ' + t)
    def put(t, v):
        if t in ('xzr', 'wzr'): return
        if t == 'sp': arch.set_sp(B + pc, v & M)
        else: x[29 if t == 'fp' else 30 if t == 'lr' else int(t[1:])] = v & (0xffffffff if t[0] == 'w' else M)
    def cond(c):
        n,z,carry,v = (bool(s['nzcv'] & b) for b in (8,4,2,1))
        return dict(eq=z, ne=not z, hs=carry, cs=carry, lo=not carry, cc=not carry,
            hi=carry and not z, ls=not carry or z, ge=n==v, lt=n!=v,
            gt=not z and n==v, le=z or n!=v, mi=n, pl=not n, al=True)[c]
    def operand(args, index):
        v = val(args[index])
        if len(args) > index + 1:
            mode, _, amount = args[index+1].partition(' '); amount = int(amount.lstrip('#'), 0) if amount else 0
            if mode == 'lsl': v <<= amount
            elif mode == 'lsr': v >>= amount
            elif mode == 'uxtw': v = (v & 0xffffffff) << amount
            elif mode == 'uxtb': v = (v & 255) << amount
            else: raise ValueError('unsupported extend ' + mode)
        return v & M
    def address(t):
        inner = t.strip('!')[1:-1].split(', ')
        result = val(inner[0])
        if len(inner) > 1: result += operand(inner, 1)
        return result & M, inner[0]
    for _ in range(limit):
        s['pc'] = B + pc
        if return_pc is not None and s['pc'] == return_pc: return dict(status='RETURNED', pc=s['pc'])
        if pc in (0x94a44, 0x94a84): return event5._diagnostic(r, token, pc)
        if pc not in words: r.stop(pc, 'NEED_STARTUP_LOCAL_BODY_' + format(pc, 'X'))
        word, text = words[pc]
        arch.admit_compiled_fetch(B + pc, token, s)
        if r.m.read(B + pc, B + pc, 4) != word.to_bytes(4, 'little'): r.stop(pc, 'NEED_TARGET_STARTUP_WORD')
        parts = text.split(' ', 1); op = parts[0]
        args = re.split(r', (?![^\[]*\])', parts[1]) if len(parts) > 1 else []
        nxt = pc + 4
        try:
            if op in ('nop', 'bti'): pass
            elif op == 'pacibsp': arch.pac(B + pc, s, 'PACIBSP')
            elif op in ('retab', 'autibsp'):
                owner = max(f for f in functions if f <= pc)
                target = arch.authenticate_return(B + pc, owner, combined=op == 'retab')
                if op == 'retab': nxt = target - B
            elif op in ('b', 'bl'):
                if op == 'bl': x[30] = B + pc + 4
                nxt = val(args[0]) - B
            elif op == 'br': nxt = val(args[0]) - B
            elif op == 'blr':
                target=val(args[0]);x[30]=B+pc+4;nxt=target-B
            elif op == 'ret': nxt = val(args[0] if args else 'lr') - B
            elif op == 'blraaz':
                target=arch.authenticated_callback(B+pc,word,val(args[0]),s)
                x[30]=B+pc+4;nxt=target-B
            elif op == 'blraa':
                target=arch.authenticated_call(B+pc,word,val(args[0]),val(args[1]),s)
                x[30]=B+pc+4;nxt=target-B
            elif op == 'pacia':
                put(args[0],arch.sign_code_pointer(B+pc,word,val(args[0]),val(args[1]),s))
            elif op == 'paciza':
                put(args[0],arch.sign_zero_code_pointer(B+pc,word,val(args[0]),s))
            elif op == 'xpaci':
                put(args[0],arch.strip_code_pointer(B+pc,word,val(args[0]),s))
            elif op == 'pacia1716':
                x[17]=arch.sign_code_pointer(B+pc,word,x[17],x[16],s)
            elif op == 'braa':
                nxt=arch.authenticate_action(B+pc,val(args[0]),val(args[1]),s)-B
            elif op.startswith('b.'):
                if cond(op[2:]): nxt = val(args[0]) - B
            elif op in ('cbz', 'cbnz'):
                if (val(args[0]) == 0) == (op == 'cbz'): nxt = val(args[1]) - B
            elif op in ('tbz', 'tbnz'):
                if bool(val(args[0]) & (1 << val(args[1]))) == (op == 'tbnz'): nxt = val(args[2]) - B
            elif op in ('mov', 'adr', 'adrp'): put(args[0], val(args[1]))
            elif op == 'movi' and args[0].endswith('.2d'):
                value=val(args[1]);s['q'][int(args[0][1:].split('.')[0])]=value.to_bytes(8,'little')*2
            elif op == 'movk':
                shift = int(args[2].split('#')[1], 0) if len(args) > 2 else 0
                put(args[0], (val(args[0]) & ~(65535 << shift)) | (val(args[1]) << shift))
            elif op in ('cmeq','cmhi') or (op in ('and','orr','eor') and args[0].startswith('v')):
                dst=int(args[0][1:].split('.')[0]);a=s['q'][int(args[1][1:].split('.')[0])]
                b=s['q'][int(args[2][1:].split('.')[0])]
                f={'cmeq':lambda x,y:255 if x==y else 0,'cmhi':lambda x,y:255 if x>y else 0,
                   'and':lambda x,y:x&y,'orr':lambda x,y:x|y,'eor':lambda x,y:x^y}[op]
                s['q'][dst]=bytes(f(x,y) for x,y in zip(a,b))
            elif op=='uminv':
                dst=int(args[0][1:]);src=int(args[1][1:].split('.')[0]);s['q'][dst]=bytes([min(s['q'][src])])+bytes(15)
            elif op=='fmov' and args[1].startswith('s'):
                put(args[0],int.from_bytes(s['q'][int(args[1][1:])][:4],'little'))
            elif op in ('cmp', 'cmn', 'ccmp'):
                bits = 32 if args[0].startswith('w') else 64
                if op == 'ccmp' and not cond(args[-1]): s['nzcv'] = val(args[2])
                elif op == 'cmn':
                    a,b = val(args[0]), operand(args, 1); v=(a+b)&((1<<bits)-1)
                    s['nzcv']=(8 if v>>(bits-1) else 0)|(4 if not v else 0)|(2 if a+b >= 1<<bits else 0)|(1 if (~(a^b)&(a^v))>>(bits-1)&1 else 0)
                else: r.cmp(val(args[0]), val(args[1]) if op=='ccmp' else operand(args,1), bits)
            elif op in ('tst', 'ands'):
                a,b = (val(args[0]), operand(args,1)) if op=='tst' else (val(args[1]),operand(args,2))
                bits=32 if args[0].startswith('w') else 64; v=(a&b)&((1<<bits)-1)
                s['nzcv']=(8 if v>>(bits-1) else 0)|(4 if not v else 0)
                if op == 'ands': put(args[0],v)
            elif op in ('add','sub','subs','adds','and','orr','eor','bic'):
                a,b=val(args[1]),operand(args,2); bits=32 if args[0].startswith('w') else 64
                v={'add':lambda:a+b,'adds':lambda:a+b,'sub':lambda:a-b,'subs':lambda:a-b,
                   'and':lambda:a&b,'orr':lambda:a|b,'eor':lambda:a^b,'bic':lambda:a&~b}[op]()
                if op=='subs':r.cmp(a,b,bits)
                elif op=='adds':
                    out=v&((1<<bits)-1);s['nzcv']=(8 if out>>(bits-1) else 0)|(4 if not out else 0)|(2 if v>=1<<bits else 0)|(1 if (~(a^b)&(a^out))>>(bits-1)&1 else 0)
                put(args[0],v)
            elif op in ('mvn','neg'): put(args[0],~val(args[1]) if op=='mvn' else -val(args[1]))
            elif op in ('lsl','lsr','ubfx','ubfiz'):
                v, amount=val(args[1]),val(args[2]) & (31 if args[0][0]=='w' else 63)
                if op=='ubfx': v=(v>>amount)&((1<<val(args[3]))-1)
                elif op=='ubfiz':v=(v&((1<<val(args[3]))-1))<<amount
                else:v=v<<amount if op=='lsl' else v>>amount
                put(args[0],v)
            elif op == 'bfi':
                shift,width=val(args[2]),val(args[3]);mask=((1<<width)-1)<<shift
                put(args[0],(val(args[0])&~mask)|((val(args[1])<<shift)&mask))
            elif op in ('umaddl','smaddl','madd','umull'):
                a,b=val(args[1]),val(args[2])
                if op=='smaddl':
                    a=(a&0x7fffffff)-(a&0x80000000);b=(b&0x7fffffff)-(b&0x80000000)
                put(args[0],a*b+(val(args[3]) if len(args)>3 else 0))
            elif op in ('mul','udiv'):
                a,b=val(args[1]),val(args[2])
                put(args[0],a*b if op=='mul' else a//b if b else 0)
            elif op == 'csel':put(args[0],val(args[1] if cond(args[3]) else args[2]))
            elif op == 'csinv':put(args[0],val(args[1]) if cond(args[3]) else ~val(args[2]))
            elif op == 'cset':put(args[0],int(cond(args[1])))
            elif op == 'csetm':put(args[0],M if cond(args[1]) else 0)
            elif op == 'cinc':put(args[0],val(args[1])+int(cond(args[2])))
            elif op == 'stlurb':
                handler=getattr(arch,'release_store_byte',None)
                if not callable(handler):r.stop(pc,'NEED_STARTUP_RELEASE_BYTE_PROVIDER')
                handler(B+pc,word,address(args[1])[0],val(args[0])&255)
            elif op.startswith(('ldr','ldur','str','stur')) or op in ('ldp','stp','ldnp','stnp'):
                # Non-temporal pairs have the same functional RAM effects;
                # cache allocation/timing is outside this synchronous backend.
                load=op.startswith(('ldr','ldur','ldp','ldnp')); pair=op in ('ldp','stp','ldnp','stnp'); index=2 if pair else 1
                width=16 if args[0][0]=='q' else 4 if args[0][0]=='w' else 8
                if op.endswith('b'):width=1
                if op.endswith('h'):width=2
                if op=='ldrsw':width=4
                if args[index].startswith('['):addr,base=address(args[index])
                else:addr,base=val(args[index]),None
                deferred_writeback=load and pair and args[index].endswith('!')
                if args[index].endswith('!') and not deferred_writeback:put(base,addr)
                loaded=[]
                for i in range(2 if pair else 1):
                    reg=args[i];loc=addr+i*width
                    if load:
                        v=r.read(pc,loc,width)
                        if op=='ldrsw' and v & (1<<31):v|=M^0xffffffff
                        loaded.append((reg,v))
                    else:
                        v=(int.from_bytes(s['q'][int(reg[1:])][:width],'little')
                           if reg[0] in ('q','d') else val(reg))
                        r.write(pc,loc,v,width)
                # LDP/LDNP commit destination registers only after both memory
                # reads complete. A second-beat fault retains their old values.
                for reg,v in loaded:
                    if reg[0]=='q':s['q'][int(reg[1:])]=v.to_bytes(16,'little')
                    elif reg[0]=='d':s['q'][int(reg[1:])]=v.to_bytes(8,'little')+bytes(8)
                    else:put(reg,v)
                if deferred_writeback:put(base,addr)
                if len(args)>index+1:put(base,val(base)+val(args[index+1]))
            elif op=='ldapr':put(args[0],r.acquire_read(B+pc,address(args[1])[0],4 if args[0][0]=='w' else 8))
            elif op=='ldsetl':put(args[1],arch.rmw_release(B+pc,address(args[2])[0],val(args[0])))
            elif op=='ldseth':put(args[1],arch.atomic_set_half(B+pc,word,address(args[2])[0],val(args[0])))
            elif op=='ldaddh':put(args[1],arch.atomic_add_half(B+pc,word,address(args[2])[0],val(args[0])))
            elif op=='mrs':
                handler=getattr(arch,'target_mrs',None)
                if callable(handler):
                    put(args[0],handler(B+pc,word,args[1]));pc=nxt;continue
                if args[1] not in ('s3_6_c15_c8_0','s3_6_c15_c11_1','tpidr_el2'):
                    r.stop(pc,'NEED_STARTUP_ARCH_REGISTER_'+args[1])
                # Same explicit current-world CPU inputs already admitted at entry.
                c=arch._bound(B+pc);k=arch.cpu_context
                if (not isinstance(k,dict) or set(k)!={'complete','world_bank','mode','tpidr_el2'} or
                    k['complete'] is not True or k['world_bank']!=c['bank'] or
                    type(k['mode']) is not int or not 0<=k['mode']<=M):
                    r.stop(pc,'NEED_EXPLICIT_STARTUP_CPU_REGISTER_CONTEXT')
                value=k['mode'] if args[1]=='s3_6_c15_c8_0' else c['cpu_data_pointer'] if args[1]=='s3_6_c15_c11_1' else k['tpidr_el2']
                if type(value) is not int or not 0<=value<=M:r.stop(pc,'NEED_EXPLICIT_STARTUP_REGISTER_VALUE')
                put(args[0],value)
            elif op=='msr':
                handler=getattr(arch,'target_msr',None)
                if not callable(handler):r.stop(pc,'NEED_STARTUP_ARCH_WRITE_'+args[0])
                handler(B+pc,word,args[0],val(args[1]))
            elif op in ('dsb','isb','dmb'):arch.barrier_at(B+pc,text)
            elif op=='tlbi':arch.standard_tlbi(B+pc,word)
            elif op=='sys':
                # The actual frozen decoder carries the exact standard TLBI fields.
                operation=adapter.system_instruction(word,s);arch.system_instruction(B+pc,operation,s)
            elif op=='eret':
                target=arch.exception_return(B+pc,word,s)
                if type(target) is not int or not 0<=target<=M or target&3:
                    r.stop(pc,'NEED_EXPLICIT_ERET_TARGET_PC')
                nxt=target-B
            elif op=='wfe':
                handler=getattr(arch,'wait_for_event',None)
                if not callable(handler):r.stop(pc,'NEED_EXPLICIT_WFE_ARCHITECTURE_CONTEXT')
                handler(B+pc,word,s)
            else:r.stop(pc,'NEED_STARTUP_INSTRUCTION_'+op)
        except ValueError as exc:r.stop(pc,str(exc))
        pc=nxt
    r.stop(pc,'STARTUP_FINITE_STEP_LIMIT')
