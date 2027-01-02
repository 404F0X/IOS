"""8f9e8 owner successor, same local body as frozen R175 owner.py.

Compiled-block/dependency fetch admission consumes the ISB token. Existing
local callees retain their own complete-state implementations and architecture
requirements. No metadata/callback prefix is replayed.
"""
B = 0xfffffff027000000
M = (1 << 64) - 1


def run(r, token):
    x, s = r.x, r.s
    def fetch(pc): r.a.admit_compiled_fetch(B + pc, token, s)
    def read(pc, address, width=8):
        fetch(pc); return r.read(pc, address, width)
    def write(pc, address, value, width=8):
        fetch(pc); return r.write(pc, address, value, width)
    def acquire(pc, address):
        fetch(pc); return r.acquire_read(B + pc, address, 8)
    def call(pc, target, cont, modifier=None):
        fetch(pc)
        if modifier is not None: r.a.authenticate_call(B + pc, target, modifier, s)
        r.a.admit_compiled_fetch(target, token, s)
        r.invoke(pc, target, cont)
    def fail(pc):
        fetch(pc); r.base_owner_diagnostic(pc)
        r.stop(pc, 'nonreturning diagnostic unexpectedly returned')
    def atomic(pc, op, address, width, expected, desired, order):
        fetch(pc)
        if not callable(getattr(r.m, 'atomic', None)): r.stop(pc, 'NEED_ATOMIC_AUTHORITY: ' + op)
        return r.m.atomic(B + pc, op, address, width, expected, desired, order)
    fetch(0x8f9e8)
    x[23] = B + 0x59000; x[8] = read(0x8f9ec, x[23] + 0x330); x[22] = B + 0xa53f8
    if x[8]:
        x[8] = acquire(0x8f9fc, x[22])
        if not x[8] & (1 << 11): fail(0x8fd3c)
        x[8] = read(0x8fa08, B + 0x59358, 4); x[9] = 0x28; x[10] = B + 0x59360; x[8] = (x[8] * x[9] + x[10]) & M
        x[8] = read(0x8fa1c, x[8] + 8); x[0] = x[21] & 255; x[1] = x[20]; x[17] = 0xf6bd
        call(0x8fa2c, x[8], 0x8fa30, x[17]); r.cmp(x[0] & 0xffffffff, 4)
        if (x[0] & 0xffffffff) >= 4: fail(0x8fd58)
        x[9] = B + 0x59340; x[8] = read(0x8fa40, x[9]); r.cmp(x[8], x[20])
        if x[8] > x[20]: fail(0x8fd70)
        x[9] = read(0x8fa4c, x[9] + 8); r.cmp(x[9], x[20])
        if x[9] < x[20]: fail(0x8fd70)
        x[9] = (x[20] - x[8]) & M; x[8] = x[9] >> 16; x[9] = (x[9] >> 13) & 6
        x[10] = read(0x8fa68, x[23] + 0x330); x[10] = read(0x8fa6c, x[10] + x[8], 1)
        x[11] = (~(3 << (x[9] & 31))) & 0xffffffff; x[12] = ((x[0] & 0xffffffff) << (x[9] & 31)) & 0xffffffff
        changed = False
        while True:
            x[13] = ((x[10] & 255) >> (x[9] & 31)) & 3; r.cmp(x[13], x[0] & 0xffffffff)
            if x[13] == (x[0] & 0xffffffff): break
            x[13] = ((x[10] & x[11]) | x[12]) & 0xffffffff
            x[14] = read(0x8fa9c, x[23] + 0x330) + x[8]; x[15] = x[10]
            x[15] = atomic(0x8faa8, 'CASB', x[14], 1, x[15], x[13], 'relaxed')
            r.cmp(x[15], x[10] & 255); same = x[15] == (x[10] & 255); x[10] = x[15]
            if same: changed = True; break
        if changed:
            x[8] = read(0x8fab8, x[23] + 0x330)
            if not x[8]: fail(0x8fe00)
            fetch(0x8fac0); r.need_arch('barrier', 0x8fac0, 'DSB_OSHNXS', s)
            if x[20]: x[8] = (x[20] >> 12) & 0xfffffffffc; fetch(0x8fad0); r.need_arch('opaque', 0x8fad0, 0x00201328, s)
            else: fetch(0x8fb48); r.need_arch('opaque', 0x8fb48, 0x00201401, s)
            fetch(0x8fb4c); r.need_arch('barrier', 0x8fb4c, 'DSB_OSHNXS', s)
    x[8] = 0xfe0704; x[8] >>= x[24] & 63
    if x[8] & 1:
        x[8] = acquire(0x8fb60, x[22])
        if x[8] & (1 << 8):
            x[8] = read(0x8fb6c, B + 0xa5a58, 4); x[9] = B + 0xa5a68; found = False
            while x[8]:
                x[10] = read(0x8fb8c, x[9] - 8); r.cmp(x[10], x[20])
                if x[10] <= x[20]:
                    x[11] = read(0x8fb98, x[9] + 8, 4); x[11] = (x[10] + (x[11] << 14)) & M; r.cmp(x[11], x[20])
                    if x[11] > x[20]:
                        x[8] = read(0x8fba8, x[9]); x[9] = (x[20] - x[10]) & M; x[0] = (x[9] + x[8]) & M; found = True; break
                x[9] += 24; x[8] = (x[8] - 1) & M; r.cmp(x[8], 0)
            if not found: x[0] = x[20]; call(0x8fbbc, B + 0x8d558, 0x8fbc0)
        else:
            x[8] = read(0x8fe18, x[25] + 0xb40); x[9] = read(0x8fe20, B + 0x59220)
            x[8] = (x[20] - x[8]) & M; x[0] = (x[8] + x[9]) & M
        x[1] = 0x4000; x[2] = M; call(0x8fbc8, B + 0x6dcbc, 0x8fbcc)
    write(0x8fbcc, x[19] + 2, x[21], 1)
    release_and_return(r, token)


def release_and_return(r, token):
    """Resume at the actual release and epilogue without replaying owner work."""
    x, s = r.x, r.s
    def fetch(pc): r.a.admit_compiled_fetch(B + pc, token, s)
    fetch(0x8fbd0)
    if not callable(getattr(r.m, 'release_store', None)):
        r.stop(0x8fbd0, 'NEED_RELEASE_STORE_AUTHORITY: STLRH')
    r.release_store(0x8fbd0, x[19], 2, 0)
    for pc, off, i, j in ((0x8fbd4, 0xb0, 29, 30), (0x8fbd8, 0xa0, 20, 19),
                          (0x8fbdc, 0x90, 22, 21), (0x8fbe0, 0x80, 24, 23), (0x8fbe4, 0x70, 26, 25)):
        fetch(pc); x[i], x[j] = r.restore(pc, s['sp'] + off)
    fetch(0x8fbe8); s['sp'] += 0xc0
    fetch(0x8fbec); target = r.need_arch('pac', 0x8fbec, s, 'RETAB')
    s['pc'] = x[30] if target is None else target
