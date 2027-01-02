"""Target SPTM 21G101 kind19..22 owner callback 8b818..8b887.

Image row19: 5bb50 + 19*38 + 28 = 5bfA0 (hex offsets except kind19).
Its authenticated file fixup is 8010e83300087818: image base 27004000
plus 87818 gives 2708b818, key IA/0, diversity e833, addrDiv0.
Owner 8f9c0 passes x0=frame, w1=new kind, x2=request flags, x3=out pointer.
Only low-byte flag bits 2..7 are rejected by the original TST x2,#fc.
The invalid branch packs its actual diagnostic and requires local 94a64;
the adjacent function at 8b888 is outside this callback.
"""
B = 0xfffffff027000000
M = (1 << 64) - 1
ENTRY = B + 0x8b818
KIND = 19
SLOT = B + 0x5bb50 + KIND * 0x38 + 0x28
RAW_FIXUP = 0x8010e83300087818
WORDS = (
    0xd503237f, 0xd10143ff, 0xa9047bfd, 0x910103fd,
    0xf27e145f, 0x540000a1, 0x39001002, 0xa9447bfd,
    0x910143ff, 0xd65f0fff, 0x92401c48, 0x10c1fc49,
    0xd503201f, 0xa902a3e9, 0x30c1f608, 0xd503201f,
    0x5280222a, 0xa901ffe8, 0x30c1f268, 0xd503201f,
    0x30c0ff69, 0xd503201f, 0x10c1e101, 0xd503201f,
    0xa900abe8, 0xf90003e9, 0x52800020, 0x94002478,
)

def run(r):
    """Execute local branches with the owner's same complete mutable state."""
    x, s = r.x, r.s
    r.need_arch('pac', 0x8b818, s, 'PACIBSP')
    s['sp'] = (s['sp'] - 0x50) & M
    r.write(0x8b820, s['sp'] + 0x40, x[29])
    r.write(0x8b820, s['sp'] + 0x48, x[30])
    x[29] = (s['sp'] + 0x40) & M
    value = x[2] & 0xfc
    s['nzcv'] = 4 if value == 0 else 0  # Logical TST clears C/V; bit63 is zero.
    if value == 0:
        r.write(0x8b830, x[0] + 4, x[2], 1)
        x[29], x[30] = r.restore(0x8b834, s['sp'] + 0x40)
        s['sp'] = (s['sp'] + 0x50) & M
        r.need_arch('pac', 0x8b83c, s, 'RETAB')
        s['pc'] = x[30]
        return
    x[8] = x[2] & 0xff
    x[9] = B + 0xf7cc
    r.write(0x8b84c, s['sp'] + 0x28, x[9])
    r.write(0x8b84c, s['sp'] + 0x30, x[8])
    x[8] = B + 0xf711
    x[10] = 0x111
    r.write(0x8b85c, s['sp'] + 0x18, x[8])
    r.write(0x8b85c, s['sp'] + 0x20, 0)
    x[8] = B + 0xf6ad
    x[9] = B + 0xd855
    x[1] = B + 0xf490
    r.write(0x8b878, s['sp'] + 8, x[8])
    r.write(0x8b878, s['sp'] + 16, x[10])
    r.write(0x8b87c, s['sp'], x[9])
    x[0] = 1
    r.invoke(0x8b884, B + 0x94a64, 0x8b888)
    r.stop(0x8b888, 'nonreturning callback diagnostic returned; adjacent function outside scope')
