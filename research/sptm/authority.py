"""Metadata acquire provenance and the callback's one-layer diagnostic service.

869fc is LDAPR X8,[X8] (f8bfc108), an 8-byte RCpc-acquire memory read.
869f4 supplies the address a53f8. R178 calls memory.acquire_read(pc,address,8);
ordinary readable bytes do not supply ordering authority. No value or ordering
implementation is supplied here. The relevant flag8 publication is 89098's
MOV W8,#100 followed by 8909c LDSETL X8,X8,[X21], with X21 from 8902c ADR.
That producer is already lifted in the external R41a2; neither its existence
nor the static image establishes the current shared value or observed ordering.
"""
from collections import namedtuple
B = 0xfffffff027000000
MemoryRead = namedtuple('MemoryRead', 'pc word address width destination ordering interface')
METADATA_ACQUIRE = MemoryRead(B + 0x869fc, 0xf8bfc108, B + 0xa53f8, 8,
                             'x8', 'RCpc acquire (LDAPR)', 'memory.acquire_read(pc,address,width)')
FLAG8_PRODUCER = dict(address_pc=B + 0x8902c, mask_pc=B + 0x89098,
                      publication_pc=B + 0x8909c, operation='LDSETL X8,X8,[X21]',
                      mask=0x100, address=B + 0xa53f8, order='release')
ENTRY = B + 0x94a64
WORDS = (0xd503237f, 0xd10083ff, 0xa9017bfd, 0x910043fd,
         0x910043a8, 0xf90007e8, 0x910043a2, 0x97ffffb2)

def diagnostic_94a64(r):
    """All eight target words, preserving x0 code/x1 format and producing x2 va_list.

    94948 remains a required local service, not an opaque hardware operation.
    This nonreturning wrapper has no normal return or epilogue.
    """
    x, s = r.x, r.s
    r.prologue(0x94a64, 0x20, [(0x10, 29, 30)])
    x[8] = (x[29] + 0x10) & ((1 << 64) - 1)
    r.write(0x94a78, s['sp'] + 8, x[8])
    x[2] = (x[29] + 0x10) & ((1 << 64) - 1)
    r.invoke(0x94a80, B + 0x94948, 0x94a84)
    r.stop(0x94a84, 'nonreturning diagnostic returned; adjacent wrapper outside service')
