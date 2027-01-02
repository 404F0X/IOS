"""Original-word spans for the last ordinary VFS/UBC pager reference.

All persistent state comes from the caller's Bus. END is the real bzero
callee entry; its pending call carries the UBC pointer and zone element size.
The caller supplies the existing CPU contract to continue the stock free.
"""

B = 0xfffffe0000000000
SPANS = [
    (0x80aacfc, 0x80aad90),
    (0x81a87c8, 0x81a8904),
    (0x802ca00, 0x802cba0),
    (0x8197f54, 0x819809c),
    (0x84aeed8, 0x84af130),
]
END = B+0x7fc0c00
