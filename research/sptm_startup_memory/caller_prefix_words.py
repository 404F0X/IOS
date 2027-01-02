"""Complete actual I/O-overlap diagnostic block in89ed8."""
WORDS={
    0x8acbc:(0x10c0cda9,'adr x9, #0xfffffff02700c670'),
    0x8acc0:(0xd503201f,'nop'),
    0x8acc4:(0xa9013bed,'stp x13, x14, [sp, #0x10]'),
    0x8acc8:(0xa90023e9,'stp x9, x8, [sp]'),
    0x8accc:(0x50c0d080,'adr x0, #0xfffffff02700c6de'),
    0x8acd0:(0xd503201f,'nop'),
    0x8acd4:(0x9400276c,'bl #0xfffffff027094a84'),
}
