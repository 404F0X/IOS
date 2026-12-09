0xfffffe000814f6a8: mov x21, x1
0xfffffe000814f6ac: mov x20, x0

0xfffffe000814f730: adrp x8, #0xfffffe000ab4c000
0xfffffe000814f734: add x8, x8, #0x632
0xfffffe000814f738: strh wzr, [x8]
0xfffffe000814f73c: stur xzr, [x8, #0xc6]
0xfffffe000814f740: stur wzr, [x8, #0x42]
0xfffffe000814f744: movi v0.2d, #0000000000000000
0xfffffe000814f748: stur q0, [x8, #0x46]
0xfffffe000814f74c: add x9, x8, #0x106
0xfffffe000814f750: mov x10, #-1
0xfffffe000814f754: str x10, [x9]
0xfffffe000814f758: add x9, x8, #0x156
0xfffffe000814f75c: adrp x21, #0xfffffe000ab28000
0xfffffe000814f760: add x21, x21, #0
0xfffffe000814f764: str x21, [x9]
0xfffffe000814f768: add x9, x8, #0x15e
0xfffffe000814f76c: str xzr, [x9]
0xfffffe000814f770: stur xzr, [x8, #0x96]
0xfffffe000814f774: stur q0, [x8, #0x9e]
0xfffffe000814f778: stur wzr, [x8, #0xbe]
0xfffffe000814f77c: stur q0, [x8, #0xae]
0xfffffe000814f780: add x9, x8, #0x1b6
0xfffffe000814f784: str xzr, [x9]
0xfffffe000814f788: add x9, x8, #0x1c2
0xfffffe000814f78c: str wzr, [x9]
0xfffffe000814f790: add x9, x8, #0x1be
0xfffffe000814f794: str wzr, [x9]
0xfffffe000814f798: mov w9, #-0x80000000
0xfffffe000814f79c: stur w9, [x8, #0x3e]
0xfffffe000814f7a0: stur q0, [x8, #0x7e]
0xfffffe000814f7a4: stur xzr, [x8, #0x8e]
0xfffffe000814f7a8: stur q0, [x8, #0x6e]
0xfffffe000814f7ac: add x9, x8, #0x1d2
0xfffffe000814f7b0: mov w10, #0x5553
0xfffffe000814f7b4: movk w10, #0x5053, lsl #16
0xfffffe000814f7b8: str w10, [x9]
0xfffffe000814f7bc: add x9, x8, #0x1d6
0xfffffe000814f7c0: str q0, [x9]
0xfffffe000814f7c4: add x9, x8, #0x176
0xfffffe000814f7c8: str q0, [x9]
0xfffffe000814f7cc: add x9, x8, #0x186
0xfffffe000814f7d0: str q0, [x9]
0xfffffe000814f7d4: add x9, x8, #0x196
0xfffffe000814f7d8: stp q0, q0, [x9]
0xfffffe000814f7dc: add x9, x8, #0x2d6
0xfffffe000814f7e0: mov w10, #-1
0xfffffe000814f7e4: str w10, [x9]
0xfffffe000814f7e8: add x9, x8, #0x2e6
0xfffffe000814f7ec: str xzr, [x9]
0xfffffe000814f7f0: add x9, x8, #0x2ee
0xfffffe000814f7f4: str wzr, [x9]
0xfffffe000814f7f8: add x9, x8, #0x2f6
0xfffffe000814f7fc: str xzr, [x9]
0xfffffe000814f800: add x9, x8, #0x1e6
0xfffffe000814f804: str q0, [x9]
0xfffffe000814f808: add x8, x8, #0x1f6
0xfffffe000814f80c: adrp x9, #0xfffffe000700e000
0xfffffe000814f810: ldr q0, [x9, #0x7f0]
0xfffffe000814f814: str q0, [x8]

0xfffffe000814f980: bl #0xfffffe000815a1a0
0xfffffe000814f984: adrp x8, #0xfffffe0007a65000
0xfffffe000814f988: ldr x8, [x8, #0x260]
0xfffffe000814f98c: ldrsw x8, [x8]
0xfffffe000814f990: adrp x9, #0xfffffe0007a78000
0xfffffe000814f994: str w8, [x9, #0xdb8]
0xfffffe000814f998: adrp x23, #0xfffffe000ab4c000
0xfffffe000814f99c: add x23, x23, #0x630
0xfffffe000814f9a0: strh w8, [x23]
0xfffffe000814f9a4: adrp x9, #0xfffffe000ac04000
0xfffffe000814f9a8: add x9, x9, #0
0xfffffe000814f9ac: str x9, [x23, #0x18]
0xfffffe000814f9b0: add x9, x23, #0x10
0xfffffe000814f9b4: adrp x16, #0xfffffe000ac04000
0xfffffe000814f9b8: add x16, x16, #0
0xfffffe000814f9bc: mov x17, x9
0xfffffe000814f9c0: movk x17, #0xe94d, lsl #48
0xfffffe000814f9c4: pacda x16, x17
0xfffffe000814f9c8: adrp x9, #0xfffffe000ac0c000
0xfffffe000814f9cc: add x9, x9, #0
0xfffffe000814f9d0: str x16, [x23, #0x10]
0xfffffe000814f9d4: str x9, [x23, #0x20]
0xfffffe000814f9d8: adrp x9, #0xfffffe000ab82000
0xfffffe000814f9dc: add x9, x9, #0x168
0xfffffe000814f9e0: adrp x10, #0xfffffe00079d8000
0xfffffe000814f9e4: add x10, x10, #0x9f0
0xfffffe000814f9e8: add x8, x9, x8, lsl #4
0xfffffe000814f9ec: ldp x10, x9, [x10]
0xfffffe000814f9f0: add x9, x9, x23
0xfffffe000814f9f4: sub x9, x9, x10
0xfffffe000814f9f8: stp x9, x23, [x8]
0xfffffe000814f9fc: adrp x1, #0xfffffe00079d3000
0xfffffe000814fa00: add x1, x1, #0x488
0xfffffe000814fa04: add x8, x1, #0x2f8
0xfffffe000814fa08: movi v0.2d, #0000000000000000
0xfffffe000814fa0c: str q0, [x8]
0xfffffe000814fa10: adrp x19, #0xfffffe000ac15000
0xfffffe000814fa14: add x19, x19, #0xd88
0xfffffe000814fa18: mov x0, x19
0xfffffe000814fa1c: mov w2, #0x578
0xfffffe000814fa20: bl #0xfffffe0007fc0a50
0xfffffe000814fa24: mov w8, #0x5f
0xfffffe000814fa28: strh w8, [x19, #0x1ec]
0xfffffe000814fa2c: adrp x8, #0xfffffe000ab2c000
0xfffffe000814fa30: ldr x8, [x8, #0x7f0]
0xfffffe000814fa34: str x19, [x8]
0xfffffe000814fa38: mov w8, #0xfffff
0xfffffe000814fa3c: str w8, [x19, #0x4a0]
0xfffffe000814fa40: stp xzr, x23, [x19, #0x198]
0xfffffe000814fa44: mov x0, x19
0xfffffe000814fa48: bl #0xfffffe0007fc5a44
0xfffffe000814fa4c: str wzr, [x19, #0x1a8]

0xfffffe000814fab0: bl #0xfffffe0008730bb0
0xfffffe000814fab4: bl #0xfffffe000807ab04
0xfffffe000814fab8: bl #0xfffffe0008152fbc
0xfffffe000814fabc: bl #0xfffffe0008038514

0xfffffe000814fb80: bl #0xfffffe000870399c
0xfffffe000814fb84: mov x19, x0
0xfffffe000814fb88: mov w0, #4
0xfffffe000814fb8c: bl #0xfffffe0008730c94

0xfffffe0008730bb0: pacibsp
0xfffffe0008730bb4: sub sp, sp, #0x30
0xfffffe0008730bb8: stp x29, x30, [sp, #0x20]
0xfffffe0008730bbc: add x29, sp, #0x20
0xfffffe0008730bc0: adrp x0, #0xfffffe000ac6f000
0xfffffe0008730bc4: add x0, x0, #0x258
0xfffffe0008730bc8: adrp x8, #0xfffffe000ac7f000
0xfffffe0008730bcc: add x8, x8, #0x728
0xfffffe0008730bd0: subs x8, x8, x0
0xfffffe0008730bd4: b.eq #0xfffffe0008730c34
0xfffffe0008730bd8: mov x9, #-0x5555555555555556
0xfffffe0008730bdc: movk x9, #0xaaab
0xfffffe0008730be0: mul x10, x8, x9
0xfffffe0008730be4: ror x10, x10, #3
0xfffffe0008730be8: mov x11, #-0x5555555555555556
0xfffffe0008730bec: movk x11, #0xaaab
0xfffffe0008730bf0: movk x11, #0xaaa, lsl #48
0xfffffe0008730bf4: cmp x10, x11
0xfffffe0008730bf8: b.hs #0xfffffe0008730c64
0xfffffe0008730bfc: asr x8, x8, #3
0xfffffe0008730c00: mul x1, x8, x9
0xfffffe0008730c04: adrp x16, #0xfffffe0008730000
0xfffffe0008730c08: add x16, x16, #0xf10
0xfffffe0008730c0c: mov x17, #0xe4fe
0xfffffe0008730c10: pacia x16, x17
0xfffffe0008730c14: mov x3, x16
0xfffffe0008730c18: mov w2, #0x18
0xfffffe0008730c1c: bl #0xfffffe00084e57b0
0xfffffe0008730c20: mov w0, #3
0xfffffe0008730c24: ldp x29, x30, [sp, #0x20]
0xfffffe0008730c28: add sp, sp, #0x30
0xfffffe0008730c2c: autibsp
0xfffffe0008730c30: b #0xfffffe0008730c94
0xfffffe0008730c34: adrp x8, #0xfffffe0007050000
0xfffffe0008730c38: add x8, x8, #0x372
0xfffffe0008730c3c: mov w9, #0x111
0xfffffe0008730c40: adrp x10, #0xfffffe0007050000
0xfffffe0008730c44: add x10, x10, #0x361
0xfffffe0008730c48: adrp x11, #0xfffffe000705b000
0xfffffe0008730c4c: add x11, x11, #0x87a
0xfffffe0008730c50: stp x8, x9, [sp, #0x10]
0xfffffe0008730c54: stp x11, x10, [sp]
0xfffffe0008730c58: adrp x0, #0xfffffe0007050000
0xfffffe0008730c5c: add x0, x0, #0x344
0xfffffe0008730c60: bl #0xfffffe000872d078
0xfffffe0008730c64: adrp x8, #0xfffffe0007050000
0xfffffe0008730c68: add x8, x8, #0x372
0xfffffe0008730c6c: mov w9, #0x116
0xfffffe0008730c70: adrp x10, #0xfffffe0007050000
0xfffffe0008730c74: add x10, x10, #0x361
0xfffffe0008730c78: adrp x11, #0xfffffe000705b000
0xfffffe0008730c7c: add x11, x11, #0x87a
0xfffffe0008730c80: stp x8, x9, [sp, #0x10]
0xfffffe0008730c84: stp x11, x10, [sp]
0xfffffe0008730c88: adrp x0, #0xfffffe0007050000
0xfffffe0008730c8c: add x0, x0, #0x37c
0xfffffe0008730c90: bl #0xfffffe000872d078

0xfffffe0008730c94: pacibsp
0xfffffe0008730c98: stp x24, x23, [sp, #-0x40]!
0xfffffe0008730c9c: stp x22, x21, [sp, #0x10]
0xfffffe0008730ca0: stp x20, x19, [sp, #0x20]
0xfffffe0008730ca4: stp x29, x30, [sp, #0x30]
0xfffffe0008730ca8: add x29, sp, #0x30
0xfffffe0008730cac: mov x19, x0
0xfffffe0008730cb0: adrp x21, #0xfffffe000ac15000
0xfffffe0008730cb4: ldr x22, [x21, #0xb18]
0xfffffe0008730cb8: adrp x23, #0xfffffe000ac7f000
0xfffffe0008730cbc: add x23, x23, #0x728
0xfffffe0008730cc0: adrp x20, #0xfffffe0007a92000
0xfffffe0008730cc4: cmp x22, x23
0xfffffe0008730cc8: b.hs #0xfffffe0008730d00
0xfffffe0008730ccc: ldr w8, [x22]
0xfffffe0008730cd0: cmp w8, w19
0xfffffe0008730cd4: b.hi #0xfffffe0008730d00
0xfffffe0008730cd8: sub w8, w8, #1
0xfffffe0008730cdc: str w8, [x20, #0xe04]
0xfffffe0008730ce0: ldr w0, [x22]
0xfffffe0008730ce4: bl #0xfffffe000805340c
0xfffffe0008730ce8: ldp x8, x0, [x22, #8]
0xfffffe0008730cec: mov x17, #0x2abe
0xfffffe0008730cf0: blraa x8, x17
0xfffffe0008730cf4: add x22, x22, #0x18
0xfffffe0008730cf8: str x22, [x21, #0xb18]
0xfffffe0008730cfc: b #0xfffffe0008730cc4
0xfffffe0008730d00: mov x0, x19
0xfffffe0008730d04: bl #0xfffffe000805340c
0xfffffe0008730d08: str w19, [x20, #0xe04]
0xfffffe0008730d0c: ldp x29, x30, [sp, #0x30]
0xfffffe0008730d10: ldp x20, x19, [sp, #0x20]
0xfffffe0008730d14: ldp x22, x21, [sp, #0x10]
0xfffffe0008730d18: ldp x24, x23, [sp], #0x40
0xfffffe0008730d1c: retab

0xfffffe000a8c4038: adrp x9, #0xfffffe0007fc3000
0xfffffe000a8c403c: add x9, x9, #0
0xfffffe000a8c4040: msr vbar_el1, x9
0xfffffe000a8c4044: isb
0xfffffe000a8c4048: msr spsel, #1
0xfffffe000a8c404c: adrp x10, #0xfffffe000ac0c000
0xfffffe000a8c4050: add x10, x10, #0
0xfffffe000a8c4054: mov sp, x10
0xfffffe000a8c4058: msr spsel, #0
0xfffffe000a8c405c: adrp x10, #0xfffffe000ac04000
0xfffffe000a8c4060: add x10, x10, #0
0xfffffe000a8c4064: mov sp, x10
0xfffffe000a8c4068: mov x26, x1
0xfffffe000a8c406c: mov x27, x2
0xfffffe000a8c4070: bl #0xfffffe000a8c8010
0xfffffe000a8c4074: movk x16, #0, lsl #48
0xfffffe000a8c4078: movk x16, #0, lsl #32
0xfffffe000a8c407c: movk x16, #0, lsl #16
0xfffffe000a8c4080: movk x16, #0xf
0xfffffe000a8c4084: .byte 0x20, 0x14, 0x20, 0x00
0xfffffe000a8c4088: mov x0, x26
0xfffffe000a8c408c: mov x1, x27
0xfffffe000a8c4090: b #0xfffffe000814f68c
