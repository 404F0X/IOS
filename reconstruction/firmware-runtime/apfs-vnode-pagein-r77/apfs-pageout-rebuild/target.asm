0xfffffe000a74492c 7f2303d5 pacibsp 
0xfffffe000a744930 ff0306d1 sub sp, sp, #0x180
0xfffffe000a744934 fc6f12a9 stp x28, x27, [sp, #0x120]
0xfffffe000a744938 fa6713a9 stp x26, x25, [sp, #0x130]
0xfffffe000a74493c f85f14a9 stp x24, x23, [sp, #0x140]
0xfffffe000a744940 f65715a9 stp x22, x21, [sp, #0x150]
0xfffffe000a744944 f44f16a9 stp x20, x19, [sp, #0x160]
0xfffffe000a744948 fd7b17a9 stp x29, x30, [sp, #0x170]
0xfffffe000a74494c fdc30591 add x29, sp, #0x170
0xfffffe000a744950 f60300aa mov x22, x0
0xfffffe000a744954 000440f9 ldr x0, [x0, #8]
0xfffffe000a744958 96316a97 bl #0xfffffe00081d0fb0
0xfffffe000a74495c 7c2d6a97 bl #0xfffffe00081cff4c
0xfffffe000a744960 f40300aa mov x20, x0
0xfffffe000a744964 c00640f9 ldr x0, [x22, #8]
0xfffffe000a744968 d2316a97 bl #0xfffffe00081d10b0
0xfffffe000a74496c f30300aa mov x19, x0
0xfffffe000a744970 bfff39a9 stp xzr, xzr, [x29, #-0x68]
0xfffffe000a744974 bf0319f8 stur xzr, [x29, #-0x70]
0xfffffe000a744978 184c40f9 ldr x24, [x0, #0x98]
0xfffffe000a74497c d5e640a9 ldp x21, x25, [x22, #8]
0xfffffe000a744980 88ba50f9 ldr x8, [x20, #0x2170]
0xfffffe000a744984 a80100b4 cbz x8, #0xfffffe000a7449b8
0xfffffe000a744988 000541f9 ldr x0, [x8, #0x208]
0xfffffe000a74498c 600100b4 cbz x0, #0xfffffe000a7449b8
0xfffffe000a744990 100040f9 ldr x16, [x0]
0xfffffe000a744994 f10300aa mov x17, x0
0xfffffe000a744998 31b4f9f2 movk x17, #0xcda1, lsl #48
0xfffffe000a74499c 301ac1da autda x16, x17
0xfffffe000a7449a0 088e4bf8 ldr x8, [x16, #0xb8]!
0xfffffe000a7449a4 e90310aa mov x9, x16
0xfffffe000a7449a8 21008052 mov w1, #1
0xfffffe000a7449ac f10309aa mov x17, x9
0xfffffe000a7449b0 f129eaf2 movk x17, #0x514f, lsl #48
0xfffffe000a7449b4 11093fd7 blraa x8, x17
0xfffffe000a7449b8 885643b9 ldr w8, [x20, #0x354]
0xfffffe000a7449bc 88000035 cbnz w8, #0xfffffe000a7449cc
0xfffffe000a7449c0 684e40f9 ldr x8, [x19, #0x98]
0xfffffe000a7449c4 1f0552f2 tst x8, #0xc00000000000
0xfffffe000a7449c8 60010054 b.eq #0xfffffe000a7449f4
0xfffffe000a7449cc dc038052 mov w28, #0x1e
0xfffffe000a7449d0 e0031caa mov x0, x28
0xfffffe000a7449d4 fd7b57a9 ldp x29, x30, [sp, #0x170]
0xfffffe000a7449d8 f44f56a9 ldp x20, x19, [sp, #0x160]
0xfffffe000a7449dc f65755a9 ldp x22, x21, [sp, #0x150]
0xfffffe000a7449e0 f85f54a9 ldp x24, x23, [sp, #0x140]
0xfffffe000a7449e4 fa6753a9 ldp x26, x25, [sp, #0x130]
0xfffffe000a7449e8 fc6f52a9 ldp x28, x27, [sp, #0x120]
0xfffffe000a7449ec ff030691 add sp, sp, #0x180
0xfffffe000a7449f0 ff0f5fd6 retab 
0xfffffe000a7449f4 c90640f9 ldr x9, [x22, #8]
0xfffffe000a7449f8 8af241f9 ldr x10, [x20, #0x3e0]
0xfffffe000a7449fc 3f010aeb cmp x9, x10
0xfffffe000a744a00 20300054 b.eq #0xfffffe000a745004
0xfffffe000a744a04 680638b7 tbnz x8, #0x27, #0xfffffe000a744ad0
0xfffffe000a744a08 69a64139 ldrb w9, [x19, #0x69]
0xfffffe000a744a0c a9071837 tbnz w9, #3, #0xfffffe000a744b00
0xfffffe000a744a10 480628b7 tbnz x8, #0x25, #0xfffffe000a744ad8
0xfffffe000a744a14 e00315aa mov x0, x21
0xfffffe000a744a18 c7316a97 bl #0xfffffe00081d1134
0xfffffe000a744a1c 80010034 cbz w0, #0xfffffe000a744a4c
0xfffffe000a744a20 c80a40f9 ldr x8, [x22, #0x10]
0xfffffe000a744a24 680000b4 cbz x8, #0xfffffe000a744a30
0xfffffe000a744a28 c8c24039 ldrb w8, [x22, #0x30]
0xfffffe000a744a2c 08010837 tbnz w8, #1, #0xfffffe000a744a4c
0xfffffe000a744a30 77820291 add x23, x19, #0xa0
0xfffffe000a744a34 e00317aa mov x0, x23
0xfffffe000a744a38 a1a46397 bl #0xfffffe000802dcbc
0xfffffe000a744a3c 7a4e40f9 ldr x26, [x19, #0x98]
0xfffffe000a744a40 e00317aa mov x0, x23
0xfffffe000a744a44 9aa76397 bl #0xfffffe000802e8ac
0xfffffe000a744a48 1a061837 tbnz w26, #3, #0xfffffe000a744b08
0xfffffe000a744a4c 68aa4139 ldrb w8, [x19, #0x6a]
0xfffffe000a744a50 08021836 tbz w8, #3, #0xfffffe000a744a90
0xfffffe000a744a54 e00314aa mov x0, x20
0xfffffe000a744a58 2e5f0194 bl #0xfffffe000a79c710
0xfffffe000a744a5c 77820291 add x23, x19, #0xa0
0xfffffe000a744a60 e00317aa mov x0, x23
0xfffffe000a744a64 6ba46397 bl #0xfffffe000802dc10
0xfffffe000a744a68 2391fe90 adrp x3, #0xfffffe0007968000
0xfffffe000a744a6c 63ec3d91 add x3, x3, #0xf7b
0xfffffe000a744a70 e00314aa mov x0, x20
0xfffffe000a744a74 e10313aa mov x1, x19
0xfffffe000a744a78 020080d2 mov x2, #0
0xfffffe000a744a7c 15b1fe97 bl #0xfffffe000a6f0ed0
0xfffffe000a744a80 e00317aa mov x0, x23
0xfffffe000a744a84 9fa76397 bl #0xfffffe000802e900
0xfffffe000a744a88 e00314aa mov x0, x20
0xfffffe000a744a8c 365f0194 bl #0xfffffe000a79c764
0xfffffe000a744a90 990000b4 cbz x25, #0xfffffe000a744aa0
0xfffffe000a744a94 e00315aa mov x0, x21
0xfffffe000a744a98 9b316a97 bl #0xfffffe00081d1104
0xfffffe000a744a9c e0030034 cbz w0, #0xfffffe000a744b18
0xfffffe000a744aa0 e00314aa mov x0, x20
0xfffffe000a744aa4 1b5f0194 bl #0xfffffe000a79c710
0xfffffe000a744aa8 e00314aa mov x0, x20
0xfffffe000a744aac 975e0194 bl #0xfffffe000a79c508
0xfffffe000a744ab0 77ca40f9 ldr x23, [x19, #0x190]
0xfffffe000a744ab4 bb5a6897 bl #0xfffffe000815b5a0
0xfffffe000a744ab8 ff0200eb cmp x23, x0
0xfffffe000a744abc 60000054 b.eq #0xfffffe000a744ac8
0xfffffe000a744ac0 60020691 add x0, x19, #0x180
0xfffffe000a744ac4 7ea46397 bl #0xfffffe000802dcbc
0xfffffe000a744ac8 3a008052 mov w26, #1
0xfffffe000a744acc 14000014 b #0xfffffe000a744b1c
0xfffffe000a744ad0 3c008052 mov w28, #1
0xfffffe000a744ad4 bfffff17 b #0xfffffe000a7449d0
0xfffffe000a744ad8 083e8452 mov w8, #0x21f0
0xfffffe000a744adc 8802088b add x8, x20, x8
0xfffffe000a744ae0 e9a48652 mov w9, #0x3527
0xfffffe000a744ae4 2a91fe90 adrp x10, #0xfffffe0007968000
0xfffffe000a744ae8 4aed3d91 add x10, x10, #0xf7b
0xfffffe000a744aec ea2700a9 stp x10, x9, [sp]
0xfffffe000a744af0 e80b00f9 str x8, [sp, #0x10]
0xfffffe000a744af4 2091fe90 adrp x0, #0xfffffe0007968000
0xfffffe000a744af8 00903c91 add x0, x0, #0xf24
0xfffffe000a744afc f2ccff97 bl #0xfffffe000a737ec4
0xfffffe000a744b00 bc058052 mov w28, #0x2d
0xfffffe000a744b04 b3ffff17 b #0xfffffe000a7449d0
0xfffffe000a744b08 c00a40f9 ldr x0, [x22, #0x10]
0xfffffe000a744b0c a02300b4 cbz x0, #0xfffffe000a744f80
0xfffffe000a744b10 a0031af8 stur x0, [x29, #-0x60]
0xfffffe000a744b14 29010014 b #0xfffffe000a744fb8
0xfffffe000a744b18 1a008052 mov w26, #0
0xfffffe000a744b1c 7b820291 add x27, x19, #0xa0
0xfffffe000a744b20 e0031baa mov x0, x27
0xfffffe000a744b24 66a46397 bl #0xfffffe000802dcbc
0xfffffe000a744b28 68624239 ldrb w8, [x19, #0x98]
0xfffffe000a744b2c 68012037 tbnz w8, #4, #0xfffffe000a744b58
0xfffffe000a744b30 c80640f9 ldr x8, [x22, #8]
0xfffffe000a744b34 890a44f9 ldr x9, [x20, #0x810]
0xfffffe000a744b38 1f0109eb cmp x8, x9
0xfffffe000a744b3c 80010054 b.eq #0xfffffe000a744b6c
0xfffffe000a744b40 a2c301d1 sub x2, x29, #0x70
0xfffffe000a744b44 e00314aa mov x0, x20
0xfffffe000a744b48 e10313aa mov x1, x19
0xfffffe000a744b4c 0fe1ff97 bl #0xfffffe000a73cf88
0xfffffe000a744b50 b70359f8 ldur x23, [x29, #-0x70]
0xfffffe000a744b54 11000014 b #0xfffffe000a744b98
0xfffffe000a744b58 e0031baa mov x0, x27
0xfffffe000a744b5c 54a76397 bl #0xfffffe000802e8ac
0xfffffe000a744b60 190080d2 mov x25, #0
0xfffffe000a744b64 dc028052 mov w28, #0x16
0xfffffe000a744b68 71010014 b #0xfffffe000a74512c
0xfffffe000a744b6c 88c241f9 ldr x8, [x20, #0x380]
0xfffffe000a744b70 896a40f9 ldr x9, [x20, #0xd0]
0xfffffe000a744b74 2a210391 add x10, x9, #0xc8
0xfffffe000a744b78 1f0100f1 cmp x8, #0
0xfffffe000a744b7c 4801889a csel x8, x10, x8, eq
0xfffffe000a744b80 080140f9 ldr x8, [x8]
0xfffffe000a744b84 08f544b9 ldr w8, [x8, #0x4f4]
0xfffffe000a744b88 296140f9 ldr x9, [x9, #0xc0]
0xfffffe000a744b8c 291540f9 ldr x9, [x9, #0x28]
0xfffffe000a744b90 377d089b mul x23, x9, x8
0xfffffe000a744b94 b70319f8 stur x23, [x29, #-0x70]
0xfffffe000a744b98 e00313aa mov x0, x19
0xfffffe000a744b9c b79d0194 bl #0xfffffe000a7ac278
0xfffffe000a744ba0 fc0317aa mov x28, x23
0xfffffe000a744ba4 800000b4 cbz x0, #0xfffffe000a744bb4
0xfffffe000a744ba8 fc0317aa mov x28, x23
0xfffffe000a744bac 590000b5 cbnz x25, #0xfffffe000a744bb4
0xfffffe000a744bb0 1c0440f9 ldr x28, [x0, #8]
0xfffffe000a744bb4 e0031baa mov x0, x27
0xfffffe000a744bb8 3da76397 bl #0xfffffe000802e8ac
0xfffffe000a744bbc c63240b9 ldr w6, [x22, #0x30]
0xfffffe000a744bc0 c10a40f9 ldr x1, [x22, #0x10]
0xfffffe000a744bc4 a1031af8 stur x1, [x29, #-0x60]
0xfffffe000a744bc8 610100b4 cbz x1, #0xfffffe000a744bf4
0xfffffe000a744bcc c21a40b9 ldr w2, [x22, #0x18]
0xfffffe000a744bd0 c31240f9 ldr x3, [x22, #0x20]
0xfffffe000a744bd4 c42a40b9 ldr w4, [x22, #0x28]
0xfffffe000a744bd8 e00315aa mov x0, x21
0xfffffe000a744bdc e50317aa mov x5, x23
0xfffffe000a744be0 7a246997 bl #0xfffffe000818ddc8
0xfffffe000a744be4 fc0300aa mov x28, x0
0xfffffe000a744be8 801c0034 cbz w0, #0xfffffe000a744f78
0xfffffe000a744bec 190080d2 mov x25, #0
0xfffffe000a744bf0 09010014 b #0xfffffe000a745014
0xfffffe000a744bf4 df001c72 tst w6, #0x10
0xfffffe000a744bf8 08048052 mov w8, #0x20
0xfffffe000a744bfc 0840a072 movk w8, #0x200, lsl #16
0xfffffe000a744c00 09048052 mov w9, #0x20
0xfffffe000a744c04 0980a072 movk w9, #0x400, lsl #16
0xfffffe000a744c08 2501881a csel w5, w9, w8, eq
0xfffffe000a744c0c c12242a9 ldp x1, x8, [x22, #0x20]
0xfffffe000a744c10 0901018b add x9, x8, x1
0xfffffe000a744c14 3f0101eb cmp x9, x1
0xfffffe000a744c18 a91f0054 b.ls #0xfffffe000a74500c
0xfffffe000a744c1c 190080d2 mov x25, #0
0xfffffe000a744c20 c8781e12 and w8, w6, #0xfffffffd
0xfffffe000a744c24 e8730aa9 stp x8, x28, [sp, #0xa0]
0xfffffe000a744c28 083e8452 mov w8, #0x21f0
0xfffffe000a744c2c 8802088b add x8, x20, x8
0xfffffe000a744c30 e84b00f9 str x8, [sp, #0x90]
0xfffffe000a744c34 0a80a052 mov w10, #0x4000000
0xfffffe000a744c38 e58700b9 str w5, [sp, #0x84]
0xfffffe000a744c3c e93f00f9 str x9, [sp, #0x78]
0xfffffe000a744c40 b90315f8 stur x25, [x29, #-0xb0]
0xfffffe000a744c44 280101cb sub x8, x9, x1
0xfffffe000a744c48 1f010aeb cmp x8, x10
0xfffffe000a744c4c 1c318a9a csel x28, x8, x10, lo
0xfffffe000a744c50 a38301d1 sub x3, x29, #0x60
0xfffffe000a744c54 a4a301d1 sub x4, x29, #0x68
0xfffffe000a744c58 e00315aa mov x0, x21
0xfffffe000a744c5c e14f00f9 str x1, [sp, #0x98]
0xfffffe000a744c60 e2031caa mov x2, x28
0xfffffe000a744c64 6ead7597 bl #0xfffffe00084b021c
0xfffffe000a744c68 a8035af8 ldur x8, [x29, #-0x60]
0xfffffe000a744c6c 1f000071 cmp w0, #0
0xfffffe000a744c70 040940fa ccmp x8, #0, #4, eq
0xfffffe000a744c74 40280054 b.eq #0xfffffe000a74517c
0xfffffe000a744c78 08c1fe90 adrp x8, #0xfffffe0007f64000
0xfffffe000a744c7c 081947f9 ldr x8, [x8, #0xe30]
0xfffffe000a744c80 080140b9 ldr w8, [x8]
0xfffffe000a744c84 9927c81a lsr w25, w28, w8
0xfffffe000a744c88 39010034 cbz w25, #0xfffffe000a744cac
0xfffffe000a744c8c a08359f8 ldur x0, [x29, #-0x68]
0xfffffe000a744c90 37070051 sub w23, w25, #1
0xfffffe000a744c94 e10317aa mov x1, x23
0xfffffe000a744c98 bdf16697 bl #0xfffffe000810138c
0xfffffe000a744c9c a0000035 cbnz w0, #0xfffffe000a744cb0
0xfffffe000a744ca0 f90317aa mov x25, x23
0xfffffe000a744ca4 37ffff35 cbnz w23, #0xfffffe000a744c88
0xfffffe000a744ca8 0e010014 b #0xfffffe000a7450e0
0xfffffe000a744cac 39008052 mov w25, #1
0xfffffe000a744cb0 777640b9 ldr w23, [x19, #0x74]
0xfffffe000a744cb4 e00314aa mov x0, x20
0xfffffe000a744cb8 e10313aa mov x1, x19
0xfffffe000a744cbc 82008052 mov w2, #4
0xfffffe000a744cc0 c3800294 bl #0xfffffe000a7e4fcc
0xfffffe000a744cc4 e20300aa mov x2, x0
0xfffffe000a744cc8 e00314aa mov x0, x20
0xfffffe000a744ccc e10317aa mov x1, x23
0xfffffe000a744cd0 03008052 mov w3, #0
0xfffffe000a744cd4 84008052 mov w4, #4
0xfffffe000a744cd8 7ae0ff97 bl #0xfffffe000a73cec0
0xfffffe000a744cdc a0000037 tbnz w0, #0, #0xfffffe000a744cf0
0xfffffe000a744ce0 88824439 ldrb w8, [x20, #0x120]
0xfffffe000a744ce4 08252036 tbz w8, #4, #0xfffffe000a745184
0xfffffe000a744ce8 68664239 ldrb w8, [x19, #0x99]
0xfffffe000a744cec c8243837 tbnz w8, #7, #0xfffffe000a745184
0xfffffe000a744cf0 fc4700f9 str x28, [sp, #0x88]
0xfffffe000a744cf4 08c1fe90 adrp x8, #0xfffffe0007f64000
0xfffffe000a744cf8 081947f9 ldr x8, [x8, #0xe30]
0xfffffe000a744cfc 080140b9 ldr w8, [x8]
0xfffffe000a744d00 3723c81a lsl w23, w25, w8
0xfffffe000a744d04 e84f40f9 ldr x8, [sp, #0x98]
0xfffffe000a744d08 f70f0034 cbz w23, #0xfffffe000a744f04
0xfffffe000a744d0c fb3700f9 str x27, [sp, #0x68]
0xfffffe000a744d10 fa7700b9 str w26, [sp, #0x74]
0xfffffe000a744d14 1c008052 mov w28, #0
0xfffffe000a744d18 1b008052 mov w27, #0
0xfffffe000a744d1c bf8315f8 stur xzr, [x29, #-0xa8]
0xfffffe000a744d20 bfc314b8 stur wzr, [x29, #-0xb4]
0xfffffe000a744d24 fa0308aa mov x26, x8
0xfffffe000a744d28 a08359f8 ldur x0, [x29, #-0x68]
0xfffffe000a744d2c e1031baa mov x1, x27
0xfffffe000a744d30 97f16697 bl #0xfffffe000810138c
0xfffffe000a744d34 a0040034 cbz w0, #0xfffffe000a744dc8
0xfffffe000a744d38 a08359f8 ldur x0, [x29, #-0x68]
0xfffffe000a744d3c e1031baa mov x1, x27
0xfffffe000a744d40 99f16697 bl #0xfffffe00081013a4
0xfffffe000a744d44 00030034 cbz w0, #0xfffffe000a744da4
0xfffffe000a744d48 fa5b00f9 str x26, [sp, #0xb0]
0xfffffe000a744d4c 08c1fe90 adrp x8, #0xfffffe0007f64000
0xfffffe000a744d50 081947f9 ldr x8, [x8, #0xe30]
0xfffffe000a744d54 080140b9 ldr w8, [x8]
0xfffffe000a744d58 09008012 mov w9, #-1
0xfffffe000a744d5c 2921c81a lsl w9, w9, w8
0xfffffe000a744d60 f7bb00b9 str w23, [sp, #0xb8]
0xfffffe000a744d64 3a01172b adds w26, w9, w23
0xfffffe000a744d68 00040054 b.eq #0xfffffe000a744de8
0xfffffe000a744d6c 37008052 mov w23, #1
0xfffffe000a744d70 a08359f8 ldur x0, [x29, #-0x68]
0xfffffe000a744d74 6103170b add w1, w27, w23
0xfffffe000a744d78 8bf16697 bl #0xfffffe00081013a4
0xfffffe000a744d7c a0030034 cbz w0, #0xfffffe000a744df0
0xfffffe000a744d80 f7060011 add w23, w23, #1
0xfffffe000a744d84 08c1fe90 adrp x8, #0xfffffe0007f64000
0xfffffe000a744d88 081947f9 ldr x8, [x8, #0xe30]
0xfffffe000a744d8c 080140b9 ldr w8, [x8]
0xfffffe000a744d90 09008012 mov w9, #-1
0xfffffe000a744d94 2921c81a lsl w9, w9, w8
0xfffffe000a744d98 3a011a2b adds w26, w9, w26
0xfffffe000a744d9c a1feff54 b.ne #0xfffffe000a744d70
0xfffffe000a744da0 17000014 b #0xfffffe000a744dfc
0xfffffe000a744da4 a0035af8 ldur x0, [x29, #-0x60]
0xfffffe000a744da8 08c1fe90 adrp x8, #0xfffffe0007f64000
0xfffffe000a744dac 081947f9 ldr x8, [x8, #0xe30]
0xfffffe000a744db0 080140b9 ldr w8, [x8]
0xfffffe000a744db4 29008052 mov w9, #1
0xfffffe000a744db8 2221c81a lsl w2, w9, w8
0xfffffe000a744dbc a18355f8 ldur x1, [x29, #-0xa8]
0xfffffe000a744dc0 23008052 mov w3, #1
0xfffffe000a744dc4 86ad7597 bl #0xfffffe00084b03dc
0xfffffe000a744dc8 08c1fe90 adrp x8, #0xfffffe0007f64000
0xfffffe000a744dcc 081947f9 ldr x8, [x8, #0xe30]
0xfffffe000a744dd0 080140b9 ldr w8, [x8]
0xfffffe000a744dd4 29008052 mov w9, #1
0xfffffe000a744dd8 2821c81a lsl w8, w9, w8
0xfffffe000a744ddc 197d4093 sxtw x25, w8
0xfffffe000a744de0 7b070011 add w27, w27, #1
0xfffffe000a744de4 3d000014 b #0xfffffe000a744ed8
0xfffffe000a744de8 37008052 mov w23, #1
0xfffffe000a744dec 04000014 b #0xfffffe000a744dfc
0xfffffe000a744df0 08c1fe90 adrp x8, #0xfffffe0007f64000
0xfffffe000a744df4 081947f9 ldr x8, [x8, #0xe30]
0xfffffe000a744df8 080140b9 ldr w8, [x8]
0xfffffe000a744dfc f922c81a lsl w25, w23, w8
0xfffffe000a744e00 a1035af8 ldur x1, [x29, #-0x60]
0xfffffe000a744e04 e00315aa mov x0, x21
0xfffffe000a744e08 a28355f8 ldur x2, [x29, #-0xa8]
0xfffffe000a744e0c e5eb4aa9 ldp x5, x26, [sp, #0xa8]
0xfffffe000a744e10 e3031aaa mov x3, x26
0xfffffe000a744e14 e40319aa mov x4, x25
0xfffffe000a744e18 e65340f9 ldr x6, [sp, #0xa0]
0xfffffe000a744e1c eb236997 bl #0xfffffe000818ddc8
0xfffffe000a744e20 1f000071 cmp w0, #0
0xfffffe000a744e24 801b407a ccmp w28, #0, #0, ne
0xfffffe000a744e28 61040054 b.ne #0xfffffe000a744eb4
0xfffffe000a744e2c 1f040071 cmp w0, #1
0xfffffe000a744e30 c0030054 b.eq #0xfffffe000a744ea8
0xfffffe000a744e34 fc0300aa mov x28, x0
0xfffffe000a744e38 1f180071 cmp w0, #6
0xfffffe000a744e3c 81000054 b.ne #0xfffffe000a744e4c
0xfffffe000a744e40 806a40f9 ldr x0, [x20, #0xd0]
0xfffffe000a744e44 2ac60094 bl #0xfffffe000a7766ec
0xfffffe000a744e48 40030034 cbz w0, #0xfffffe000a744eb0
0xfffffe000a744e4c 680640f9 ldr x8, [x19, #8]
0xfffffe000a744e50 694e40f9 ldr x9, [x19, #0x98]
0xfffffe000a744e54 ca2e42a9 ldp x10, x11, [x22, #0x20]
0xfffffe000a744e58 eaaf05a9 stp x10, x11, [sp, #0x58]
0xfffffe000a744e5c ea5340f9 ldr x10, [sp, #0xa0]
0xfffffe000a744e60 ea2b00f9 str x10, [sp, #0x50]
0xfffffe000a744e64 ea5740f9 ldr x10, [sp, #0xa8]
0xfffffe000a744e68 f92b04a9 stp x25, x10, [sp, #0x40]
0xfffffe000a744e6c fa1f00f9 str x26, [sp, #0x38]
0xfffffe000a744e70 aa8355f8 ldur x10, [x29, #-0xa8]
0xfffffe000a744e74 fcab02a9 stp x28, x10, [sp, #0x28]
0xfffffe000a744e78 e8a701a9 stp x8, x9, [sp, #0x18]
0xfffffe000a744e7c e84b40f9 ldr x8, [sp, #0x90]
0xfffffe000a744e80 e80b00f9 str x8, [sp, #0x10]
0xfffffe000a744e84 88ca8652 mov w8, #0x3654
0xfffffe000a744e88 e80700f9 str x8, [sp, #8]
0xfffffe000a744e8c 2891fe90 adrp x8, #0xfffffe0007968000
0xfffffe000a744e90 08ed3d91 add x8, x8, #0xf7b
0xfffffe000a744e94 e80300f9 str x8, [sp]
0xfffffe000a744e98 2091fe90 adrp x0, #0xfffffe0007968000
0xfffffe000a744e9c 00343e91 add x0, x0, #0xf8d
0xfffffe000a744ea0 09ccff97 bl #0xfffffe000a737ec4
0xfffffe000a744ea4 04000014 b #0xfffffe000a744eb4
0xfffffe000a744ea8 fc0300aa mov x28, x0
0xfffffe000a744eac 02000014 b #0xfffffe000a744eb4
0xfffffe000a744eb0 dc008052 mov w28, #6
0xfffffe000a744eb4 a8c354b8 ldur w8, [x29, #-0xb4]
0xfffffe000a744eb8 08050011 add w8, w8, #1
0xfffffe000a744ebc a8c314b8 stur w8, [x29, #-0xb4]
0xfffffe000a744ec0 fb021b0b add w27, w23, w27
0xfffffe000a744ec4 e80319aa mov x8, x25
0xfffffe000a744ec8 a90355f8 ldur x9, [x29, #-0xb0]
0xfffffe000a744ecc 2941398b add x9, x9, w25, uxtw
0xfffffe000a744ed0 a90315f8 stur x9, [x29, #-0xb0]
0xfffffe000a744ed4 f7bb40b9 ldr w23, [sp, #0xb8]
0xfffffe000a744ed8 a98355f8 ldur x9, [x29, #-0xa8]
0xfffffe000a744edc 0901090b add w9, w8, w9
0xfffffe000a744ee0 a98315f8 stur x9, [x29, #-0xa8]
0xfffffe000a744ee4 3a031a8b add x26, x25, x26
0xfffffe000a744ee8 f702086b subs w23, w23, w8
0xfffffe000a744eec e1f1ff54 b.ne #0xfffffe000a744d28
0xfffffe000a744ef0 fa7740b9 ldr w26, [sp, #0x74]
0xfffffe000a744ef4 fb3740f9 ldr x27, [sp, #0x68]
0xfffffe000a744ef8 a8c354b8 ldur w8, [x29, #-0xb4]
0xfffffe000a744efc 88020035 cbnz w8, #0xfffffe000a744f4c
0xfffffe000a744f00 02000014 b #0xfffffe000a744f08
0xfffffe000a744f04 1c008052 mov w28, #0
0xfffffe000a744f08 6b0640f9 ldr x11, [x19, #8]
0xfffffe000a744f0c c92a42a9 ldp x9, x10, [x22, #0x20]
0xfffffe000a744f10 e92b02a9 stp x9, x10, [sp, #0x20]
0xfffffe000a744f14 e84b40f9 ldr x8, [sp, #0x90]
0xfffffe000a744f18 e82f01a9 stp x8, x11, [sp, #0x10]
0xfffffe000a744f1c 4bcc8652 mov w11, #0x3662
0xfffffe000a744f20 2891fe90 adrp x8, #0xfffffe0007968000
0xfffffe000a744f24 08ed3d91 add x8, x8, #0xf7b
0xfffffe000a744f28 e82f00a9 stp x8, x11, [sp]
0xfffffe000a744f2c 2091feb0 adrp x0, #0xfffffe0007969000
0xfffffe000a744f30 00c80091 add x0, x0, #0x32
0xfffffe000a744f34 e4cbff97 bl #0xfffffe000a737ec4
0xfffffe000a744f38 a0035af8 ldur x0, [x29, #-0x60]
0xfffffe000a744f3c 01008052 mov w1, #0
0xfffffe000a744f40 e24740f9 ldr x2, [sp, #0x88]
0xfffffe000a744f44 03018052 mov w3, #8
0xfffffe000a744f48 bba97597 bl #0xfffffe00084af634
0xfffffe000a744f4c b90355f8 ldur x25, [x29, #-0xb0]
0xfffffe000a744f50 3c060035 cbnz w28, #0xfffffe000a745014
0xfffffe000a744f54 e14f40f9 ldr x1, [sp, #0x98]
0xfffffe000a744f58 e84740f9 ldr x8, [sp, #0x88]
0xfffffe000a744f5c 0101018b add x1, x8, x1
0xfffffe000a744f60 e93f40f9 ldr x9, [sp, #0x78]
0xfffffe000a744f64 3f0101eb cmp x9, x1
0xfffffe000a744f68 e58740b9 ldr w5, [sp, #0x84]
0xfffffe000a744f6c 0a80a052 mov w10, #0x4000000
0xfffffe000a744f70 88e6ff54 b.hi #0xfffffe000a744c40
0xfffffe000a744f74 28000014 b #0xfffffe000a745014
0xfffffe000a744f78 d91640f9 ldr x25, [x22, #0x28]
0xfffffe000a744f7c 26000014 b #0xfffffe000a745014
0xfffffe000a744f80 c83240b9 ldr w8, [x22, #0x30]
0xfffffe000a744f84 1f011c72 tst w8, #0x10
0xfffffe000a744f88 08048052 mov w8, #0x20
0xfffffe000a744f8c 0840a072 movk w8, #0x200, lsl #16
0xfffffe000a744f90 09048052 mov w9, #0x20
0xfffffe000a744f94 0980a072 movk w9, #0x400, lsl #16
0xfffffe000a744f98 2501881a csel w5, w9, w8, eq
0xfffffe000a744f9c c11240f9 ldr x1, [x22, #0x20]
0xfffffe000a744fa0 c22a40b9 ldr w2, [x22, #0x28]
0xfffffe000a744fa4 a38301d1 sub x3, x29, #0x60
0xfffffe000a744fa8 a4a301d1 sub x4, x29, #0x68
0xfffffe000a744fac e00315aa mov x0, x21
0xfffffe000a744fb0 9bac7597 bl #0xfffffe00084b021c
0xfffffe000a744fb4 a0035af8 ldur x0, [x29, #-0x60]
0xfffffe000a744fb8 c22a40b9 ldr w2, [x22, #0x28]
0xfffffe000a744fbc 01008052 mov w1, #0
0xfffffe000a744fc0 03038052 mov w3, #0x18
0xfffffe000a744fc4 9ca97597 bl #0xfffffe00084af634
0xfffffe000a744fc8 1c008052 mov w28, #0
0xfffffe000a744fcc 3ad057b6 tbz x26, #0x2a, #0xfffffe000a7449d0
0xfffffe000a744fd0 806a40f9 ldr x0, [x20, #0xd0]
0xfffffe000a744fd4 e10315aa mov x1, x21
0xfffffe000a744fd8 020080d2 mov x2, #0
0xfffffe000a744fdc 03008092 mov x3, #-1
0xfffffe000a744fe0 04008052 mov w4, #0
0xfffffe000a744fe4 a11f0394 bl #0xfffffe000a80ce68
0xfffffe000a744fe8 e00317aa mov x0, x23
0xfffffe000a744fec 09a36397 bl #0xfffffe000802dc10
0xfffffe000a744ff0 684e40f9 ldr x8, [x19, #0x98]
0xfffffe000a744ff4 08f95592 and x8, x8, #0xfffffbffffffffff
0xfffffe000a744ff8 684e00f9 str x8, [x19, #0x98]
0xfffffe000a744ffc e00317aa mov x0, x23
0xfffffe000a745000 40a66397 bl #0xfffffe000802e900
0xfffffe000a745004 1c008052 mov w28, #0
0xfffffe000a745008 72feff17 b #0xfffffe000a7449d0
0xfffffe000a74500c 190080d2 mov x25, #0
0xfffffe000a745010 1c008052 mov w28, #0
0xfffffe000a745014 601240f9 ldr x0, [x19, #0x20]
0xfffffe000a745018 3b306a97 bl #0xfffffe00081d1104
0xfffffe000a74501c 08001c2a orr w8, w0, w28
0xfffffe000a745020 88040035 cbnz w8, #0xfffffe000a7450b0
0xfffffe000a745024 e0031baa mov x0, x27
0xfffffe000a745028 faa26397 bl #0xfffffe000802dc10
0xfffffe000a74502c e00313aa mov x0, x19
0xfffffe000a745030 929c0194 bl #0xfffffe000a7ac278
0xfffffe000a745034 600000b4 cbz x0, #0xfffffe000a745040
0xfffffe000a745038 08600091 add x8, x0, #0x18
0xfffffe000a74503c 080139f8 ldadd x25, x8, [x8]
0xfffffe000a745040 b806c037 tbnz w24, #0x18, #0xfffffe000a745114
0xfffffe000a745044 68124179 ldrh w8, [x19, #0x88]
0xfffffe000a745048 1f051672 tst w8, #0xc00
0xfffffe000a74504c e0000054 b.eq #0xfffffe000a745068
0xfffffe000a745050 c01e40f9 ldr x0, [x22, #0x38]
0xfffffe000a745054 732e6a97 bl #0xfffffe00081d0a20
0xfffffe000a745058 80000034 cbz w0, #0xfffffe000a745068
0xfffffe000a74505c 68124179 ldrh w8, [x19, #0x88]
0xfffffe000a745060 08751412 and w8, w8, #0xfffff3ff
0xfffffe000a745064 68120179 strh w8, [x19, #0x88]
0xfffffe000a745068 601240f9 ldr x0, [x19, #0x20]
0xfffffe000a74506c 36ad7597 bl #0xfffffe00084b0544
0xfffffe000a745070 80040034 cbz w0, #0xfffffe000a745100
0xfffffe000a745074 e00313aa mov x0, x19
0xfffffe000a745078 61008052 mov w1, #3
0xfffffe000a74507c 4d800194 bl #0xfffffe000a7a51b0
0xfffffe000a745080 00e4006f movi v0.2d, #0000000000000000
0xfffffe000a745084 a0833bad stp q0, q0, [x29, #-0x90]
0xfffffe000a745088 a003963c stur q0, [x29, #-0xa0]
0xfffffe000a74508c a28302d1 sub x2, x29, #0xa0
0xfffffe000a745090 e00314aa mov x0, x20
0xfffffe000a745094 e10313aa mov x1, x19
0xfffffe000a745098 030080d2 mov x3, #0
0xfffffe000a74509c b9420394 bl #0xfffffe000a815b80
0xfffffe000a7450a0 687a40b9 ldr w8, [x19, #0x78]
0xfffffe000a7450a4 08050011 add w8, w8, #1
0xfffffe000a7450a8 687a00b9 str w8, [x19, #0x78]
0xfffffe000a7450ac 1a000014 b #0xfffffe000a745114
0xfffffe000a7450b0 f90300b4 cbz x25, #0xfffffe000a74512c
0xfffffe000a7450b4 e0031baa mov x0, x27
0xfffffe000a7450b8 01a36397 bl #0xfffffe000802dcbc
0xfffffe000a7450bc e00313aa mov x0, x19
0xfffffe000a7450c0 6e9c0194 bl #0xfffffe000a7ac278
0xfffffe000a7450c4 600000b4 cbz x0, #0xfffffe000a7450d0
0xfffffe000a7450c8 08600091 add x8, x0, #0x18
0xfffffe000a7450cc 080139f8 ldadd x25, x8, [x8]
0xfffffe000a7450d0 e0031baa mov x0, x27
0xfffffe000a7450d4 f6a56397 bl #0xfffffe000802e8ac
0xfffffe000a7450d8 39008052 mov w25, #1
0xfffffe000a7450dc 14000014 b #0xfffffe000a74512c
0xfffffe000a7450e0 a0035af8 ldur x0, [x29, #-0x60]
0xfffffe000a7450e4 01008052 mov w1, #0
0xfffffe000a7450e8 e2031caa mov x2, x28
0xfffffe000a7450ec 03018052 mov w3, #8
0xfffffe000a7450f0 51a97597 bl #0xfffffe00084af634
0xfffffe000a7450f4 1c008052 mov w28, #0
0xfffffe000a7450f8 b90355f8 ldur x25, [x29, #-0xb0]
0xfffffe000a7450fc 0c000014 b #0xfffffe000a74512c
0xfffffe000a745100 686e4239 ldrb w8, [x19, #0x9b]
0xfffffe000a745104 88001036 tbz w8, #2, #0xfffffe000a745114
0xfffffe000a745108 e00313aa mov x0, x19
0xfffffe000a74510c 61008052 mov w1, #3
0xfffffe000a745110 28800194 bl #0xfffffe000a7a51b0
0xfffffe000a745114 684e40f9 ldr x8, [x19, #0x98]
0xfffffe000a745118 080164b2 orr x8, x8, #0x10000000
0xfffffe000a74511c 684e00f9 str x8, [x19, #0x98]
0xfffffe000a745120 e0031baa mov x0, x27
0xfffffe000a745124 f7a56397 bl #0xfffffe000802e900
0xfffffe000a745128 1c008052 mov w28, #0
0xfffffe000a74512c 7a010034 cbz w26, #0xfffffe000a745158
0xfffffe000a745130 77ca40f9 ldr x23, [x19, #0x190]
0xfffffe000a745134 1b596897 bl #0xfffffe000815b5a0
0xfffffe000a745138 ff0200eb cmp x23, x0
0xfffffe000a74513c 60000054 b.eq #0xfffffe000a745148
0xfffffe000a745140 60020691 add x0, x19, #0x180
0xfffffe000a745144 daa56397 bl #0xfffffe000802e8ac
0xfffffe000a745148 e00314aa mov x0, x20
0xfffffe000a74514c 065d0194 bl #0xfffffe000a79c564
0xfffffe000a745150 e00314aa mov x0, x20
0xfffffe000a745154 845d0194 bl #0xfffffe000a79c764
0xfffffe000a745158 d9c3ffb4 cbz x25, #0xfffffe000a7449d0
0xfffffe000a74515c 68764239 ldrb w8, [x19, #0x9d]
0xfffffe000a745160 88c31736 tbz w8, #2, #0xfffffe000a7449d0
0xfffffe000a745164 806a40f9 ldr x0, [x20, #0xd0]
0xfffffe000a745168 c20e42a9 ldp x2, x3, [x22, #0x20]
0xfffffe000a74516c e10315aa mov x1, x21
0xfffffe000a745170 04008052 mov w4, #0
0xfffffe000a745174 3d1f0394 bl #0xfffffe000a80ce68
0xfffffe000a745178 16feff17 b #0xfffffe000a7449d0
0xfffffe000a74517c dc028052 mov w28, #0x16
0xfffffe000a745180 deffff17 b #0xfffffe000a7450f8
0xfffffe000a745184 a0035af8 ldur x0, [x29, #-0x60]
0xfffffe000a745188 01008052 mov w1, #0
0xfffffe000a74518c e2031caa mov x2, x28
0xfffffe000a745190 03018052 mov w3, #8
0xfffffe000a745194 28a97597 bl #0xfffffe00084af634
0xfffffe000a745198 3c008052 mov w28, #1
0xfffffe000a74519c d7ffff17 b #0xfffffe000a7450f8

0xfffffe000a708e0c fa0300aa mov x26, x0
0xfffffe000a708e10 200e00b4 cbz x0, #0xfffffe000a708fd4
0xfffffe000a708e14 5fa701b9 str wzr, [x26, #0x1a4]
0xfffffe000a708e18 00e4006f movi v0.2d, #0000000000000000
0xfffffe000a708e1c 40438f3c stur q0, [x26, #0xf4]
0xfffffe000a708e20 40438e3c stur q0, [x26, #0xe4]
0xfffffe000a708e24 40438d3c stur q0, [x26, #0xd4]
0xfffffe000a708e28 40438c3c stur q0, [x26, #0xc4]
0xfffffe000a708e2c 40438b3c stur q0, [x26, #0xb4]
0xfffffe000a708e30 40438a3c stur q0, [x26, #0xa4]
0xfffffe000a708e34 4043893c stur q0, [x26, #0x94]
0xfffffe000a708e38 4043883c stur q0, [x26, #0x84]
0xfffffe000a708e3c 4043873c stur q0, [x26, #0x74]
0xfffffe000a708e40 4043863c stur q0, [x26, #0x64]
0xfffffe000a708e44 4043853c stur q0, [x26, #0x54]
0xfffffe000a708e48 4043843c stur q0, [x26, #0x44]
0xfffffe000a708e4c 4043833c stur q0, [x26, #0x34]
0xfffffe000a708e50 4043823c stur q0, [x26, #0x24]
0xfffffe000a708e54 4043813c stur q0, [x26, #0x14]
0xfffffe000a708e58 e8031aaa mov x8, x26
0xfffffe000a708e5c 004d803c str q0, [x8, #4]!
0xfffffe000a708e60 00010cad stp q0, q0, [x8, #0x180]
0xfffffe000a708e64 00010bad stp q0, q0, [x8, #0x160]
0xfffffe000a708e68 00010aad stp q0, q0, [x8, #0x140]
0xfffffe000a708e6c 000109ad stp q0, q0, [x8, #0x120]
0xfffffe000a708e70 000108ad stp q0, q0, [x8, #0x100]
0xfffffe000a708e74 08358052 mov w8, #0x1a8
0xfffffe000a708e78 69380090 adrp x9, #0xfffffe000ae14000
0xfffffe000a708e7c 29813791 add x9, x9, #0xde0
0xfffffe000a708e80 280128f8 ldadd x8, x8, [x9]
0xfffffe000a708e84 fa1700f9 str x26, [sp, #0x28]
0xfffffe000a708e88 68208052 mov w8, #0x103
0xfffffe000a708e8c 0835a072 movk w8, #0x1a8, lsl #16
0xfffffe000a708e90 480300b9 str w8, [x26]
0xfffffe000a708e94 40830291 add x0, x26, #0xa0
0xfffffe000a708e98 7b380090 adrp x27, #0xfffffe000ae14000
0xfffffe000a708e9c 617b46f9 ldr x1, [x27, #0xcf0]
0xfffffe000a708ea0 7c380090 adrp x28, #0xfffffe000ae14000
0xfffffe000a708ea4 827346f9 ldr x2, [x28, #0xce0]
0xfffffe000a708ea8 23916497 bl #0xfffffe000802d334
0xfffffe000a708eac 40c30591 add x0, x26, #0x170
0xfffffe000a708eb0 617b46f9 ldr x1, [x27, #0xcf0]
0xfffffe000a708eb4 827346f9 ldr x2, [x28, #0xce0]
0xfffffe000a708eb8 1f916497 bl #0xfffffe000802d334
0xfffffe000a708ebc 40030691 add x0, x26, #0x180
0xfffffe000a708ec0 617b46f9 ldr x1, [x27, #0xcf0]
0xfffffe000a708ec4 827346f9 ldr x2, [x28, #0xce0]
0xfffffe000a708ec8 1b916497 bl #0xfffffe000802d334
0xfffffe000a708ecc 40630691 add x0, x26, #0x198
0xfffffe000a708ed0 68380090 adrp x8, #0xfffffe000ae14000
0xfffffe000a708ed4 017546f9 ldr x1, [x8, #0xce8]
0xfffffe000a708ed8 827346f9 ldr x2, [x28, #0xce0]
0xfffffe000a708edc 488b6497 bl #0xfffffe000802bbfc
0xfffffe000a708ee0 484f40f9 ldr x8, [x26, #0x98]
0xfffffe000a708ee4 080154b2 orr x8, x8, #0x100000000000
0xfffffe000a708ee8 484f00f9 str x8, [x26, #0x98]

0xfffffe000a7cbcd0 08ff8352 mov w8, #0x1ff8
0xfffffe000a7cbcd4 6002088b add x0, x19, x8
0xfffffe000a7cbcd8 e17a46f9 ldr x1, [x23, #0xcf0]
0xfffffe000a7cbcdc a27246f9 ldr x2, [x21, #0xce0]
0xfffffe000a7cbce0 95856197 bl #0xfffffe000802d334
0xfffffe000a7cbce4 7f0610f9 str xzr, [x19, #0x2008]
0xfffffe000a7cbce8 08028452 mov w8, #0x2010
0xfffffe000a7cbcec 6002088b add x0, x19, x8
0xfffffe000a7cbcf0 e17a46f9 ldr x1, [x23, #0xcf0]
0xfffffe000a7cbcf4 a27246f9 ldr x2, [x21, #0xce0]
0xfffffe000a7cbcf8 8f856197 bl #0xfffffe000802d334
0xfffffe000a7cbcfc 08048452 mov w8, #0x2020
0xfffffe000a7cbd00 6002088b add x0, x19, x8
0xfffffe000a7cbd04 e17a46f9 ldr x1, [x23, #0xcf0]
0xfffffe000a7cbd08 a27246f9 ldr x2, [x21, #0xce0]
0xfffffe000a7cbd0c 8a856197 bl #0xfffffe000802d334
0xfffffe000a7cbd10 7f1a10f9 str xzr, [x19, #0x2030]
0xfffffe000a7cbd14 08078452 mov w8, #0x2038
0xfffffe000a7cbd18 6002088b add x0, x19, x8
0xfffffe000a7cbd1c e17a46f9 ldr x1, [x23, #0xcf0]
0xfffffe000a7cbd20 a27246f9 ldr x2, [x21, #0xce0]
0xfffffe000a7cbd24 84856197 bl #0xfffffe000802d334
0xfffffe000a7cbd28 7f8a01f9 str xzr, [x19, #0x310]
0xfffffe000a7cbd2c 60620c91 add x0, x19, #0x318
0xfffffe000a7cbd30 c17646f9 ldr x1, [x22, #0xce8]
0xfffffe000a7cbd34 a27246f9 ldr x2, [x21, #0xce0]
0xfffffe000a7cbd38 b17f6197 bl #0xfffffe000802bbfc
0xfffffe000a7cbd3c 7f9601f9 str xzr, [x19, #0x328]
0xfffffe000a7cbd40 60c20c91 add x0, x19, #0x330
0xfffffe000a7cbd44 c17646f9 ldr x1, [x22, #0xce8]
0xfffffe000a7cbd48 a27246f9 ldr x2, [x21, #0xce0]
0xfffffe000a7cbd4c ac7f6197 bl #0xfffffe000802bbfc
0xfffffe000a7cbd50 084d8452 mov w8, #0x2268
0xfffffe000a7cbd54 6002088b add x0, x19, x8
0xfffffe000a7cbd58 e17a46f9 ldr x1, [x23, #0xcf0]
0xfffffe000a7cbd5c a27246f9 ldr x2, [x21, #0xce0]
0xfffffe000a7cbd60 75856197 bl #0xfffffe000802d334
0xfffffe000a7cbd64 084f8452 mov w8, #0x2278
0xfffffe000a7cbd68 6002088b add x0, x19, x8
0xfffffe000a7cbd6c e17a46f9 ldr x1, [x23, #0xcf0]
0xfffffe000a7cbd70 a27246f9 ldr x2, [x21, #0xce0]
0xfffffe000a7cbd74 70856197 bl #0xfffffe000802d334
0xfffffe000a7cbd78 00e4006f movi v0.2d, #0000000000000000
0xfffffe000a7cbd7c 08518452 mov w8, #0x2288
0xfffffe000a7cbd80 606aa83c str q0, [x19, x8]
0xfffffe000a7cbd84 08538452 mov w8, #0x2298
0xfffffe000a7cbd88 606aa83c str q0, [x19, x8]
0xfffffe000a7cbd8c 7fc201f9 str xzr, [x19, #0x380]
0xfffffe000a7cbd90 7f9a0ff9 str xzr, [x19, #0x1f30]

0xfffffe000a79c710 7f2303d5 pacibsp 
0xfffffe000a79c714 f44fbea9 stp x20, x19, [sp, #-0x20]!
0xfffffe000a79c718 fd7b01a9 stp x29, x30, [sp, #0x10]
0xfffffe000a79c71c fd430091 add x29, sp, #0x10
0xfffffe000a79c720 f30300aa mov x19, x0
0xfffffe000a79c724 141850f9 ldr x20, [x0, #0x2030]
0xfffffe000a79c728 9efb6697 bl #0xfffffe000815b5a0
0xfffffe000a79c72c 9f0200eb cmp x20, x0
0xfffffe000a79c730 40010054 b.eq #0xfffffe000a79c758
0xfffffe000a79c734 08048452 mov w8, #0x2020
0xfffffe000a79c738 6002088b add x0, x19, x8
0xfffffe000a79c73c fd7b41a9 ldp x29, x30, [sp, #0x10]
0xfffffe000a79c740 f44fc2a8 ldp x20, x19, [sp], #0x20
0xfffffe000a79c744 ff2303d5 autibsp 
0xfffffe000a79c748 d0071eca eor x16, x30, x30, lsl #1
0xfffffe000a79c74c 5000f0b6 tbz x16, #0x3e, #0xfffffe000a79c754
0xfffffe000a79c750 208e38d4 brk #0xc471
0xfffffe000a79c754 5a456217 b #0xfffffe000802dcbc
0xfffffe000a79c758 fd7b41a9 ldp x29, x30, [sp, #0x10]
0xfffffe000a79c75c f44fc2a8 ldp x20, x19, [sp], #0x20
0xfffffe000a79c760 ff0f5fd6 retab 
0xfffffe000a79c764 7f2303d5 pacibsp 
0xfffffe000a79c768 f44fbea9 stp x20, x19, [sp, #-0x20]!
0xfffffe000a79c76c fd7b01a9 stp x29, x30, [sp, #0x10]
0xfffffe000a79c770 fd430091 add x29, sp, #0x10
0xfffffe000a79c774 f30300aa mov x19, x0
0xfffffe000a79c778 141850f9 ldr x20, [x0, #0x2030]
0xfffffe000a79c77c 89fb6697 bl #0xfffffe000815b5a0
0xfffffe000a79c780 9f0200eb cmp x20, x0
0xfffffe000a79c784 40010054 b.eq #0xfffffe000a79c7ac
0xfffffe000a79c788 08048452 mov w8, #0x2020
0xfffffe000a79c78c 6002088b add x0, x19, x8
0xfffffe000a79c790 fd7b41a9 ldp x29, x30, [sp, #0x10]
0xfffffe000a79c794 f44fc2a8 ldp x20, x19, [sp], #0x20
0xfffffe000a79c798 ff2303d5 autibsp 
0xfffffe000a79c79c d0071eca eor x16, x30, x30, lsl #1
0xfffffe000a79c7a0 5000f0b6 tbz x16, #0x3e, #0xfffffe000a79c7a8
0xfffffe000a79c7a4 208e38d4 brk #0xc471
0xfffffe000a79c7a8 41486217 b #0xfffffe000802e8ac
0xfffffe000a79c7ac fd7b41a9 ldp x29, x30, [sp, #0x10]
0xfffffe000a79c7b0 f44fc2a8 ldp x20, x19, [sp], #0x20
0xfffffe000a79c7b4 ff0f5fd6 retab 

0xfffffe000a79c508 7f2303d5 pacibsp 
0xfffffe000a79c50c f44fbea9 stp x20, x19, [sp, #-0x20]!
0xfffffe000a79c510 fd7b01a9 stp x29, x30, [sp, #0x10]
0xfffffe000a79c514 fd430091 add x29, sp, #0x10
0xfffffe000a79c518 08944439 ldrb w8, [x0, #0x125]
0xfffffe000a79c51c e8012836 tbz w8, #5, #0xfffffe000a79c558
0xfffffe000a79c520 f30300aa mov x19, x0
0xfffffe000a79c524 144851f9 ldr x20, [x0, #0x2290]
0xfffffe000a79c528 1efc6697 bl #0xfffffe000815b5a0
0xfffffe000a79c52c 9f0200eb cmp x20, x0
0xfffffe000a79c530 40010054 b.eq #0xfffffe000a79c558
0xfffffe000a79c534 084f8452 mov w8, #0x2278
0xfffffe000a79c538 6002088b add x0, x19, x8
0xfffffe000a79c53c fd7b41a9 ldp x29, x30, [sp, #0x10]
0xfffffe000a79c540 f44fc2a8 ldp x20, x19, [sp], #0x20
0xfffffe000a79c544 ff2303d5 autibsp 
0xfffffe000a79c548 d0071eca eor x16, x30, x30, lsl #1
0xfffffe000a79c54c 5000f0b6 tbz x16, #0x3e, #0xfffffe000a79c554
0xfffffe000a79c550 208e38d4 brk #0xc471
0xfffffe000a79c554 da456217 b #0xfffffe000802dcbc
0xfffffe000a79c558 fd7b41a9 ldp x29, x30, [sp, #0x10]
0xfffffe000a79c55c f44fc2a8 ldp x20, x19, [sp], #0x20
0xfffffe000a79c560 ff0f5fd6 retab 
0xfffffe000a79c564 7f2303d5 pacibsp 
0xfffffe000a79c568 f44fbea9 stp x20, x19, [sp, #-0x20]!
0xfffffe000a79c56c fd7b01a9 stp x29, x30, [sp, #0x10]
0xfffffe000a79c570 fd430091 add x29, sp, #0x10
0xfffffe000a79c574 08944439 ldrb w8, [x0, #0x125]
0xfffffe000a79c578 e8012836 tbz w8, #5, #0xfffffe000a79c5b4
0xfffffe000a79c57c f30300aa mov x19, x0
0xfffffe000a79c580 144851f9 ldr x20, [x0, #0x2290]
0xfffffe000a79c584 07fc6697 bl #0xfffffe000815b5a0
0xfffffe000a79c588 9f0200eb cmp x20, x0
0xfffffe000a79c58c 40010054 b.eq #0xfffffe000a79c5b4
0xfffffe000a79c590 084f8452 mov w8, #0x2278
0xfffffe000a79c594 6002088b add x0, x19, x8
0xfffffe000a79c598 fd7b41a9 ldp x29, x30, [sp, #0x10]
0xfffffe000a79c59c f44fc2a8 ldp x20, x19, [sp], #0x20
0xfffffe000a79c5a0 ff2303d5 autibsp 
0xfffffe000a79c5a4 d0071eca eor x16, x30, x30, lsl #1
0xfffffe000a79c5a8 5000f0b6 tbz x16, #0x3e, #0xfffffe000a79c5b0
0xfffffe000a79c5ac 208e38d4 brk #0xc471
0xfffffe000a79c5b0 bf486217 b #0xfffffe000802e8ac

0xfffffe000a7ac278 5f2403d5 bti c
0xfffffe000a7ac27c 08904279 ldrh w8, [x0, #0x148]
0xfffffe000a7ac280 a80100b4 cbz x8, #0xfffffe000a7ac2b4
0xfffffe000a7ac284 09008052 mov w9, #0
0xfffffe000a7ac288 0aa840f9 ldr x10, [x0, #0x150]
0xfffffe000a7ac28c 4a090091 add x10, x10, #2
0xfffffe000a7ac290 4be15f38 ldurb w11, [x10, #-2]
0xfffffe000a7ac294 7f210071 cmp w11, #8
0xfffffe000a7ac298 20010054 b.eq #0xfffffe000a7ac2bc
0xfffffe000a7ac29c 4b454078 ldrh w11, [x10], #4
0xfffffe000a7ac2a0 6b1d0011 add w11, w11, #7
0xfffffe000a7ac2a4 6b351d12 and w11, w11, #0x1fff8
0xfffffe000a7ac2a8 6901090b add w9, w11, w9
0xfffffe000a7ac2ac 080500f1 subs x8, x8, #1
0xfffffe000a7ac2b0 01ffff54 b.ne #0xfffffe000a7ac290
0xfffffe000a7ac2b4 000080d2 mov x0, #0
0xfffffe000a7ac2b8 c0035fd6 ret 
0xfffffe000a7ac2bc 08ac40f9 ldr x8, [x0, #0x158]
0xfffffe000a7ac2c0 0841298b add x8, x8, w9, uxtw
0xfffffe000a7ac2c4 49014079 ldrh w9, [x10]
0xfffffe000a7ac2c8 3fa10071 cmp w9, #0x28
0xfffffe000a7ac2cc 00019f9a csel x0, x8, xzr, eq
0xfffffe000a7ac2d0 c0035fd6 ret 

0xfffffe000a73cf88 7f2303d5 pacibsp 
0xfffffe000a73cf8c ff0302d1 sub sp, sp, #0x80
0xfffffe000a73cf90 f85f04a9 stp x24, x23, [sp, #0x40]
0xfffffe000a73cf94 f65705a9 stp x22, x21, [sp, #0x50]
0xfffffe000a73cf98 f44f06a9 stp x20, x19, [sp, #0x60]
0xfffffe000a73cf9c fd7b07a9 stp x29, x30, [sp, #0x70]
0xfffffe000a73cfa0 fdc30191 add x29, sp, #0x70
0xfffffe000a73cfa4 f50302aa mov x21, x2
0xfffffe000a73cfa8 f30301aa mov x19, x1
0xfffffe000a73cfac f40300aa mov x20, x0
0xfffffe000a73cfb0 e00301aa mov x0, x1
0xfffffe000a73cfb4 b1bc0194 bl #0xfffffe000a7ac278
0xfffffe000a73cfb8 f60300aa mov x22, x0
0xfffffe000a73cfbc 681240f9 ldr x8, [x19, #0x20]
0xfffffe000a73cfc0 1f0100f1 cmp x8, #0
0xfffffe000a73cfc4 040840fa ccmp x0, #0, #4, eq
0xfffffe000a73cfc8 c1000054 b.ne #0xfffffe000a73cfe0
0xfffffe000a73cfcc 687a4239 ldrb w8, [x19, #0x9e]
0xfffffe000a73cfd0 68021037 tbnz w8, #2, #0xfffffe000a73d01c
0xfffffe000a73cfd4 360500b4 cbz x22, #0xfffffe000a73d078
0xfffffe000a73cfd8 c80240f9 ldr x8, [x22]
0xfffffe000a73cfdc 0c000014 b #0xfffffe000a73d00c
0xfffffe000a73cfe0 ff1f00f9 str xzr, [sp, #0x38]
0xfffffe000a73cfe4 60220591 add x0, x19, #0x148
0xfffffe000a73cfe8 f7e30091 add x23, sp, #0x38
0xfffffe000a73cfec e3e30091 add x3, sp, #0x38
0xfffffe000a73cff0 a1008052 mov w1, #5
0xfffffe000a73cff4 020080d2 mov x2, #0
0xfffffe000a73cff8 04018052 mov w4, #8
0xfffffe000a73cffc f1660394 bl #0xfffffe000a816bc0
0xfffffe000a73d000 1f000071 cmp w0, #0
0xfffffe000a73d004 e802969a csel x8, x23, x22, eq
0xfffffe000a73d008 080140f9 ldr x8, [x8]
0xfffffe000a73d00c a80200f9 str x8, [x21]
0xfffffe000a73d010 687200f9 str x8, [x19, #0xe0]
0xfffffe000a73d014 a80240f9 ldr x8, [x21]
0xfffffe000a73d018 03000014 b #0xfffffe000a73d024
0xfffffe000a73d01c 687240f9 ldr x8, [x19, #0xe0]
0xfffffe000a73d020 a80200f9 str x8, [x21]
0xfffffe000a73d024 09fd77d3 lsr x9, x8, #0x37
0xfffffe000a73d028 c90100b4 cbz x9, #0xfffffe000a73d060
0xfffffe000a73d02c 093e8452 mov w9, #0x21f0
0xfffffe000a73d030 8902098b add x9, x20, x9
0xfffffe000a73d034 6a0640f9 ldr x10, [x19, #8]
0xfffffe000a73d038 0bf0ff92 mov x11, #0x7fffffffffffff
0xfffffe000a73d03c e82f02a9 stp x8, x11, [sp, #0x20]
0xfffffe000a73d040 e92b01a9 stp x9, x10, [sp, #0x10]
0xfffffe000a73d044 4891fef0 adrp x8, #0xfffffe0007968000
0xfffffe000a73d048 08513591 add x8, x8, #0xd54
0xfffffe000a73d04c 897d8552 mov w9, #0x2bec
0xfffffe000a73d050 e82700a9 stp x8, x9, [sp]
0xfffffe000a73d054 4091fef0 adrp x0, #0xfffffe0007968000
0xfffffe000a73d058 00443491 add x0, x0, #0xd11
0xfffffe000a73d05c 79ebff97 bl #0xfffffe000a737e40
0xfffffe000a73d060 fd7b47a9 ldp x29, x30, [sp, #0x70]
0xfffffe000a73d064 f44f46a9 ldp x20, x19, [sp, #0x60]
0xfffffe000a73d068 f65745a9 ldp x22, x21, [sp, #0x50]
0xfffffe000a73d06c f85f44a9 ldp x24, x23, [sp, #0x40]
0xfffffe000a73d070 ff030291 add sp, sp, #0x80
0xfffffe000a73d074 ff0f5fd6 retab 
0xfffffe000a73d078 bf0200f9 str xzr, [x21]
0xfffffe000a73d07c f9ffff17 b #0xfffffe000a73d060

0xfffffe00081d0fb0 5f2403d5 bti c
0xfffffe00081d0fb4 108c4df8 ldr x16, [x0, #0xd8]!
0xfffffe00081d0fb8 d00000b4 cbz x16, #0xfffffe00081d0fd0
0xfffffe00081d0fbc f10300aa mov x17, x0
0xfffffe00081d0fc0 f1ddfaf2 movk x17, #0xd6ef, lsl #48
0xfffffe00081d0fc4 301ac1da autda x16, x17
0xfffffe00081d0fc8 e00310aa mov x0, x16
0xfffffe00081d0fcc c0035fd6 ret 
0xfffffe00081d0fd0 000080d2 mov x0, #0
0xfffffe00081d0fd4 c0035fd6 ret 

0xfffffe00081cff4c 5f2403d5 bti c
0xfffffe00081cff50 007c44f9 ldr x0, [x0, #0x8f8]
0xfffffe00081cff54 c0035fd6 ret 

0xfffffe00081cff58 7f2303d5 pacibsp 
0xfffffe00081cff5c f657bda9 stp x22, x21, [sp, #-0x30]!
0xfffffe00081cff60 f44f01a9 stp x20, x19, [sp, #0x10]
0xfffffe00081cff64 fd7b02a9 stp x29, x30, [sp, #0x20]
0xfffffe00081cff68 fd830091 add x29, sp, #0x20
0xfffffe00081cff6c f50301aa mov x21, x1
0xfffffe00081cff70 f40300aa mov x20, x0
0xfffffe00081cff74 080080d2 mov x8, #0
0xfffffe00081cff78 93d038d5 mrs x19, tpidr_el1
0xfffffe00081cff7c 69a244b9 ldr w9, [x19, #0x4a0]
0xfffffe00081cff80 16800091 add x22, x0, #0x20
0xfffffe00081cff84 c97ee8c8 casa x8, x9, [x22]
0xfffffe00081cff88 1f0100f1 cmp x8, #0
0xfffffe00081cff8c 61010054 b.ne #0xfffffe00081cffb8
0xfffffe00081cff90 957e04f9 str x21, [x20, #0x8f8]
0xfffffe00081cff94 68a244b9 ldr w8, [x19, #0x4a0]
0xfffffe00081cff98 e20308aa mov x2, x8
0xfffffe00081cff9c dffea288 casl w2, wzr, [x22]
0xfffffe00081cffa0 5f00086b cmp w2, w8
0xfffffe00081cffa4 41010054 b.ne #0xfffffe00081cffcc
0xfffffe00081cffa8 fd7b42a9 ldp x29, x30, [sp, #0x20]
0xfffffe00081cffac f44f41a9 ldp x20, x19, [sp, #0x10]
0xfffffe00081cffb0 f657c3a8 ldp x22, x21, [sp], #0x30
0xfffffe00081cffb4 ff0f5fd6 retab 
0xfffffe00081cffb8 80620091 add x0, x20, #0x18
0xfffffe00081cffbc e10313aa mov x1, x19
0xfffffe00081cffc0 02008052 mov w2, #0
0xfffffe00081cffc4 756ff997 bl #0xfffffe000802bd98
0xfffffe00081cffc8 f2ffff17 b #0xfffffe00081cff90
0xfffffe00081cffcc 80620091 add x0, x20, #0x18
0xfffffe00081cffd0 e10313aa mov x1, x19
0xfffffe00081cffd4 fd7b42a9 ldp x29, x30, [sp, #0x20]
0xfffffe00081cffd8 f44f41a9 ldp x20, x19, [sp, #0x10]
0xfffffe00081cffdc f657c3a8 ldp x22, x21, [sp], #0x30
0xfffffe00081cffe0 ff2303d5 autibsp 
0xfffffe00081cffe4 8772f917 b #0xfffffe000802ca00

0xfffffe00081d10b0 5f2403d5 bti c
0xfffffe00081d10b4 007040f9 ldr x0, [x0, #0xe0]
0xfffffe00081d10b8 c0035fd6 ret 

0xfffffe00081d1134 7f2303d5 pacibsp 
0xfffffe00081d1138 f657bda9 stp x22, x21, [sp, #-0x30]!
0xfffffe00081d113c f44f01a9 stp x20, x19, [sp, #0x10]
0xfffffe00081d1140 fd7b02a9 stp x29, x30, [sp, #0x20]
0xfffffe00081d1144 fd830091 add x29, sp, #0x20
0xfffffe00081d1148 f40300aa mov x20, x0
0xfffffe00081d114c 080080d2 mov x8, #0
0xfffffe00081d1150 93d038d5 mrs x19, tpidr_el1
0xfffffe00081d1154 69a244b9 ldr w9, [x19, #0x4a0]
0xfffffe00081d1158 6aaa41b9 ldr w10, [x19, #0x1a8]
0xfffffe00081d115c 4a050011 add w10, w10, #1
0xfffffe00081d1160 6aaa01b9 str w10, [x19, #0x1a8]
0xfffffe00081d1164 290564b2 orr x9, x9, #0x30000000
0xfffffe00081d1168 15200091 add x21, x0, #8
0xfffffe00081d116c a97ee8c8 casa x8, x9, [x21]
0xfffffe00081d1170 1f0100f1 cmp x8, #0
0xfffffe00081d1174 c1010054 b.ne #0xfffffe00081d11ac
0xfffffe00081d1178 96b24079 ldrh w22, [x20, #0x58]
0xfffffe00081d117c 68a244b9 ldr w8, [x19, #0x4a0]
0xfffffe00081d1180 e20308aa mov x2, x8
0xfffffe00081d1184 bffea288 casl w2, wzr, [x21]
0xfffffe00081d1188 5f00086b cmp w2, w8
0xfffffe00081d118c a1010054 b.ne #0xfffffe00081d11c0
0xfffffe00081d1190 88028052 mov w8, #0x14
0xfffffe00081d1194 df02086a tst w22, w8
0xfffffe00081d1198 e0079f1a cset w0, ne
0xfffffe00081d119c fd7b42a9 ldp x29, x30, [sp, #0x20]
0xfffffe00081d11a0 f44f41a9 ldp x20, x19, [sp, #0x10]
0xfffffe00081d11a4 f657c3a8 ldp x22, x21, [sp], #0x30
0xfffffe00081d11a8 ff0f5fd6 retab 
0xfffffe00081d11ac e00314aa mov x0, x20
0xfffffe00081d11b0 e10313aa mov x1, x19
0xfffffe00081d11b4 22008052 mov w2, #1
0xfffffe00081d11b8 f86af997 bl #0xfffffe000802bd98
0xfffffe00081d11bc efffff17 b #0xfffffe00081d1178
0xfffffe00081d11c0 e00314aa mov x0, x20
0xfffffe00081d11c4 e10313aa mov x1, x19
0xfffffe00081d11c8 0e6ef997 bl #0xfffffe000802ca00
0xfffffe00081d11cc f1ffff17 b #0xfffffe00081d1190

0xfffffe00081d1104 5f2403d5 bti c
0xfffffe00081d1108 085440b9 ldr w8, [x0, #0x54]
0xfffffe00081d110c 00411053 ubfx w0, w8, #0x10, #1
0xfffffe00081d1110 c0035fd6 ret 

0xfffffe000802d334 7f2303d5 pacibsp 
0xfffffe000802d338 fd7bbfa9 stp x29, x30, [sp, #-0x10]!
0xfffffe000802d33c fd030091 mov x29, sp
0xfffffe000802d340 28cdff90 adrp x8, #0xfffffe00079d1000
0xfffffe000802d344 08013391 add x8, x8, #0xcc0
0xfffffe000802d348 5f0000f1 cmp x2, #0
0xfffffe000802d34c 0801829a csel x8, x8, x2, eq
0xfffffe000802d350 080140b9 ldr w8, [x8]
0xfffffe000802d354 087d0f53 lsr w8, w8, #0xf
0xfffffe000802d358 08011f12 and w8, w8, #2
0xfffffe000802d35c 49088052 mov w9, #0x42
0xfffffe000802d360 0801094a eor w8, w8, w9
0xfffffe000802d364 097fff90 adrp x9, #0xfffffe000700d000
0xfffffe000802d368 200945fd ldr d0, [x9, #0xa10]
0xfffffe000802d36c 000000fd str d0, [x0]
0xfffffe000802d370 1f100079 strh wzr, [x0, #8]
0xfffffe000802d374 08140079 strh w8, [x0, #0xa]
0xfffffe000802d378 1f0c00b9 str wzr, [x0, #0xc]
0xfffffe000802d37c 29500091 add x9, x1, #0x14
0xfffffe000802d380 28008052 mov w8, #1
0xfffffe000802d384 290128b8 ldadd w8, w9, [x9]
0xfffffe000802d388 290440b9 ldr w9, [x1, #4]
0xfffffe000802d38c c900f836 tbz w9, #0x1f, #0xfffffe000802d3a4
0xfffffe000802d390 280028b8 ldadd w8, w8, [x1]
0xfffffe000802d394 e9130432 mov w9, #-0xfffffff
0xfffffe000802d398 0801090b add w8, w8, w9
0xfffffe000802d39c 1f01096b cmp w8, w9
0xfffffe000802d3a0 69000054 b.ls #0xfffffe000802d3ac
0xfffffe000802d3a4 fd7bc1a8 ldp x29, x30, [sp], #0x10
0xfffffe000802d3a8 ff0f5fd6 retab 
0xfffffe000802d3ac e00301aa mov x0, x1
0xfffffe000802d3b0 622b1c94 bl #0xfffffe0008738138

0xfffffe000802bbfc 7f2303d5 pacibsp 
0xfffffe000802bc00 fd7bbfa9 stp x29, x30, [sp, #-0x10]!
0xfffffe000802bc04 fd030091 mov x29, sp
0xfffffe000802bc08 280440b9 ldr w8, [x1, #4]
0xfffffe000802bc0c 0940a452 mov w9, #0x22000000
0xfffffe000802bc10 09200029 stp w9, w8, [x0]
0xfffffe000802bc14 1f0400f9 str xzr, [x0, #8]
0xfffffe000802bc18 29400091 add x9, x1, #0x10
0xfffffe000802bc1c 28008052 mov w8, #1
0xfffffe000802bc20 290128b8 ldadd w8, w9, [x9]
0xfffffe000802bc24 290440b9 ldr w9, [x1, #4]
0xfffffe000802bc28 c900f836 tbz w9, #0x1f, #0xfffffe000802bc40
0xfffffe000802bc2c 280028b8 ldadd w8, w8, [x1]
0xfffffe000802bc30 e9130432 mov w9, #-0xfffffff
0xfffffe000802bc34 0801090b add w8, w8, w9
0xfffffe000802bc38 1f01096b cmp w8, w9
0xfffffe000802bc3c 69000054 b.ls #0xfffffe000802bc48
0xfffffe000802bc40 fd7bc1a8 ldp x29, x30, [sp], #0x10
0xfffffe000802bc44 ff0f5fd6 retab 
0xfffffe000802bc48 e00301aa mov x0, x1
0xfffffe000802bc4c 3b311c94 bl #0xfffffe0008738138

0xfffffe0007fc0c00 7f2303d5 pacibsp 
0xfffffe0007fc0c04 fd7bbfa9 stp x29, x30, [sp, #-0x10]!
0xfffffe0007fc0c08 fd030091 mov x29, sp
0xfffffe0007fc0c0c e20301aa mov x2, x1
0xfffffe0007fc0c10 210001ca eor x1, x1, x1
0xfffffe0007fc0c14 e30300aa mov x3, x0
0xfffffe0007fc0c18 5f0002f1 cmp x2, #0x80
0xfffffe0007fc0c1c 23070054 b.lo #0xfffffe0007fc0d00
0xfffffe0007fc0c20 010400a9 stp x1, x1, [x0]
0xfffffe0007fc0c24 010401a9 stp x1, x1, [x0, #0x10]
0xfffffe0007fc0c28 010402a9 stp x1, x1, [x0, #0x20]
0xfffffe0007fc0c2c 010403a9 stp x1, x1, [x0, #0x30]
0xfffffe0007fc0c30 03000191 add x3, x0, #0x40
0xfffffe0007fc0c34 63e47a92 and x3, x3, #0xffffffffffffffc0
0xfffffe0007fc0c38 4200008b add x2, x2, x0
0xfffffe0007fc0c3c 64000191 add x4, x3, #0x40
0xfffffe0007fc0c40 420004eb subs x2, x2, x4
0xfffffe0007fc0c44 a9000054 b.ls #0xfffffe0007fc0c58
0xfffffe0007fc0c48 23740bd5 dc zva, x3
0xfffffe0007fc0c4c 63000191 add x3, x3, #0x40
0xfffffe0007fc0c50 420001f1 subs x2, x2, #0x40
0xfffffe0007fc0c54 a8ffff54 b.hi #0xfffffe0007fc0c48
0xfffffe0007fc0c58 6300028b add x3, x3, x2
0xfffffe0007fc0c5c 610400a9 stp x1, x1, [x3]
0xfffffe0007fc0c60 610401a9 stp x1, x1, [x3, #0x10]
0xfffffe0007fc0c64 610402a9 stp x1, x1, [x3, #0x20]
0xfffffe0007fc0c68 610403a9 stp x1, x1, [x3, #0x30]
0xfffffe0007fc0c6c bf030091 mov sp, x29
0xfffffe0007fc0c70 fd7bc1a8 ldp x29, x30, [sp], #0x10
0xfffffe0007fc0c74 ff0f5fd6 retab 
0xfffffe0007fc0c78 1f2003d5 nop 
0xfffffe0007fc0c7c 1f2003d5 nop 

0xfffffe000818ddc8 7f2303d5 pacibsp 
0xfffffe000818ddcc ff8300d1 sub sp, sp, #0x20
0xfffffe000818ddd0 fd7b01a9 stp x29, x30, [sp, #0x10]
0xfffffe000818ddd4 fd430091 add x29, sp, #0x10
0xfffffe000818ddd8 ff0300f9 str xzr, [sp]
0xfffffe000818dddc 070080d2 mov x7, #0
0xfffffe000818dde0 04000094 bl #0xfffffe000818ddf0
0xfffffe000818dde4 fd7b41a9 ldp x29, x30, [sp, #0x10]
0xfffffe000818dde8 ff830091 add sp, sp, #0x20
0xfffffe000818ddec ff0f5fd6 retab 

0xfffffe000818ddf0 7f2303d5 pacibsp 
0xfffffe000818ddf4 ffc301d1 sub sp, sp, #0x70
0xfffffe000818ddf8 fa6702a9 stp x26, x25, [sp, #0x20]
0xfffffe000818ddfc f85f03a9 stp x24, x23, [sp, #0x30]
0xfffffe000818de00 f65704a9 stp x22, x21, [sp, #0x40]
0xfffffe000818de04 f44f05a9 stp x20, x19, [sp, #0x50]
0xfffffe000818de08 fd7b06a9 stp x29, x30, [sp, #0x60]
0xfffffe000818de0c fd830191 add x29, sp, #0x60
0xfffffe000818de10 df000072 tst w6, #1
0xfffffe000818de14 09828052 mov w9, #0x410
0xfffffe000818de18 8a828052 mov w10, #0x414
0xfffffe000818de1c 4901891a csel w9, w10, w9, eq
0xfffffe000818de20 9f040071 cmp w4, #1
0xfffffe000818de24 ab0a0054 b.lt #0xfffffe000818df78
0xfffffe000818de28 e80304aa mov x8, x4
0xfffffe000818de2c f40302aa mov x20, x2
0xfffffe000818de30 f30301aa mov x19, x1
0xfffffe000818de34 f70300aa mov x23, x0
0xfffffe000818de38 ca7c0553 lsr w10, w6, #5
0xfffffe000818de3c cb7c0653 lsr w11, w6, #6
0xfffffe000818de40 cc741e53 lsl w12, w6, #2
0xfffffe000818de44 8c011d12 and w12, w12, #8
0xfffffe000818de48 6c011533 bfi w12, w11, #0xb, #1
0xfffffe000818de4c 4c011033 bfi w12, w10, #0x10, #1
0xfffffe000818de50 8901092a orr w9, w12, w9
0xfffffe000818de54 38011d52 eor w24, w9, #8
0xfffffe000818de58 e90300aa mov x9, x0
0xfffffe000818de5c 308d4df8 ldr x16, [x9, #0xd8]!
0xfffffe000818de60 f10309aa mov x17, x9
0xfffffe000818de64 f1ddfaf2 movk x17, #0xd6ef, lsl #48
0xfffffe000818de68 301ac1da autda x16, x17
0xfffffe000818de6c 09c24139 ldrb w9, [x16, #0x70]
0xfffffe000818de70 09050037 tbnz w9, #0, #0xfffffe000818df10
0xfffffe000818de74 1f350072 tst w8, #0x3fff
0xfffffe000818de78 81060054 b.ne #0xfffffe000818df48
0xfffffe000818de7c f50303aa mov x21, x3
0xfffffe000818de80 69384192 and x9, x3, #0x8000000000003fff
0xfffffe000818de84 290600b5 cbnz x9, #0xfffffe000818df48
0xfffffe000818de88 a90015eb subs x9, x5, x21
0xfffffe000818de8c ed050054 b.le #0xfffffe000818df48
0xfffffe000818de90 f60307aa mov x22, x7
0xfffffe000818de94 ba0b40f9 ldr x26, [x29, #0x10]
0xfffffe000818de98 3f4128eb cmp x9, w8, uxtw
0xfffffe000818de9c 19c1891a csel w25, w8, w9, gt
0xfffffe000818dea0 e9ff8752 mov w9, #0x3fff
0xfffffe000818dea4 2903090b add w9, w25, w9
0xfffffe000818dea8 29451212 and w9, w9, #0xffffc000
0xfffffe000818deac 3f01086b cmp w9, w8
0xfffffe000818deb0 aa010054 b.ge #0xfffffe000818dee4
0xfffffe000818deb4 98011836 tbz w24, #3, #0xfffffe000818dee4
0xfffffe000818deb8 2101140b add w1, w9, w20
0xfffffe000818debc 0201094b sub w2, w8, w9
0xfffffe000818dec0 ff1f00b9 str wzr, [sp, #0x1c]
0xfffffe000818dec4 e4730091 add x4, sp, #0x1c
0xfffffe000818dec8 e00313aa mov x0, x19
0xfffffe000818decc 03058052 mov w3, #0x28
0xfffffe000818ded0 a1c7fd97 bl #0xfffffe00080ffd54
0xfffffe000818ded4 e81f40b9 ldr w8, [sp, #0x1c]
0xfffffe000818ded8 68000034 cbz w8, #0xfffffe000818dee4
0xfffffe000818dedc e00313aa mov x0, x19
0xfffffe000818dee0 f2adfd97 bl #0xfffffe00080f96a8
0xfffffe000818dee4 e203142a mov w2, w20
0xfffffe000818dee8 f66b00a9 stp x22, x26, [sp]
0xfffffe000818deec e00317aa mov x0, x23
0xfffffe000818def0 e10313aa mov x1, x19
0xfffffe000818def4 e30315aa mov x3, x21
0xfffffe000818def8 e40319aa mov x4, x25
0xfffffe000818defc e50318aa mov x5, x24
0xfffffe000818df00 060080d2 mov x6, #0
0xfffffe000818df04 070080d2 mov x7, #0
0xfffffe000818df08 24000094 bl #0xfffffe000818df98
0xfffffe000818df0c 1c000014 b #0xfffffe000818df7c
0xfffffe000818df10 98011836 tbz w24, #3, #0xfffffe000818df40
0xfffffe000818df14 ff1700b9 str wzr, [sp, #0x14]
0xfffffe000818df18 e4530091 add x4, sp, #0x14
0xfffffe000818df1c e00313aa mov x0, x19
0xfffffe000818df20 e10314aa mov x1, x20
0xfffffe000818df24 e20308aa mov x2, x8
0xfffffe000818df28 03058052 mov w3, #0x28
0xfffffe000818df2c 8ac7fd97 bl #0xfffffe00080ffd54
0xfffffe000818df30 e81740b9 ldr w8, [sp, #0x14]
0xfffffe000818df34 68000034 cbz w8, #0xfffffe000818df40
0xfffffe000818df38 e00313aa mov x0, x19
0xfffffe000818df3c dbadfd97 bl #0xfffffe00080f96a8
0xfffffe000818df40 c0038052 mov w0, #0x1e
0xfffffe000818df44 0e000014 b #0xfffffe000818df7c
0xfffffe000818df48 98011836 tbz w24, #3, #0xfffffe000818df78
0xfffffe000818df4c ff1b00b9 str wzr, [sp, #0x18]
0xfffffe000818df50 e4630091 add x4, sp, #0x18
0xfffffe000818df54 e00313aa mov x0, x19
0xfffffe000818df58 e10314aa mov x1, x20
0xfffffe000818df5c e20308aa mov x2, x8
0xfffffe000818df60 03058052 mov w3, #0x28
0xfffffe000818df64 7cc7fd97 bl #0xfffffe00080ffd54
0xfffffe000818df68 e81b40b9 ldr w8, [sp, #0x18]
0xfffffe000818df6c 68000034 cbz w8, #0xfffffe000818df78
0xfffffe000818df70 e00313aa mov x0, x19
0xfffffe000818df74 cdadfd97 bl #0xfffffe00080f96a8
0xfffffe000818df78 c0028052 mov w0, #0x16
0xfffffe000818df7c fd7b46a9 ldp x29, x30, [sp, #0x60]
0xfffffe000818df80 f44f45a9 ldp x20, x19, [sp, #0x50]
0xfffffe000818df84 f65744a9 ldp x22, x21, [sp, #0x40]
0xfffffe000818df88 f85f43a9 ldp x24, x23, [sp, #0x30]
0xfffffe000818df8c fa6742a9 ldp x26, x25, [sp, #0x20]
0xfffffe000818df90 ffc30191 add sp, sp, #0x70
0xfffffe000818df94 ff0f5fd6 retab 

0xfffffe000818df98 7f2303d5 pacibsp 
0xfffffe000818df9c ff8306d1 sub sp, sp, #0x1a0
0xfffffe000818dfa0 fc6f14a9 stp x28, x27, [sp, #0x140]
0xfffffe000818dfa4 fa6715a9 stp x26, x25, [sp, #0x150]
0xfffffe000818dfa8 f85f16a9 stp x24, x23, [sp, #0x160]
0xfffffe000818dfac f65717a9 stp x22, x21, [sp, #0x170]
0xfffffe000818dfb0 f44f18a9 stp x20, x19, [sp, #0x180]
0xfffffe000818dfb4 fd7b19a9 stp x29, x30, [sp, #0x190]
0xfffffe000818dfb8 fd430691 add x29, sp, #0x190
0xfffffe000818dfbc e73b00f9 str x7, [sp, #0x70]
0xfffffe000818dfc0 f90306aa mov x25, x6
0xfffffe000818dfc4 f80305aa mov x24, x5
0xfffffe000818dfc8 fc0304aa mov x28, x4
0xfffffe000818dfcc fa0303aa mov x26, x3
0xfffffe000818dfd0 f60302aa mov x22, x2
0xfffffe000818dfd4 e16300f9 str x1, [sp, #0xc0]
0xfffffe000818dfd8 a00314f8 stur x0, [x29, #-0xc0]
0xfffffe000818dfdc bf0315f8 stur xzr, [x29, #-0xb0]
0xfffffe000818dfe0 9f104071 cmp w4, #4, lsl #12
0xfffffe000818dfe4 4d000054 b.le #0xfffffe000818dfec
0xfffffe000818dfe8 598b00b5 cbnz x25, #0xfffffe000818f150
0xfffffe000818dfec b40354f8 ldur x20, [x29, #-0xc0]
0xfffffe000818dff0 908e4df8 ldr x16, [x20, #0xd8]!
0xfffffe000818dff4 d00000b4 cbz x16, #0xfffffe000818e00c
0xfffffe000818dff8 f10314aa mov x17, x20
0xfffffe000818dffc f1ddfaf2 movk x17, #0xd6ef, lsl #48
0xfffffe000818e000 301ac1da autda x16, x17
0xfffffe000818e004 fb0310aa mov x27, x16
0xfffffe000818e008 02000014 b #0xfffffe000818e010
0xfffffe000818e00c 1b0080d2 mov x27, #0
0xfffffe000818e010 08208252 mov w8, #0x1100
0xfffffe000818e014 f5031caa mov x21, x28
0xfffffe000818e018 1f03086a tst w24, w8
0xfffffe000818e01c 61010054 b.ne #0xfffffe000818e048
0xfffffe000818e020 681f49b9 ldr w8, [x27, #0x91c]
0xfffffe000818e024 f5031caa mov x21, x28
0xfffffe000818e028 1f090071 cmp w8, #2
0xfffffe000818e02c e3000054 b.lo #0xfffffe000818e048
0xfffffe000818e030 c8360012 and w8, w22, #0x3fff
0xfffffe000818e034 e9ff8752 mov w9, #0x3fff
0xfffffe000818e038 8a03080b add w10, w28, w8
0xfffffe000818e03c 4901090b add w9, w10, w9
0xfffffe000818e040 29451212 and w9, w9, #0xffffc000
0xfffffe000818e044 3501084b sub w21, w9, w8
0xfffffe000818e048 1f031872 tst w24, #0x100
0xfffffe000818e04c 08028052 mov w8, #0x10
0xfffffe000818e050 09018052 mov w9, #8
0xfffffe000818e054 2801881a csel w8, w9, w8, eq
0xfffffe000818e058 e88b00b9 str w8, [sp, #0x88]
0xfffffe000818e05c f8000037 tbnz w24, #0, #0xfffffe000818e078
0xfffffe000818e060 08008052 mov w8, #0
0xfffffe000818e064 770749b9 ldr w23, [x27, #0x904]
0xfffffe000818e068 690f49b9 ldr w9, [x27, #0x90c]
0xfffffe000818e06c e96f00b9 str w9, [sp, #0x6c]
0xfffffe000818e070 53008052 mov w19, #2
0xfffffe000818e074 20000014 b #0xfffffe000818e0f4
0xfffffe000818e078 770349b9 ldr w23, [x27, #0x900]
0xfffffe000818e07c 680b49b9 ldr w8, [x27, #0x908]
0xfffffe000818e080 e86f00b9 str w8, [sp, #0x6c]
0xfffffe000818e084 58033836 tbz w24, #7, #0xfffffe000818e0ec
0xfffffe000818e088 68db4139 ldrb w8, [x27, #0x76]
0xfffffe000818e08c 08032837 tbnz w8, #5, #0xfffffe000818e0ec
0xfffffe000818e090 084d01f0 adrp x8, #0xfffffe000ab31000
0xfffffe000818e094 08c10091 add x8, x8, #0x30
0xfffffe000818e098 a90354f8 ldur x9, [x29, #-0xc0]
0xfffffe000818e09c a82736a9 stp x8, x9, [x29, #-0xa0]
0xfffffe000818e0a0 ba0317f8 stur x26, [x29, #-0x90]
0xfffffe000818e0a4 00e4006f movi v0.2d, #0000000000000000
0xfffffe000818e0a8 a083973c stur q0, [x29, #-0x88]
0xfffffe000818e0ac a8c302d1 sub x8, x29, #0xb0
0xfffffe000818e0b0 a88318f8 stur x8, [x29, #-0x78]
0xfffffe000818e0b4 a003993c stur q0, [x29, #-0x70]
0xfffffe000818e0b8 68c7ff90 adrp x8, #0xfffffe0007a7a000
0xfffffe000818e0bc 08c10291 add x8, x8, #0xb0
0xfffffe000818e0c0 a8031af8 stur x8, [x29, #-0x60]
0xfffffe000818e0c4 286940f9 ldr x8, [x9, #0xd0]
0xfffffe000818e0c8 094d01f0 adrp x9, #0xfffffe000ab31000
0xfffffe000818e0cc 293180b9 ldrsw x9, [x9, #0x30]
0xfffffe000818e0d0 087969f8 ldr x8, [x8, x9, lsl #3]
0xfffffe000818e0d4 a08302d1 sub x0, x29, #0xa0
0xfffffe000818e0d8 510f86d2 mov x17, #0x307a
0xfffffe000818e0dc 11093fd7 blraa x8, x17
0xfffffe000818e0e0 1fb40071 cmp w0, #0x2d
0xfffffe000818e0e4 610a0054 b.ne #0xfffffe000818e230
0xfffffe000818e0e8 bf0315f8 stur xzr, [x29, #-0xb0]
0xfffffe000818e0ec 33008052 mov w19, #1
0xfffffe000818e0f0 28008052 mov w8, #1
0xfffffe000818e0f4 f3ab00b9 str w19, [sp, #0xa8]
0xfffffe000818e0f8 f30308aa mov x19, x8
0xfffffe000818e0fc e8461272 ands w8, w23, #0xffffc000
0xfffffe000818e100 09008852 mov w9, #0x4000
0xfffffe000818e104 2801881a csel w8, w9, w8, eq
0xfffffe000818e108 e8b300b9 str w8, [sp, #0xb0]
0xfffffe000818e10c 78005037 tbnz w24, #0xa, #0xfffffe000818e118
0xfffffe000818e110 ff4300b9 str wzr, [sp, #0x40]
0xfffffe000818e114 6c000014 b #0xfffffe000818e2c4
0xfffffe000818e118 58032037 tbnz w24, #4, #0xfffffe000818e180
0xfffffe000818e11c 900240f9 ldr x16, [x20]
0xfffffe000818e120 f00100b4 cbz x16, #0xfffffe000818e15c
0xfffffe000818e124 f10314aa mov x17, x20
0xfffffe000818e128 f1ddfaf2 movk x17, #0xd6ef, lsl #48
0xfffffe000818e12c 301ac1da autda x16, x17
0xfffffe000818e130 300900b4 cbz x16, #0xfffffe000818e254
0xfffffe000818e134 00ce44f9 ldr x0, [x16, #0x998]
0xfffffe000818e138 600100b5 cbnz x0, #0xfffffe000818e164
0xfffffe000818e13c 088a49b9 ldr w8, [x16, #0x988]
0xfffffe000818e140 09328052 mov w9, #0x190
0xfffffe000818e144 ca4f0190 adrp x10, #0xfffffe000ab86000
0xfffffe000818e148 4a012e91 add x10, x10, #0xb80
0xfffffe000818e14c 0029099b madd x0, x8, x9, x10
0xfffffe000818e150 088841b9 ldr w8, [x0, #0x188]
0xfffffe000818e154 c8000035 cbnz w8, #0xfffffe000818e16c
0xfffffe000818e158 08000014 b #0xfffffe000818e178
0xfffffe000818e15c e04f01d0 adrp x0, #0xfffffe000ab8c000
0xfffffe000818e160 00c03791 add x0, x0, #0xdf0
0xfffffe000818e164 088841b9 ldr w8, [x0, #0x188]
0xfffffe000818e168 88000034 cbz w8, #0xfffffe000818e178
0xfffffe000818e16c 88d038d5 mrs x8, tpidr_el1
0xfffffe000818e170 08655b39 ldrb w8, [x8, #0x6d9]
0xfffffe000818e174 68000034 cbz w8, #0xfffffe000818e180
0xfffffe000818e178 088441b9 ldr w8, [x0, #0x184]
0xfffffe000818e17c 08040034 cbz w8, #0xfffffe000818e1fc
0xfffffe000818e180 900240f9 ldr x16, [x20]
0xfffffe000818e184 f10314aa mov x17, x20
0xfffffe000818e188 f1ddfaf2 movk x17, #0xd6ef, lsl #48
0xfffffe000818e18c 301ac1da autda x16, x17
0xfffffe000818e190 b8004037 tbnz w24, #8, #0xfffffe000818e1a4
0xfffffe000818e194 082e49b9 ldr w8, [x16, #0x92c]
0xfffffe000818e198 e8000034 cbz w8, #0xfffffe000818e1b4
0xfffffe000818e19c 29008052 mov w9, #1
0xfffffe000818e1a0 38000014 b #0xfffffe000818e280
0xfffffe000818e1a4 082649b9 ldr w8, [x16, #0x924]
0xfffffe000818e1a8 096d1c53 lsl w9, w8, #4
0xfffffe000818e1ac 2801084b sub w8, w9, w8
0xfffffe000818e1b0 44000014 b #0xfffffe000818e2c0
0xfffffe000818e1b4 080e49b9 ldr w8, [x16, #0x90c]
0xfffffe000818e1b8 090649b9 ldr w9, [x16, #0x904]
0xfffffe000818e1bc 0a008252 mov w10, #0x1000
0xfffffe000818e1c0 1f054071 cmp w8, #1, lsl #12
0xfffffe000818e1c4 08318a1a csel w8, w8, w10, lo
0xfffffe000818e1c8 08451253 lsl w8, w8, #0xe
0xfffffe000818e1cc 1f01096b cmp w8, w9
0xfffffe000818e1d0 0831891a csel w8, w8, w9, lo
0xfffffe000818e1d4 09311212 and w9, w8, #0x7ffc000
0xfffffe000818e1d8 0a02a052 mov w10, #0x100000
0xfffffe000818e1dc 1f014471 cmp w8, #0x100, lsl #12
0xfffffe000818e1e0 4831891a csel w8, w10, w9, lo
0xfffffe000818e1e4 09fe44f9 ldr x9, [x16, #0x9f8]
0xfffffe000818e1e8 090400b4 cbz x9, #0xfffffe000818e268
0xfffffe000818e1ec 2a0140b9 ldr w10, [x9]
0xfffffe000818e1f0 ca030034 cbz w10, #0xfffffe000818e268
0xfffffe000818e1f4 292140b9 ldr w9, [x9, #0x20]
0xfffffe000818e1f8 1e000014 b #0xfffffe000818e270
0xfffffe000818e1fc 010080d2 mov x1, #0
0xfffffe000818e200 020080d2 mov x2, #0
0xfffffe000818e204 02530194 bl #0xfffffe00081e2e0c
0xfffffe000818e208 c0fbff34 cbz w0, #0xfffffe000818e180
0xfffffe000818e20c 880240f9 ldr x8, [x20]
0xfffffe000818e210 686e00b4 cbz x8, #0xfffffe000818efdc
0xfffffe000818e214 f00308aa mov x16, x8
0xfffffe000818e218 f10314aa mov x17, x20
0xfffffe000818e21c f1ddfaf2 movk x17, #0xd6ef, lsl #48
0xfffffe000818e220 301ac1da autda x16, x17
0xfffffe000818e224 09fe44f9 ldr x9, [x16, #0x9f8]
0xfffffe000818e228 096e00b5 cbnz x9, #0xfffffe000818efe8
0xfffffe000818e22c 73030014 b #0xfffffe000818eff8
0xfffffe000818e230 a80355f8 ldur x8, [x29, #-0xb0]
0xfffffe000818e234 1f000071 cmp w0, #0
0xfffffe000818e238 040940fa ccmp x8, #0, #4, eq
0xfffffe000818e23c a16b0054 b.ne #0xfffffe000818efb0
0xfffffe000818e240 33008052 mov w19, #1
0xfffffe000818e244 68f5ffb4 cbz x8, #0xfffffe000818e0f0
0xfffffe000818e248 28018052 mov w8, #9
0xfffffe000818e24c e8ab00b9 str w8, [sp, #0xa8]
0xfffffe000818e250 abffff17 b #0xfffffe000818e0fc
0xfffffe000818e254 e04f01d0 adrp x0, #0xfffffe000ab8c000
0xfffffe000818e258 00c03791 add x0, x0, #0xdf0
0xfffffe000818e25c 088841b9 ldr w8, [x0, #0x188]
0xfffffe000818e260 68f8ff35 cbnz w8, #0xfffffe000818e16c
0xfffffe000818e264 c5ffff17 b #0xfffffe000818e178
0xfffffe000818e268 097640b9 ldr w9, [x16, #0x74]
0xfffffe000818e26c 295d1753 ubfx w9, w9, #0x17, #1
0xfffffe000818e270 4a008052 mov w10, #2
0xfffffe000818e274 cb008052 mov w11, #6
0xfffffe000818e278 3f010071 cmp w9, #0
0xfffffe000818e27c 69018a1a csel w9, w11, w10, eq
0xfffffe000818e280 eab340b9 ldr w10, [sp, #0xb0]
0xfffffe000818e284 5f01086b cmp w10, w8
0xfffffe000818e288 4a31881a csel w10, w10, w8, lo
0xfffffe000818e28c bf020a6b cmp w21, w10
0xfffffe000818e290 aa328a1a csel w10, w21, w10, lo
0xfffffe000818e294 2b110011 add w11, w9, #4
0xfffffe000818e298 1f031172 tst w24, #0x8000
0xfffffe000818e29c 29018b1a csel w9, w9, w11, eq
0xfffffe000818e2a0 0b2649b9 ldr w11, [x16, #0x924]
0xfffffe000818e2a4 6c6d1c53 lsl w12, w11, #4
0xfffffe000818e2a8 287d081b mul w8, w9, w8
0xfffffe000818e2ac 0809ca1a udiv w8, w8, w10
0xfffffe000818e2b0 08050051 sub w8, w8, #1
0xfffffe000818e2b4 89010b4b sub w9, w12, w11
0xfffffe000818e2b8 3f01086b cmp w9, w8
0xfffffe000818e2bc 2831881a csel w8, w9, w8, lo
0xfffffe000818e2c0 e84300b9 str w8, [sp, #0x40]
0xfffffe000818e2c4 087f0553 lsr w8, w24, #5
0xfffffe000818e2c8 13010b33 bfi w19, w8, #0x15, #1
0xfffffe000818e2cc 68021932 orr w8, w19, #0x80
0xfffffe000818e2d0 09128052 mov w9, #0x90
0xfffffe000818e2d4 1f03096a tst w24, w9
0xfffffe000818e2d8 6902881a csel w9, w19, w8, eq
0xfffffe000818e2dc 137f0253 lsr w19, w24, #2
0xfffffe000818e2e0 6a6e182a orr w10, w19, w24, lsl #27
0xfffffe000818e2e4 08031412 and w8, w24, #0x1000
0xfffffe000818e2e8 4a491412 and w10, w10, #0x7ffff000
0xfffffe000818e2ec 4a390212 and w10, w10, #0xc0001fff
0xfffffe000818e2f0 4a1d482a orr w10, w10, w8, lsr #7
0xfffffe000818e2f4 4901092a orr w9, w10, w9
0xfffffe000818e2f8 2a011032 orr w10, w9, #0x10000
0xfffffe000818e2fc 0b408152 mov w11, #0xa00
0xfffffe000818e300 1f030b6a tst w24, w11
0xfffffe000818e304 29018a1a csel w9, w9, w10, eq
0xfffffe000818e308 e99700b9 str w9, [sp, #0x94]
0xfffffe000818e30c a90354f8 ldur x9, [x29, #-0xc0]
0xfffffe000818e310 345540b9 ldr w20, [x9, #0x54]
0xfffffe000818e314 b8020037 tbnz w24, #0, #0xfffffe000818e368
0xfffffe000818e318 e8620034 cbz w8, #0xfffffe000818ef74
0xfffffe000818e31c bf0316f8 stur xzr, [x29, #-0xa0]
0xfffffe000818e320 a38302d1 sub x3, x29, #0xa0
0xfffffe000818e324 a00354f8 ldur x0, [x29, #-0xc0]
0xfffffe000818e328 e1031aaa mov x1, x26
0xfffffe000818e32c e2031caa mov x2, x28
0xfffffe000818e330 040080d2 mov x4, #0
0xfffffe000818e334 05808052 mov w5, #0x400
0xfffffe000818e338 86028052 mov w6, #0x14
0xfffffe000818e33c 70840c94 bl #0xfffffe00084af4fc
0xfffffe000818e340 a80356f8 ldur x8, [x29, #-0xa0]
0xfffffe000818e344 e96340f9 ldr x9, [sp, #0xc0]
0xfffffe000818e348 282500f9 str x8, [x9, #0x48]
0xfffffe000818e34c df3640f2 tst x22, #0x3fff
0xfffffe000818e350 20610054 b.eq #0xfffffe000818ef74
0xfffffe000818e354 e96340f9 ldr x9, [sp, #0xc0]
0xfffffe000818e358 282140f9 ldr x8, [x9, #0x40]
0xfffffe000818e35c 486000b4 cbz x8, #0xfffffe000818ef64
0xfffffe000818e360 081540f9 ldr x8, [x8, #0x28]
0xfffffe000818e364 01030014 b #0xfffffe000818ef68
0xfffffe000818e368 c8423c8b add x8, x22, w28, uxtw
0xfffffe000818e36c 1f3540f2 tst x8, #0x3fff
0xfffffe000818e370 09031a12 and w9, w24, #0x40
0xfffffe000818e374 2019407a ccmp w9, #0, #0, ne
0xfffffe000818e378 08019f1a csel w8, w8, wzr, eq
0xfffffe000818e37c e89f00b9 str w8, [sp, #0x9c]
0xfffffe000818e380 f55f0034 cbz w21, #0xfffffe000818ef7c
0xfffffe000818e384 fb3300f9 str x27, [sp, #0x60]
0xfffffe000818e388 fa6700f9 str x26, [sp, #0xc8]
0xfffffe000818e38c 08008952 mov w8, #0x4800
0xfffffe000818e390 89661a53 lsl w9, w20, #6
0xfffffe000818e394 aa0f40f9 ldr x10, [x29, #0x18]
0xfffffe000818e398 ea4300f9 str x10, [sp, #0x80]
0xfffffe000818e39c aa0b40f9 ldr x10, [x29, #0x10]
0xfffffe000818e3a0 ea2b00f9 str x10, [sp, #0x50]
0xfffffe000818e3a4 6802080a and w8, w19, w8
0xfffffe000818e3a8 29011812 and w9, w9, #0x100
0xfffffe000818e3ac 0a230853 ubfx w10, w24, #8, #1
0xfffffe000818e3b0 ea5f00b9 str w10, [sp, #0x5c]
0xfffffe000818e3b4 0a031e72 ands w10, w24, #4
0xfffffe000818e3b8 eab700b9 str w10, [sp, #0xb4]
0xfffffe000818e3bc 0801092a orr w8, w8, w9
0xfffffe000818e3c0 e84f00b9 str w8, [sp, #0x4c]
0xfffffe000818e3c4 88028052 mov w8, #0x14
0xfffffe000818e3c8 0803080a and w8, w24, w8
0xfffffe000818e3cc e89300b9 str w8, [sp, #0x90]
0xfffffe000818e3d0 08028152 mov w8, #0x810
0xfffffe000818e3d4 0803080a and w8, w24, w8
0xfffffe000818e3d8 e84700b9 str w8, [sp, #0x44]
0xfffffe000818e3dc 08138052 mov w8, #0x98
0xfffffe000818e3e0 0815881a cinc w8, w8, eq
0xfffffe000818e3e4 69021f12 and w9, w19, #2
0xfffffe000818e3e8 0801092a orr w8, w8, w9
0xfffffe000818e3ec 08011f52 eor w8, w8, #2
0xfffffe000818e3f0 e88f00b9 str w8, [sp, #0x8c]
0xfffffe000818e3f4 c842358b add x8, x22, w21, uxtw
0xfffffe000818e3f8 e81b00f9 str x8, [sp, #0x30]
0xfffffe000818e3fc be09fc97 bl #0xfffffe0008090af4
0xfffffe000818e400 e05300f9 str x0, [sp, #0xa0]
0xfffffe000818e404 ffaf00b9 str wzr, [sp, #0xac]
0xfffffe000818e408 1a0080d2 mov x26, #0
0xfffffe000818e40c 1b0080d2 mov x27, #0
0xfffffe000818e410 ff9b00b9 str wzr, [sp, #0x98]
0xfffffe000818e414 f46340f9 ldr x20, [sp, #0xc0]
0xfffffe000818e418 9f0200f1 cmp x20, #0
0xfffffe000818e41c e8079f1a cset w8, ne
0xfffffe000818e420 08651a53 lsl w8, w8, #6
0xfffffe000818e424 e84b00b9 str w8, [sp, #0x48]
0xfffffe000818e428 88420291 add x8, x20, #0x90
0xfffffe000818e42c e81f00f9 str x8, [sp, #0x38]
0xfffffe000818e430 f85b00b9 str w24, [sp, #0x58]
0xfffffe000818e434 09000014 b #0xfffffe000818e458
0xfffffe000818e438 e8af40b9 ldr w8, [sp, #0xac]
0xfffffe000818e43c 08050011 add w8, w8, #1
0xfffffe000818e440 e8af00b9 str w8, [sp, #0xac]
0xfffffe000818e444 f95f40f9 ldr x25, [sp, #0xb8]
0xfffffe000818e448 fc0314aa mov x28, x20
0xfffffe000818e44c fa0317aa mov x26, x23
0xfffffe000818e450 f46340f9 ldr x20, [sp, #0xc0]
0xfffffe000818e454 754e0034 cbz w21, #0xfffffe000818ee20
0xfffffe000818e458 bf8314f8 stur xzr, [x29, #-0xb8]
0xfffffe000818e45c e8b340b9 ldr w8, [sp, #0xb0]
0xfffffe000818e460 bf02086b cmp w21, w8
0xfffffe000818e464 b332881a csel w19, w21, w8, lo
0xfffffe000818e468 bf7f39a9 stp xzr, xzr, [x29, #-0x70]
0xfffffe000818e46c 0a4d01f0 adrp x10, #0xfffffe000ab31000
0xfffffe000818e470 4aa11f91 add x10, x10, #0x7e8
0xfffffe000818e474 bfab35a9 stp xzr, x10, [x29, #-0xa8]
0xfffffe000818e478 a80354f8 ldur x8, [x29, #-0xc0]
0xfffffe000818e47c e96740f9 ldr x9, [sp, #0xc8]
0xfffffe000818e480 a8a736a9 stp x8, x9, [x29, #-0x98]
0xfffffe000818e484 a9e302d1 sub x9, x29, #0xb8
0xfffffe000818e488 b3a737a9 stp x19, x9, [x29, #-0x88]
0xfffffe000818e48c a9a302d1 sub x9, x29, #0xa8
0xfffffe000818e490 a98318f8 stur x9, [x29, #-0x78]
0xfffffe000818e494 e9ab40b9 ldr w9, [sp, #0xa8]
0xfffffe000818e498 a98319b8 stur w9, [x29, #-0x68]
0xfffffe000818e49c e95340f9 ldr x9, [sp, #0xa0]
0xfffffe000818e4a0 a9031af8 stur x9, [x29, #-0x60]
0xfffffe000818e4a4 086940f9 ldr x8, [x8, #0xd0]
0xfffffe000818e4a8 490180b9 ldrsw x9, [x10]
0xfffffe000818e4ac 087969f8 ldr x8, [x8, x9, lsl #3]
0xfffffe000818e4b0 a08302d1 sub x0, x29, #0xa0
0xfffffe000818e4b4 510f86d2 mov x17, #0x307a
0xfffffe000818e4b8 11093fd7 blraa x8, x17
0xfffffe000818e4bc a0430035 cbnz w0, #0xfffffe000818ed30
0xfffffe000818e4c0 a88355f8 ldur x8, [x29, #-0xa8]
0xfffffe000818e4c4 1f0113eb cmp x8, x19
0xfffffe000818e4c8 1731939a csel x23, x8, x19, lo
0xfffffe000818e4cc d90000b4 cbz x25, #0xfffffe000818e4e4
0xfffffe000818e4d0 292347a9 ldp x9, x8, [x25, #0x70]
0xfffffe000818e4d4 1f0109eb cmp x8, x9
0xfffffe000818e4d8 61000054 b.ne #0xfffffe000818e4e4
0xfffffe000818e4dc a88354f8 ldur x8, [x29, #-0xb8]
0xfffffe000818e4e0 283f00f9 str x8, [x25, #0x78]
0xfffffe000818e4e4 f7410034 cbz w23, #0xfffffe000818ed20
0xfffffe000818e4e8 aa8354f8 ldur x10, [x29, #-0xb8]
0xfffffe000818e4ec f8070037 tbnz w24, #0, #0xfffffe000818e5e8
0xfffffe000818e4f0 5f0500b1 cmn x10, #1
0xfffffe000818e4f4 a1070054 b.ne #0xfffffe000818e5e8
0xfffffe000818e4f8 882240f9 ldr x8, [x20, #0x40]
0xfffffe000818e4fc 086000b5 cbnz x8, #0xfffffe000818f0fc
0xfffffe000818e500 18412037 tbnz w24, #4, #0xfffffe000818ed20
0xfffffe000818e504 db0e00b4 cbz x27, #0xfffffe000818e6dc
0xfffffe000818e508 e0031baa mov x0, x27
0xfffffe000818e50c e1b740b9 ldr w1, [sp, #0xb4]
0xfffffe000818e510 30030094 bl #0xfffffe000818f1d0
0xfffffe000818e514 685b40b9 ldr w8, [x27, #0x58]
0xfffffe000818e518 08350012 and w8, w8, #0x3fff
0xfffffe000818e51c e9031baa mov x9, x27
0xfffffe000818e520 2a5d40b9 ldr w10, [x9, #0x5c]
0xfffffe000818e524 4801080b add w8, w10, w8
0xfffffe000818e528 291140f9 ldr x9, [x9, #0x20]
0xfffffe000818e52c a9ffffb5 cbnz x9, #0xfffffe000818e520
0xfffffe000818e530 13350072 ands w19, w8, #0x3fff
0xfffffe000818e534 01010054 b.ne #0xfffffe000818e554
0xfffffe000818e538 f7031aaa mov x23, x26
0xfffffe000818e53c 1b0300b5 cbnz x27, #0xfffffe000818e59c
0xfffffe000818e540 fa6740f9 ldr x26, [sp, #0xc8]
0xfffffe000818e544 83000014 b #0xfffffe000818e750
0xfffffe000818e548 1b0080d2 mov x27, #0
0xfffffe000818e54c 170080d2 mov x23, #0
0xfffffe000818e550 53020034 cbz w19, #0xfffffe000818e598
0xfffffe000818e554 e80313aa mov x8, x19
0xfffffe000818e558 e9031baa mov x9, x27
0xfffffe000818e55c fa031baa mov x26, x27
0xfffffe000818e560 f7031aaa mov x23, x26
0xfffffe000818e564 fa0309aa mov x26, x9
0xfffffe000818e568 291140f9 ldr x9, [x9, #0x20]
0xfffffe000818e56c a9ffffb5 cbnz x9, #0xfffffe000818e560
0xfffffe000818e570 495f40b9 ldr w9, [x26, #0x5c]
0xfffffe000818e574 1301096b subs w19, w8, w9
0xfffffe000818e578 830b0054 b.lo #0xfffffe000818e6e8
0xfffffe000818e57c 5f5f00b9 str wzr, [x26, #0x5c]
0xfffffe000818e580 e0031aaa mov x0, x26
0xfffffe000818e584 68d6ff97 bl #0xfffffe0008183f24
0xfffffe000818e588 5f031beb cmp x26, x27
0xfffffe000818e58c e0fdff54 b.eq #0xfffffe000818e548
0xfffffe000818e590 ff1200f9 str xzr, [x23, #0x20]
0xfffffe000818e594 13feff35 cbnz w19, #0xfffffe000818e554
0xfffffe000818e598 5bfdffb4 cbz x27, #0xfffffe000818e540
0xfffffe000818e59c 7f8b00f9 str xzr, [x27, #0x110]
0xfffffe000818e5a0 7fe700b9 str wzr, [x27, #0xe4]
0xfffffe000818e5a4 e84e40b9 ldr w8, [x23, #0x4c]
0xfffffe000818e5a8 08010832 orr w8, w8, #0x1000000
0xfffffe000818e5ac e84e00b9 str w8, [x23, #0x4c]
0xfffffe000818e5b0 e8031baa mov x8, x27
0xfffffe000818e5b4 fa6740f9 ldr x26, [sp, #0xc8]
0xfffffe000818e5b8 094d40b9 ldr w9, [x8, #0x4c]
0xfffffe000818e5bc 29010132 orr w9, w9, #0x80000000
0xfffffe000818e5c0 094d00b9 str w9, [x8, #0x4c]
0xfffffe000818e5c4 081140f9 ldr x8, [x8, #0x20]
0xfffffe000818e5c8 88ffffb5 cbnz x8, #0xfffffe000818e5b8
0xfffffe000818e5cc e89340b9 ldr w8, [sp, #0x90]
0xfffffe000818e5d0 1f410071 cmp w8, #0x10
0xfffffe000818e5d4 41090054 b.ne #0xfffffe000818e6fc
0xfffffe000818e5d8 684740f9 ldr x8, [x27, #0x88]
0xfffffe000818e5dc 08594139 ldrb w8, [x8, #0x56]
0xfffffe000818e5e0 13010012 and w19, w8, #1
0xfffffe000818e5e4 47000014 b #0xfffffe000818e700
0xfffffe000818e5e8 f95f00f9 str x25, [sp, #0xb8]
0xfffffe000818e5ec e96740f9 ldr x9, [sp, #0xc8]
0xfffffe000818e5f0 28fd3f91 add x8, x9, #0xfff
0xfffffe000818e5f4 3f0100f1 cmp x9, #0
0xfffffe000818e5f8 08b1899a csel x8, x8, x9, lt
0xfffffe000818e5fc d9360012 and w25, w22, #0x3fff
0xfffffe000818e600 2903170b add w9, w25, w23
0xfffffe000818e604 ebff8752 mov w11, #0x3fff
0xfffffe000818e608 29010b0b add w9, w9, w11
0xfffffe000818e60c 297d0e53 lsr w9, w9, #0xe
0xfffffe000818e610 1f031872 tst w24, #0x100
0xfffffe000818e614 29059f1a csinc w9, w9, wzr, eq
0xfffffe000818e618 f8040036 tbz w24, #0, #0xfffffe000818e6b4
0xfffffe000818e61c 5f0500b1 cmn x10, #1
0xfffffe000818e620 a1040054 b.ne #0xfffffe000818e6b4
0xfffffe000818e624 c802170b add w8, w22, w23
0xfffffe000818e628 e90318aa mov x9, x24
0xfffffe000818e62c f8ff8752 mov w24, #0x3fff
0xfffffe000818e630 0801180b add w8, w8, w24
0xfffffe000818e634 08451212 and w8, w8, #0xffffc000
0xfffffe000818e638 0801164b sub w8, w8, w22
0xfffffe000818e63c 3f011a72 tst w9, #0x40
0xfffffe000818e640 08019c1a csel w8, w8, w28, eq
0xfffffe000818e644 e00314aa mov x0, x20
0xfffffe000818e648 9403176b subs w20, w28, w23
0xfffffe000818e64c e99f40b9 ldr w9, [sp, #0x9c]
0xfffffe000818e650 29819f1a csel w9, w9, wzr, hi
0xfffffe000818e654 e99f00b9 str w9, [sp, #0x9c]
0xfffffe000818e658 f382881a csel w19, w23, w8, hi
0xfffffe000818e65c e10316aa mov x1, x22
0xfffffe000818e660 e20313aa mov x2, x19
0xfffffe000818e664 e35f40f9 ldr x3, [sp, #0xb8]
0xfffffe000818e668 9cfdff97 bl #0xfffffe000818dcd8
0xfffffe000818e66c 7b0a00b4 cbz x27, #0xfffffe000818e7b8
0xfffffe000818e670 c802188b add x8, x22, x24
0xfffffe000818e674 01c57292 and x1, x8, #0xffffffffffffc000
0xfffffe000818e678 2800164b sub w8, w1, w22
0xfffffe000818e67c 6802086b subs w8, w19, w8
0xfffffe000818e680 e9ff8752 mov w9, #0x3fff
0xfffffe000818e684 8a0a0054 b.ge #0xfffffe000818e7d4
0xfffffe000818e688 0a008052 mov w10, #0
0xfffffe000818e68c d602178b add x22, x22, x23
0xfffffe000818e690 e86740f9 ldr x8, [sp, #0xc8]
0xfffffe000818e694 0801178b add x8, x8, x23
0xfffffe000818e698 e86700f9 str x8, [sp, #0xc8]
0xfffffe000818e69c a802174b sub w8, w21, w23
0xfffffe000818e6a0 9f020071 cmp w20, #0
0xfffffe000818e6a4 15c19f1a csel w21, w8, wzr, gt
0xfffffe000818e6a8 f95f40f9 ldr x25, [sp, #0xb8]
0xfffffe000818e6ac f85b40b9 ldr w24, [sp, #0x58]
0xfffffe000818e6b0 72000014 b #0xfffffe000818e878
0xfffffe000818e6b4 ea6f40b9 ldr w10, [sp, #0x6c]
0xfffffe000818e6b8 2a010a6b subs w10, w9, w10
0xfffffe000818e6bc 89110054 b.ls #0xfffffe000818e8ec
0xfffffe000818e6c0 49451253 lsl w9, w10, #0xe
0xfffffe000818e6c4 3f01176b cmp w9, w23
0xfffffe000818e6c8 e9100054 b.ls #0xfffffe000818e8e4
0xfffffe000818e6cc 09008852 mov w9, #0x4000
0xfffffe000818e6d0 3701194b sub w23, w9, w25
0xfffffe000818e6d4 29008052 mov w9, #1
0xfffffe000818e6d8 85000014 b #0xfffffe000818e8ec
0xfffffe000818e6dc f7031aaa mov x23, x26
0xfffffe000818e6e0 fa6740f9 ldr x26, [sp, #0xc8]
0xfffffe000818e6e4 1b000014 b #0xfffffe000818e750
0xfffffe000818e6e8 2801084b sub w8, w9, w8
0xfffffe000818e6ec 485f00b9 str w8, [x26, #0x5c]
0xfffffe000818e6f0 f7031aaa mov x23, x26
0xfffffe000818e6f4 5bf5ffb5 cbnz x27, #0xfffffe000818e59c
0xfffffe000818e6f8 92ffff17 b #0xfffffe000818e540
0xfffffe000818e6fc 13008052 mov w19, #0
0xfffffe000818e700 e0031baa mov x0, x27
0xfffffe000818e704 e14340f9 ldr x1, [sp, #0x80]
0xfffffe000818e708 06030094 bl #0xfffffe000818f320
0xfffffe000818e70c ffaf00b9 str wzr, [sp, #0xac]
0xfffffe000818e710 e8b740b9 ldr w8, [sp, #0xb4]
0xfffffe000818e714 e8010035 cbnz w8, #0xfffffe000818e750
0xfffffe000818e718 c0010034 cbz w0, #0xfffffe000818e750
0xfffffe000818e71c e89b40b9 ldr w8, [sp, #0x98]
0xfffffe000818e720 88010035 cbnz w8, #0xfffffe000818e750
0xfffffe000818e724 ffaf00b9 str wzr, [sp, #0xac]
0xfffffe000818e728 e84740b9 ldr w8, [sp, #0x44]
0xfffffe000818e72c 1f410071 cmp w8, #0x10
0xfffffe000818e730 0008467a ccmp w0, #6, #0, eq
0xfffffe000818e734 e8079f1a cset w8, ne
0xfffffe000818e738 0801132a orr w8, w8, w19
0xfffffe000818e73c c9008052 mov w9, #6
0xfffffe000818e740 0910891a csel w9, w0, w9, ne
0xfffffe000818e744 1f010071 cmp w8, #0
0xfffffe000818e748 28119f1a csel w8, w9, wzr, ne
0xfffffe000818e74c e89b00b9 str w8, [sp, #0x98]
0xfffffe000818e750 c2461212 and w2, w22, #0xffffc000
0xfffffe000818e754 43c77292 and x3, x26, #0xffffffffffffc000
0xfffffe000818e758 a00354f8 ldur x0, [x29, #-0xc0]
0xfffffe000818e75c e10314aa mov x1, x20
0xfffffe000818e760 04008852 mov w4, #0x4000
0xfffffe000818e764 e58f40b9 ldr w5, [sp, #0x8c]
0xfffffe000818e768 060080d2 mov x6, #0
0xfffffe000818e76c 78b50d94 bl #0xfffffe00084fbd4c
0xfffffe000818e770 48070091 add x8, x26, #1
0xfffffe000818e774 e9ff8752 mov w9, #0x3fff
0xfffffe000818e778 080109ab adds x8, x8, x9
0xfffffe000818e77c e24c0054 b.hs #0xfffffe000818f118
0xfffffe000818e780 08c57292 and x8, x8, #0xffffffffffffc000
0xfffffe000818e784 09011acb sub x9, x8, x26
0xfffffe000818e788 aa02096b subs w10, w21, w9
0xfffffe000818e78c 287d4092 and x8, x9, #0xffffffff
0xfffffe000818e790 1601168b add x22, x8, x22
0xfffffe000818e794 ea338a1a csel w10, wzr, w10, lo
0xfffffe000818e798 9403094b sub w20, w28, w9
0xfffffe000818e79c 9f020071 cmp w20, #0
0xfffffe000818e7a0 55c19f1a csel w21, w10, wzr, gt
0xfffffe000818e7a4 003b0035 cbnz w0, #0xfffffe000818ef04
0xfffffe000818e7a8 1b0080d2 mov x27, #0
0xfffffe000818e7ac 1a011a8b add x26, x8, x26
0xfffffe000818e7b0 fa6700f9 str x26, [sp, #0xc8]
0xfffffe000818e7b4 25ffff17 b #0xfffffe000818e448
0xfffffe000818e7b8 0a008052 mov w10, #0
0xfffffe000818e7bc 6802190b add w8, w19, w25
0xfffffe000818e7c0 0901180b add w9, w8, w24
0xfffffe000818e7c4 9f03176b cmp w28, w23
0xfffffe000818e7c8 08c1891a csel w8, w8, w9, gt
0xfffffe000818e7cc c1c67292 and x1, x22, #0xffffffffffffc000
0xfffffe000818e7d0 05000014 b #0xfffffe000818e7e4
0xfffffe000818e7d4 0901090b add w9, w8, w9
0xfffffe000818e7d8 9f03176b cmp w28, w23
0xfffffe000818e7dc 08c1891a csel w8, w8, w9, gt
0xfffffe000818e7e0 2a008052 mov w10, #1
0xfffffe000818e7e4 f95f40f9 ldr x25, [sp, #0xb8]
0xfffffe000818e7e8 f85b40b9 ldr w24, [sp, #0x58]
0xfffffe000818e7ec 78031836 tbz w24, #3, #0xfffffe000818e858
0xfffffe000818e7f0 09114051 sub w9, w8, #4, lsl #12
0xfffffe000818e7f4 3f214031 cmn w9, #8, lsl #12
0xfffffe000818e7f8 08030054 b.hi #0xfffffe000818e858
0xfffffe000818e7fc fc030aaa mov x28, x10
0xfffffe000818e800 e9ff8752 mov w9, #0x3fff
0xfffffe000818e804 0901090b add w9, w8, w9
0xfffffe000818e808 1f010071 cmp w8, #0
0xfffffe000818e80c 28b1881a csel w8, w9, w8, lt
0xfffffe000818e810 bf0316b8 stur wzr, [x29, #-0xa0]
0xfffffe000818e814 e96340f9 ldr x9, [sp, #0xc0]
0xfffffe000818e818 292140f9 ldr x9, [x9, #0x40]
0xfffffe000818e81c e41f40f9 ldr x4, [sp, #0x38]
0xfffffe000818e820 490000b4 cbz x9, #0xfffffe000818e828
0xfffffe000818e824 241540f9 ldr x4, [x9, #0x28]
0xfffffe000818e828 02451212 and w2, w8, #0xffffc000
0xfffffe000818e82c a68302d1 sub x6, x29, #0xa0
0xfffffe000818e830 f36340f9 ldr x19, [sp, #0xc0]
0xfffffe000818e834 e00313aa mov x0, x19
0xfffffe000818e838 63028052 mov w3, #0x13
0xfffffe000818e83c 05008252 mov w5, #0x1000
0xfffffe000818e840 5cbffd97 bl #0xfffffe00080fe5b0
0xfffffe000818e844 a80356b8 ldur w8, [x29, #-0xa0]
0xfffffe000818e848 68000034 cbz w8, #0xfffffe000818e854
0xfffffe000818e84c e00313aa mov x0, x19
0xfffffe000818e850 96abfd97 bl #0xfffffe00080f96a8
0xfffffe000818e854 ea031caa mov x10, x28
0xfffffe000818e858 d602178b add x22, x22, x23
0xfffffe000818e85c e86740f9 ldr x8, [sp, #0xc8]
0xfffffe000818e860 0801178b add x8, x8, x23
0xfffffe000818e864 e86700f9 str x8, [sp, #0xc8]
0xfffffe000818e868 a802174b sub w8, w21, w23
0xfffffe000818e86c 9f020071 cmp w20, #0
0xfffffe000818e870 15c19f1a csel w21, w8, wzr, gt
0xfffffe000818e874 7b0000b4 cbz x27, #0xfffffe000818e880
0xfffffe000818e878 8a000035 cbnz w10, #0xfffffe000818e888
0xfffffe000818e87c 75000034 cbz w21, #0xfffffe000818e888
0xfffffe000818e880 f7031aaa mov x23, x26
0xfffffe000818e884 f1feff17 b #0xfffffe000818e448
0xfffffe000818e888 e0031baa mov x0, x27
0xfffffe000818e88c e1b740b9 ldr w1, [sp, #0xb4]
0xfffffe000818e890 50020094 bl #0xfffffe000818f1d0
0xfffffe000818e894 bf020071 cmp w21, #0
0xfffffe000818e898 e89f40b9 ldr w8, [sp, #0x9c]
0xfffffe000818e89c 02019f1a csel w2, w8, wzr, eq
0xfffffe000818e8a0 a30355f8 ldur x3, [x29, #-0xb0]
0xfffffe000818e8a4 e0031baa mov x0, x27
0xfffffe000818e8a8 e1031aaa mov x1, x26
0xfffffe000818e8ac 42040094 bl #0xfffffe000818f9b4
0xfffffe000818e8b0 e8031baa mov x8, x27
0xfffffe000818e8b4 094d40b9 ldr w9, [x8, #0x4c]
0xfffffe000818e8b8 29010132 orr w9, w9, #0x80000000
0xfffffe000818e8bc 094d00b9 str w9, [x8, #0x4c]
0xfffffe000818e8c0 081140f9 ldr x8, [x8, #0x20]
0xfffffe000818e8c4 88ffffb5 cbnz x8, #0xfffffe000818e8b4
0xfffffe000818e8c8 e89340b9 ldr w8, [sp, #0x90]
0xfffffe000818e8cc 1f410071 cmp w8, #0x10
0xfffffe000818e8d0 c1140054 b.ne #0xfffffe000818eb68
0xfffffe000818e8d4 684740f9 ldr x8, [x27, #0x88]
0xfffffe000818e8d8 08594139 ldrb w8, [x8, #0x56]
0xfffffe000818e8dc 13010012 and w19, w8, #1
0xfffffe000818e8e0 a3000014 b #0xfffffe000818eb6c
0xfffffe000818e8e4 f702094b sub w23, w23, w9
0xfffffe000818e8e8 e96f40b9 ldr w9, [sp, #0x6c]
0xfffffe000818e8ec 08fd4c93 asr x8, x8, #0xc
0xfffffe000818e8f0 e83f00f9 str x8, [sp, #0x78]
0xfffffe000818e8f4 e88b40b9 ldr w8, [sp, #0x88]
0xfffffe000818e8f8 eaaf40b9 ldr w10, [sp, #0xac]
0xfffffe000818e8fc 5f01086b cmp w10, w8
0xfffffe000818e900 e8a79f1a cset w8, lt
0xfffffe000818e904 ea5f40b9 ldr w10, [sp, #0x5c]
0xfffffe000818e908 4801082a orr w8, w10, w8
0xfffffe000818e90c ca42378b add x10, x22, w23, uxtw
0xfffffe000818e910 4bc57292 and x11, x10, #0xffffffffffffc000
0xfffffe000818e914 6c01164b sub w12, w11, w22
0xfffffe000818e918 7f0116eb cmp x11, x22
0xfffffe000818e91c eb979f1a cset w11, hi
0xfffffe000818e920 8c81971a csel w12, w12, w23, hi
0xfffffe000818e924 2b010b4b sub w11, w9, w11
0xfffffe000818e928 5f3540f2 tst x10, #0x3fff
0xfffffe000818e92c ea028c1a csel w10, w23, w12, eq
0xfffffe000818e930 2b018b1a csel w11, w9, w11, eq
0xfffffe000818e934 1f010072 tst w8, #1
0xfffffe000818e938 f9128a1a csel w25, w23, w10, ne
0xfffffe000818e93c 33118b1a csel w19, w9, w11, ne
0xfffffe000818e940 e83340f9 ldr x8, [sp, #0x60]
0xfffffe000818e944 087540b9 ldr w8, [x8, #0x74]
0xfffffe000818e948 1f010b72 tst w8, #0x200000
0xfffffe000818e94c e89340b9 ldr w8, [sp, #0x90]
0xfffffe000818e950 0019447a ccmp w8, #4, #0, ne
0xfffffe000818e954 600b40fa ccmp x27, #0, #0, eq
0xfffffe000818e958 e1079f1a cset w1, ne
0xfffffe000818e95c a00354f8 ldur x0, [x29, #-0xc0]
0xfffffe000818e960 8dcdff97 bl #0xfffffe0008181f94
0xfffffe000818e964 f70300aa mov x23, x0
0xfffffe000818e968 b8012036 tbz w24, #4, #0xfffffe000818e99c
0xfffffe000818e96c 74461e53 ubfiz w20, w19, #2, #0x12
0xfffffe000818e970 74010034 cbz w20, #0xfffffe000818e99c
0xfffffe000818e974 f33f40f9 ldr x19, [sp, #0x78]
0xfffffe000818e978 a00354f8 ldur x0, [x29, #-0xc0]
0xfffffe000818e97c e10313aa mov x1, x19
0xfffffe000818e980 02008052 mov w2, #0
0xfffffe000818e984 92e7ff97 bl #0xfffffe00081887cc
0xfffffe000818e988 1f400071 cmp w0, #0x10
0xfffffe000818e98c a03a0054 b.eq #0xfffffe000818f0e0
0xfffffe000818e990 73060091 add x19, x19, #1
0xfffffe000818e994 940600f1 subs x20, x20, #1
0xfffffe000818e998 01ffff54 b.ne #0xfffffe000818e978
0xfffffe000818e99c e8b740b9 ldr w8, [sp, #0xb4]
0xfffffe000818e9a0 a8010034 cbz w8, #0xfffffe000818e9d4
0xfffffe000818e9a4 e84e40b9 ldr w8, [x23, #0x4c]
0xfffffe000818e9a8 49008052 mov w9, #2
0xfffffe000818e9ac 0910a072 movk w9, #0x80, lsl #16
0xfffffe000818e9b0 0801092a orr w8, w8, w9
0xfffffe000818e9b4 e84e00b9 str w8, [x23, #0x4c]
0xfffffe000818e9b8 e84340f9 ldr x8, [sp, #0x80]
0xfffffe000818e9bc e86a00f9 str x8, [x23, #0xd0]
0xfffffe000818e9c0 100000b0 adrp x16, #0xfffffe000818f000
0xfffffe000818e9c4 10820c91 add x16, x16, #0x320
0xfffffe000818e9c8 117b8ed2 mov x17, #0x73d8
0xfffffe000818e9cc 3002c1da pacia x16, x17
0xfffffe000818e9d0 f04200f9 str x16, [x23, #0x80]
0xfffffe000818e9d4 ec6340f9 ldr x12, [sp, #0xc0]
0xfffffe000818e9d8 e99740b9 ldr w9, [sp, #0x94]
0xfffffe000818e9dc f02b40f9 ldr x16, [sp, #0x50]
0xfffffe000818e9e0 900000b4 cbz x16, #0xfffffe000818e9f0
0xfffffe000818e9e4 d19f9cd2 mov x17, #0xe4fe
0xfffffe000818e9e8 3012c1da autia x16, x17
0xfffffe000818e9ec f023c1da paciza x16
0xfffffe000818e9f0 f04e00f9 str x16, [x23, #0x98]
0xfffffe000818e9f4 e84e40b9 ldr w8, [x23, #0x4c]
0xfffffe000818e9f8 ea4f40b9 ldr w10, [sp, #0x4c]
0xfffffe000818e9fc 4801082a orr w8, w10, w8
0xfffffe000818ea00 0801092a orr w8, w8, w9
0xfffffe000818ea04 e84e00b9 str w8, [x23, #0x4c]
0xfffffe000818ea08 98009036 tbz w24, #0x12, #0xfffffe000818ea18
0xfffffe000818ea0c e88640f9 ldr x8, [x23, #0x108]
0xfffffe000818ea10 08017db2 orr x8, x8, #8
0xfffffe000818ea14 e88600f9 str x8, [x23, #0x108]
0xfffffe000818ea18 a80355f8 ldur x8, [x29, #-0xb0]
0xfffffe000818ea1c 880000b4 cbz x8, #0xfffffe000818ea2c
0xfffffe000818ea20 e88640f9 ldr x8, [x23, #0x108]
0xfffffe000818ea24 08016fb2 orr x8, x8, #0x20000
0xfffffe000818ea28 e88600f9 str x8, [x23, #0x108]
0xfffffe000818ea2c 08008252 mov w8, #0x1000
0xfffffe000818ea30 e81a01b9 str w8, [x23, #0x118]
0xfffffe000818ea34 a88354f8 ldur x8, [x29, #-0xb8]
0xfffffe000818ea38 e93f40f9 ldr x9, [sp, #0x78]
0xfffffe000818ea3c e92207a9 stp x9, x8, [x23, #0x70]
0xfffffe000818ea40 f95e00b9 str w25, [x23, #0x5c]
0xfffffe000818ea44 e95240b9 ldr w9, [x23, #0x50]
0xfffffe000818ea48 69371036 tbz w9, #2, #0xfffffe000818f134
0xfffffe000818ea4c e94e40b9 ldr w9, [x23, #0x4c]
0xfffffe000818ea50 29791912 and w9, w9, #0xffffffbf
0xfffffe000818ea54 ea4b40b9 ldr w10, [sp, #0x48]
0xfffffe000818ea58 29010a2a orr w9, w9, w10
0xfffffe000818ea5c e94e00b9 str w9, [x23, #0x4c]
0xfffffe000818ea60 ec5200f9 str x12, [x23, #0xa0]
0xfffffe000818ea64 f65a00b9 str w22, [x23, #0x58]
0xfffffe000818ea68 89694039 ldrb w9, [x12, #0x1a]
0xfffffe000818ea6c a9011036 tbz w9, #2, #0xfffffe000818eaa0
0xfffffe000818ea70 3f070071 cmp w25, #1
0xfffffe000818ea74 6b010054 b.lt #0xfffffe000818eaa0
0xfffffe000818ea78 09008052 mov w9, #0
0xfffffe000818ea7c 287f60b3 bfi x8, x25, #0x20, #0x20
0xfffffe000818ea80 cab64e93 sbfx x10, x22, #0xe, #0x20
0xfffffe000818ea84 4af17dd3 lsl x10, x10, #3
0xfffffe000818ea88 8b3140f9 ldr x11, [x12, #0x60]
0xfffffe000818ea8c 68692af8 str x8, [x11, x10]
0xfffffe000818ea90 29114011 add w9, w9, #4, lsl #12
0xfffffe000818ea94 4a210091 add x10, x10, #8
0xfffffe000818ea98 3f01196b cmp w9, w25
0xfffffe000818ea9c 6bffff54 b.lt #0xfffffe000818ea88
0xfffffe000818eaa0 ff1200f9 str xzr, [x23, #0x20]
0xfffffe000818eaa4 e93b40f9 ldr x9, [sp, #0x70]
0xfffffe000818eaa8 e94a00f9 str x9, [x23, #0x90]
0xfffffe000818eaac 890000b4 cbz x9, #0xfffffe000818eabc
0xfffffe000818eab0 281540b9 ldr w8, [x9, #0x14]
0xfffffe000818eab4 0801190b add w8, w8, w25
0xfffffe000818eab8 281500b9 str w8, [x9, #0x14]
0xfffffe000818eabc 7b0000b4 cbz x27, #0xfffffe000818eac8
0xfffffe000818eac0 571300f9 str x23, [x26, #0x20]
0xfffffe000818eac4 05000014 b #0xfffffe000818ead8
0xfffffe000818eac8 e85f40f9 ldr x8, [sp, #0xb8]
0xfffffe000818eacc e85600f9 str x8, [x23, #0xa8]
0xfffffe000818ead0 fb0317aa mov x27, x23
0xfffffe000818ead4 ff5f00f9 str xzr, [sp, #0xb8]
0xfffffe000818ead8 fa6740f9 ldr x26, [sp, #0xc8]
0xfffffe000818eadc fb1600f9 str x27, [x23, #0x28]
0xfffffe000818eae0 d602198b add x22, x22, x25
0xfffffe000818eae4 a802194b sub w8, w21, w25
0xfffffe000818eae8 9403194b sub w20, w28, w25
0xfffffe000818eaec 9f020071 cmp w20, #0
0xfffffe000818eaf0 15c19f1a csel w21, w8, wzr, gt
0xfffffe000818eaf4 e29f40b9 ldr w2, [sp, #0x9c]
0xfffffe000818eaf8 d5010034 cbz w21, #0xfffffe000818eb30
0xfffffe000818eafc e8b740b9 ldr w8, [sp, #0xb4]
0xfffffe000818eb00 1f010071 cmp w8, #0
0xfffffe000818eb04 09031812 and w9, w24, #0x100
0xfffffe000818eb08 e88b40b9 ldr w8, [sp, #0x88]
0xfffffe000818eb0c eaaf40b9 ldr w10, [sp, #0xac]
0xfffffe000818eb10 4001487a ccmp w10, w8, #0, eq
0xfffffe000818eb14 e8a79f1a cset w8, lt
0xfffffe000818eb18 df3640f2 tst x22, #0x3fff
0xfffffe000818eb1c 2019407a ccmp w9, #0, #0, ne
0xfffffe000818eb20 c0050054 b.eq #0xfffffe000818ebd8
0xfffffe000818eb24 02008052 mov w2, #0
0xfffffe000818eb28 13008052 mov w19, #0
0xfffffe000818eb2c c8000037 tbnz w8, #0, #0xfffffe000818eb44
0xfffffe000818eb30 a30355f8 ldur x3, [x29, #-0xb0]
0xfffffe000818eb34 e0031baa mov x0, x27
0xfffffe000818eb38 e10317aa mov x1, x23
0xfffffe000818eb3c 9e030094 bl #0xfffffe000818f9b4
0xfffffe000818eb40 33008052 mov w19, #1
0xfffffe000818eb44 f8045037 tbnz w24, #0xa, #0xfffffe000818ebe0
0xfffffe000818eb48 e89740b9 ldr w8, [sp, #0x94]
0xfffffe000818eb4c c8050037 tbnz w8, #0, #0xfffffe000818ec04
0xfffffe000818eb50 a80354f8 ldur x8, [x29, #-0xc0]
0xfffffe000818eb54 08b10291 add x8, x8, #0xac
0xfffffe000818eb58 29008052 mov w9, #1
0xfffffe000818eb5c 080129b8 ldadd w9, w8, [x8]
0xfffffe000818eb60 58058837 tbnz w24, #0x11, #0xfffffe000818ec08
0xfffffe000818eb64 2c000014 b #0xfffffe000818ec14
0xfffffe000818eb68 13008052 mov w19, #0
0xfffffe000818eb6c e0031baa mov x0, x27
0xfffffe000818eb70 e14340f9 ldr x1, [sp, #0x80]
0xfffffe000818eb74 eb010094 bl #0xfffffe000818f320
0xfffffe000818eb78 e8b740b9 ldr w8, [sp, #0xb4]
0xfffffe000818eb7c a80c0035 cbnz w8, #0xfffffe000818ed10
0xfffffe000818eb80 e84740b9 ldr w8, [sp, #0x44]
0xfffffe000818eb84 1f410071 cmp w8, #0x10
0xfffffe000818eb88 0008467a ccmp w0, #6, #0, eq
0xfffffe000818eb8c e8079f1a cset w8, ne
0xfffffe000818eb90 0801132a orr w8, w8, w19
0xfffffe000818eb94 c9008052 mov w9, #6
0xfffffe000818eb98 0910891a csel w9, w0, w9, ne
0xfffffe000818eb9c 1f010071 cmp w8, #0
0xfffffe000818eba0 28119f1a csel w8, w9, wzr, ne
0xfffffe000818eba4 eb9b40b9 ldr w11, [sp, #0x98]
0xfffffe000818eba8 7f010071 cmp w11, #0
0xfffffe000818ebac 6811881a csel w8, w11, w8, ne
0xfffffe000818ebb0 e9139f9a csel x9, xzr, xzr, ne
0xfffffe000818ebb4 ea139f1a csel w10, wzr, wzr, ne
0xfffffe000818ebb8 1f000071 cmp w0, #0
0xfffffe000818ebbc 6b01881a csel w11, w11, w8, eq
0xfffffe000818ebc0 eb9b00b9 str w11, [sp, #0x98]
0xfffffe000818ebc4 fb03899a csel x27, xzr, x9, eq
0xfffffe000818ebc8 e8038a1a csel w8, wzr, w10, eq
0xfffffe000818ebcc e8af00b9 str w8, [sp, #0xac]
0xfffffe000818ebd0 f7031aaa mov x23, x26
0xfffffe000818ebd4 1dfeff17 b #0xfffffe000818e448
0xfffffe000818ebd8 13008052 mov w19, #0
0xfffffe000818ebdc 78fb5736 tbz w24, #0xa, #0xfffffe000818eb48
0xfffffe000818ebe0 a00354f8 ldur x0, [x29, #-0xc0]
0xfffffe000818ebe4 e14340b9 ldr w1, [sp, #0x40]
0xfffffe000818ebe8 02008052 mov w2, #0
0xfffffe000818ebec 03008052 mov w3, #0
0xfffffe000818ebf0 8476fff0 adrp x4, #0xfffffe0007061000
0xfffffe000818ebf4 84602091 add x4, x4, #0x818
0xfffffe000818ebf8 eb490094 bl #0xfffffe00081a13a4
0xfffffe000818ebfc e89740b9 ldr w8, [sp, #0x94]
0xfffffe000818ec00 88fa0736 tbz w8, #0, #0xfffffe000818eb50
0xfffffe000818ec04 98008836 tbz w24, #0x11, #0xfffffe000818ec14
0xfffffe000818ec08 e88640f9 ldr x8, [x23, #0x108]
0xfffffe000818ec0c 080140b2 orr x8, x8, #1
0xfffffe000818ec10 e88600f9 str x8, [x23, #0x108]
0xfffffe000818ec14 5a03198b add x26, x26, x25
0xfffffe000818ec18 e84640f9 ldr x8, [x23, #0x88]
0xfffffe000818ec1c 094d01f0 adrp x9, #0xfffffe000ab31000
0xfffffe000818ec20 29a11891 add x9, x9, #0x628
0xfffffe000818ec24 a95f36a9 stp x9, x23, [x29, #-0xa0]
0xfffffe000818ec28 086940f9 ldr x8, [x8, #0xd0]
0xfffffe000818ec2c 094d01f0 adrp x9, #0xfffffe000ab31000
0xfffffe000818ec30 292986b9 ldrsw x9, [x9, #0x628]
0xfffffe000818ec34 087969f8 ldr x8, [x8, x9, lsl #3]
0xfffffe000818ec38 a08302d1 sub x0, x29, #0xa0
0xfffffe000818ec3c 510f86d2 mov x17, #0x307a
0xfffffe000818ec40 11093fd7 blraa x8, x17
0xfffffe000818ec44 fa6700f9 str x26, [sp, #0xc8]
0xfffffe000818ec48 93bfff34 cbz w19, #0xfffffe000818e438
0xfffffe000818ec4c f95f40f9 ldr x25, [sp, #0xb8]
0xfffffe000818ec50 e8b740b9 ldr w8, [sp, #0xb4]
0xfffffe000818ec54 68020035 cbnz w8, #0xfffffe000818eca0
0xfffffe000818ec58 f3031baa mov x19, x27
0xfffffe000818ec5c e00313aa mov x0, x19
0xfffffe000818ec60 c1e4ff97 bl #0xfffffe0008187f64
0xfffffe000818ec64 731240f9 ldr x19, [x19, #0x20]
0xfffffe000818ec68 b3ffffb5 cbnz x19, #0xfffffe000818ec5c
0xfffffe000818ec6c e8031baa mov x8, x27
0xfffffe000818ec70 094d40b9 ldr w9, [x8, #0x4c]
0xfffffe000818ec74 29010132 orr w9, w9, #0x80000000
0xfffffe000818ec78 094d00b9 str w9, [x8, #0x4c]
0xfffffe000818ec7c 081140f9 ldr x8, [x8, #0x20]
0xfffffe000818ec80 88ffffb5 cbnz x8, #0xfffffe000818ec70
0xfffffe000818ec84 e89340b9 ldr w8, [sp, #0x90]
0xfffffe000818ec88 1f410071 cmp w8, #0x10
0xfffffe000818ec8c 01010054 b.ne #0xfffffe000818ecac
0xfffffe000818ec90 684740f9 ldr x8, [x27, #0x88]
0xfffffe000818ec94 08594139 ldrb w8, [x8, #0x56]
0xfffffe000818ec98 13010012 and w19, w8, #1
0xfffffe000818ec9c 05000014 b #0xfffffe000818ecb0
0xfffffe000818eca0 1b0080d2 mov x27, #0
0xfffffe000818eca4 ffaf00b9 str wzr, [sp, #0xac]
0xfffffe000818eca8 e8fdff17 b #0xfffffe000818e448
0xfffffe000818ecac 13008052 mov w19, #0
0xfffffe000818ecb0 e0031baa mov x0, x27
0xfffffe000818ecb4 e14340f9 ldr x1, [sp, #0x80]
0xfffffe000818ecb8 9a010094 bl #0xfffffe000818f320
0xfffffe000818ecbc e84740b9 ldr w8, [sp, #0x44]
0xfffffe000818ecc0 1f410071 cmp w8, #0x10
0xfffffe000818ecc4 0008467a ccmp w0, #6, #0, eq
0xfffffe000818ecc8 e8079f1a cset w8, ne
0xfffffe000818eccc 0801132a orr w8, w8, w19
0xfffffe000818ecd0 c9008052 mov w9, #6
0xfffffe000818ecd4 0910891a csel w9, w0, w9, ne
0xfffffe000818ecd8 1f010071 cmp w8, #0
0xfffffe000818ecdc 28119f1a csel w8, w9, wzr, ne
0xfffffe000818ece0 eb9b40b9 ldr w11, [sp, #0x98]
0xfffffe000818ece4 7f010071 cmp w11, #0
0xfffffe000818ece8 6811881a csel w8, w11, w8, ne
0xfffffe000818ecec e9139f9a csel x9, xzr, xzr, ne
0xfffffe000818ecf0 ea139f1a csel w10, wzr, wzr, ne
0xfffffe000818ecf4 1f000071 cmp w0, #0
0xfffffe000818ecf8 6b01881a csel w11, w11, w8, eq
0xfffffe000818ecfc eb9b00b9 str w11, [sp, #0x98]
0xfffffe000818ed00 fb03899a csel x27, xzr, x9, eq
0xfffffe000818ed04 e8038a1a csel w8, wzr, w10, eq
0xfffffe000818ed08 e8af00b9 str w8, [sp, #0xac]
0xfffffe000818ed0c cffdff17 b #0xfffffe000818e448
0xfffffe000818ed10 1b0080d2 mov x27, #0
0xfffffe000818ed14 ffaf00b9 str wzr, [sp, #0xac]
0xfffffe000818ed18 f7031aaa mov x23, x26
0xfffffe000818ed1c cbfdff17 b #0xfffffe000818e448
0xfffffe000818ed20 d7028052 mov w23, #0x16
0xfffffe000818ed24 fa3b40f9 ldr x26, [sp, #0x70]
0xfffffe000818ed28 bb0000b5 cbnz x27, #0xfffffe000818ed3c
0xfffffe000818ed2c 08000014 b #0xfffffe000818ed4c
0xfffffe000818ed30 f70300aa mov x23, x0
0xfffffe000818ed34 fa3b40f9 ldr x26, [sp, #0x70]
0xfffffe000818ed38 bb0000b4 cbz x27, #0xfffffe000818ed4c
0xfffffe000818ed3c e0031baa mov x0, x27
0xfffffe000818ed40 e1b740b9 ldr w1, [sp, #0xb4]
0xfffffe000818ed44 23010094 bl #0xfffffe000818f1d0
0xfffffe000818ed48 765b40b9 ldr w22, [x27, #0x58]
0xfffffe000818ed4c 1f031d72 tst w24, #8
0xfffffe000818ed50 f3179f1a cset w19, eq
0xfffffe000818ed54 f8001836 tbz w24, #3, #0xfffffe000818ed70
0xfffffe000818ed58 e81b40f9 ldr x8, [sp, #0x30]
0xfffffe000818ed5c 0301164b sub w3, w8, w22
0xfffffe000818ed60 e0031aaa mov x0, x26
0xfffffe000818ed64 e10314aa mov x1, x20
0xfffffe000818ed68 e20316aa mov x2, x22
0xfffffe000818ed6c 5e030094 bl #0xfffffe000818fae4
0xfffffe000818ed70 14008052 mov w20, #0
0xfffffe000818ed74 1b0100b4 cbz x27, #0xfffffe000818ed94
0xfffffe000818ed78 685f40b9 ldr w8, [x27, #0x5c]
0xfffffe000818ed7c 1401140b add w20, w8, w20
0xfffffe000818ed80 751340f9 ldr x21, [x27, #0x20]
0xfffffe000818ed84 e0031baa mov x0, x27
0xfffffe000818ed88 67d4ff97 bl #0xfffffe0008183f24
0xfffffe000818ed8c fb0315aa mov x27, x21
0xfffffe000818ed90 55ffffb5 cbnz x21, #0xfffffe000818ed78
0xfffffe000818ed94 da0500b4 cbz x26, #0xfffffe000818ee4c
0xfffffe000818ed98 080080d2 mov x8, #0
0xfffffe000818ed9c 98d038d5 mrs x24, tpidr_el1
0xfffffe000818eda0 09a344b9 ldr w9, [x24, #0x4a0]
0xfffffe000818eda4 0aab41b9 ldr w10, [x24, #0x1a8]
0xfffffe000818eda8 4a050011 add w10, w10, #1
0xfffffe000818edac 0aab01b9 str w10, [x24, #0x1a8]
0xfffffe000818edb0 290564b2 orr x9, x9, #0x30000000
0xfffffe000818edb4 4a230091 add x10, x26, #8
0xfffffe000818edb8 497de8c8 casa x8, x9, [x10]
0xfffffe000818edbc 1f0100f1 cmp x8, #0
0xfffffe000818edc0 61170054 b.ne #0xfffffe000818f0ac
0xfffffe000818edc4 f50319aa mov x21, x25
0xfffffe000818edc8 481b40b9 ldr w8, [x26, #0x18]
0xfffffe000818edcc 48000035 cbnz w8, #0xfffffe000818edd4
0xfffffe000818edd0 571b00b9 str w23, [x26, #0x18]
0xfffffe000818edd4 f9031aaa mov x25, x26
0xfffffe000818edd8 28cf41b8 ldr w8, [x25, #0x1c]!
0xfffffe000818eddc 29835fb8 ldur w9, [x25, #-8]
0xfffffe000818ede0 2901144b sub w9, w9, w20
0xfffffe000818ede4 29831fb8 stur w9, [x25, #-8]
0xfffffe000818ede8 48020034 cbz w8, #0xfffffe000818ee30
0xfffffe000818edec 5f1f00b9 str wzr, [x26, #0x1c]
0xfffffe000818edf0 08a344b9 ldr w8, [x24, #0x4a0]
0xfffffe000818edf4 49230091 add x9, x26, #8
0xfffffe000818edf8 e20308aa mov x2, x8
0xfffffe000818edfc 3ffda288 casl w2, wzr, [x9]
0xfffffe000818ee00 5f00086b cmp w2, w8
0xfffffe000818ee04 e1150054 b.ne #0xfffffe000818f0c0
0xfffffe000818ee08 e00319aa mov x0, x25
0xfffffe000818ee0c 01008052 mov w1, #0
0xfffffe000818ee10 02008052 mov w2, #0
0xfffffe000818ee14 90e3fa97 bl #0xfffffe0008047c54
0xfffffe000818ee18 f90315aa mov x25, x21
0xfffffe000818ee1c 0c000014 b #0xfffffe000818ee4c
0xfffffe000818ee20 f49b40b9 ldr w20, [sp, #0x98]
0xfffffe000818ee24 fb1a00b5 cbnz x27, #0xfffffe000818f180
0xfffffe000818ee28 f90a00b5 cbnz x25, #0xfffffe000818ef84
0xfffffe000818ee2c 58000014 b #0xfffffe000818ef8c
0xfffffe000818ee30 08a344b9 ldr w8, [x24, #0x4a0]
0xfffffe000818ee34 49230091 add x9, x26, #8
0xfffffe000818ee38 e20308aa mov x2, x8
0xfffffe000818ee3c 3ffda288 casl w2, wzr, [x9]
0xfffffe000818ee40 5f00086b cmp w2, w8
0xfffffe000818ee44 f90315aa mov x25, x21
0xfffffe000818ee48 41140054 b.ne #0xfffffe000818f0d0
0xfffffe000818ee4c 73000036 tbz w19, #0, #0xfffffe000818ee58
0xfffffe000818ee50 f49b40b9 ldr w20, [sp, #0x98]
0xfffffe000818ee54 3c000014 b #0xfffffe000818ef44
0xfffffe000818ee58 e8ff8752 mov w8, #0x3fff
0xfffffe000818ee5c e91b40f9 ldr x9, [sp, #0x30]
0xfffffe000818ee60 2901164b sub w9, w9, w22
0xfffffe000818ee64 2801080b add w8, w9, w8
0xfffffe000818ee68 02451212 and w2, w8, #0xffffc000
0xfffffe000818ee6c c1461212 and w1, w22, #0xffffc000
0xfffffe000818ee70 08048052 mov w8, #0x20
0xfffffe000818ee74 2800a072 movk w8, #1, lsl #16
0xfffffe000818ee78 e99740b9 ldr w9, [sp, #0x94]
0xfffffe000818ee7c 1f01296a bics wzr, w8, w9
0xfffffe000818ee80 21020054 b.ne #0xfffffe000818eec4
0xfffffe000818ee84 bf0316b8 stur wzr, [x29, #-0xa0]
0xfffffe000818ee88 f36340f9 ldr x19, [sp, #0xc0]
0xfffffe000818ee8c 682240f9 ldr x8, [x19, #0x40]
0xfffffe000818ee90 680000b4 cbz x8, #0xfffffe000818ee9c
0xfffffe000818ee94 081540f9 ldr x8, [x8, #0x28]
0xfffffe000818ee98 e81f00f9 str x8, [sp, #0x38]
0xfffffe000818ee9c a68302d1 sub x6, x29, #0xa0
0xfffffe000818eea0 e00313aa mov x0, x19
0xfffffe000818eea4 23028052 mov w3, #0x11
0xfffffe000818eea8 e41f40f9 ldr x4, [sp, #0x38]
0xfffffe000818eeac 05008252 mov w5, #0x1000
0xfffffe000818eeb0 c0bdfd97 bl #0xfffffe00080fe5b0
0xfffffe000818eeb4 a80356b8 ldur w8, [x29, #-0xa0]
0xfffffe000818eeb8 f49b40b9 ldr w20, [sp, #0x98]
0xfffffe000818eebc 08040035 cbnz w8, #0xfffffe000818ef3c
0xfffffe000818eec0 21000014 b #0xfffffe000818ef44
0xfffffe000818eec4 f36340f9 ldr x19, [sp, #0xc0]
0xfffffe000818eec8 a9028037 tbnz w9, #0x10, #0xfffffe000818ef1c
0xfffffe000818eecc f49b40b9 ldr w20, [sp, #0x98]
0xfffffe000818eed0 c9000037 tbnz w9, #0, #0xfffffe000818eee8
0xfffffe000818eed4 ff1a0071 cmp w23, #6
0xfffffe000818eed8 010e0054 b.ne #0xfffffe000818f098
0xfffffe000818eedc a80354f8 ldur x8, [x29, #-0xc0]
0xfffffe000818eee0 08594139 ldrb w8, [x8, #0x56]
0xfffffe000818eee4 e80d0037 tbnz w8, #0, #0xfffffe000818f0a0
0xfffffe000818eee8 28108052 mov w8, #0x81
0xfffffe000818eeec 2801080a and w8, w9, w8
0xfffffe000818eef0 09078052 mov w9, #0x38
0xfffffe000818eef4 8a058052 mov w10, #0x2c
0xfffffe000818eef8 1f050271 cmp w8, #0x81
0xfffffe000818eefc 4301891a csel w3, w10, w9, eq
0xfffffe000818ef00 09000014 b #0xfffffe000818ef24
0xfffffe000818ef04 d7028052 mov w23, #0x16
0xfffffe000818ef08 fa3b40f9 ldr x26, [sp, #0x70]
0xfffffe000818ef0c 15060034 cbz w21, #0xfffffe000818efcc
0xfffffe000818ef10 1b0080d2 mov x27, #0
0xfffffe000818ef14 f46340f9 ldr x20, [sp, #0xc0]
0xfffffe000818ef18 8dffff17 b #0xfffffe000818ed4c
0xfffffe000818ef1c 03058052 mov w3, #0x28
0xfffffe000818ef20 f49b40b9 ldr w20, [sp, #0x98]
0xfffffe000818ef24 bf0316b8 stur wzr, [x29, #-0xa0]
0xfffffe000818ef28 a48302d1 sub x4, x29, #0xa0
0xfffffe000818ef2c e00313aa mov x0, x19
0xfffffe000818ef30 89c3fd97 bl #0xfffffe00080ffd54
0xfffffe000818ef34 a80356b8 ldur w8, [x29, #-0xa0]
0xfffffe000818ef38 68000034 cbz w8, #0xfffffe000818ef44
0xfffffe000818ef3c e00313aa mov x0, x19
0xfffffe000818ef40 daa9fd97 bl #0xfffffe00080f96a8
0xfffffe000818ef44 9f020071 cmp w20, #0
0xfffffe000818ef48 f402941a csel w20, w23, w20, eq
0xfffffe000818ef4c 190200b4 cbz x25, #0xfffffe000818ef8c
0xfffffe000818ef50 284f40b9 ldr w8, [x25, #0x4c]
0xfffffe000818ef54 08010d32 orr w8, w8, #0x80000
0xfffffe000818ef58 284f00b9 str w8, [x25, #0x4c]
0xfffffe000818ef5c 375700b9 str w23, [x25, #0x54]
0xfffffe000818ef60 09000014 b #0xfffffe000818ef84
0xfffffe000818ef64 28410291 add x8, x9, #0x90
0xfffffe000818ef68 090540b9 ldr w9, [x8, #4]
0xfffffe000818ef6c 29010d32 orr w9, w9, #0x80000
0xfffffe000818ef70 090500b9 str w9, [x8, #4]
0xfffffe000818ef74 ff9f00b9 str wzr, [sp, #0x9c]
0xfffffe000818ef78 75a0ff35 cbnz w21, #0xfffffe000818e384
0xfffffe000818ef7c 14008052 mov w20, #0
0xfffffe000818ef80 790000b4 cbz x25, #0xfffffe000818ef8c
0xfffffe000818ef84 e00319aa mov x0, x25
0xfffffe000818ef88 07d2ff97 bl #0xfffffe00081837a4
0xfffffe000818ef8c e00314aa mov x0, x20
0xfffffe000818ef90 fd7b59a9 ldp x29, x30, [sp, #0x190]
0xfffffe000818ef94 f44f58a9 ldp x20, x19, [sp, #0x180]
0xfffffe000818ef98 f65757a9 ldp x22, x21, [sp, #0x170]
0xfffffe000818ef9c f85f56a9 ldp x24, x23, [sp, #0x160]
0xfffffe000818efa0 fa6755a9 ldp x26, x25, [sp, #0x150]
0xfffffe000818efa4 fc6f54a9 ldp x28, x27, [sp, #0x140]
0xfffffe000818efa8 ff830691 add sp, sp, #0x1a0
0xfffffe000818efac ff0f5fd6 retab 
0xfffffe000818efb0 1f1140f1 cmp x8, #4, lsl #12
0xfffffe000818efb4 a189ff54 b.ne #0xfffffe000818e0e8
0xfffffe000818efb8 990f00b5 cbnz x25, #0xfffffe000818f1a8
0xfffffe000818efbc 28018052 mov w8, #9
0xfffffe000818efc0 e8ab00b9 str w8, [sp, #0xa8]
0xfffffe000818efc4 33008052 mov w19, #1
0xfffffe000818efc8 4dfcff17 b #0xfffffe000818e0fc
0xfffffe000818efcc 14008052 mov w20, #0
0xfffffe000818efd0 33008052 mov w19, #1
0xfffffe000818efd4 3aeeffb5 cbnz x26, #0xfffffe000818ed98
0xfffffe000818efd8 9dffff17 b #0xfffffe000818ee4c
0xfffffe000818efdc 100080d2 mov x16, #0
0xfffffe000818efe0 09fe44f9 ldr x9, [x16, #0x9f8]
0xfffffe000818efe4 a90000b4 cbz x9, #0xfffffe000818eff8
0xfffffe000818efe8 2a0140b9 ldr w10, [x9]
0xfffffe000818efec 6a000034 cbz w10, #0xfffffe000818eff8
0xfffffe000818eff0 2b2140b9 ldr w11, [x9, #0x20]
0xfffffe000818eff4 03000014 b #0xfffffe000818f000
0xfffffe000818eff8 097640b9 ldr w9, [x16, #0x74]
0xfffffe000818effc 2b5d1753 ubfx w11, w9, #0x17, #1
0xfffffe000818f000 f00308aa mov x16, x8
0xfffffe000818f004 f10314aa mov x17, x20
0xfffffe000818f008 f1ddfaf2 movk x17, #0xd6ef, lsl #48
0xfffffe000818f00c 301ac1da autda x16, x17
0xfffffe000818f010 e90310aa mov x9, x16
0xfffffe000818f014 0a2649b9 ldr w10, [x16, #0x924]
0xfffffe000818f018 7f010071 cmp w11, #0
0xfffffe000818f01c 2b008052 mov w11, #1
0xfffffe000818f020 6b058b1a cinc w11, w11, ne
0xfffffe000818f024 4b7d0b1b mul w11, w10, w11
0xfffffe000818f028 0c4d01b0 adrp x12, #0xfffffe000ab30000
0xfffffe000818f02c 8ce544b9 ldr w12, [x12, #0x4e4]
0xfffffe000818f030 6b7d0c1b mul w11, w11, w12
0xfffffe000818f034 ecb340b9 ldr w12, [sp, #0xb0]
0xfffffe000818f038 7f010c6b cmp w11, w12
0xfffffe000818f03c 6b318c1a csel w11, w11, w12, lo
0xfffffe000818f040 0c02a052 mov w12, #0x100000
0xfffffe000818f044 7f014471 cmp w11, #0x100, lsl #12
0xfffffe000818f048 6b318c1a csel w11, w11, w12, lo
0xfffffe000818f04c ebb300b9 str w11, [sp, #0xb0]
0xfffffe000818f050 f00308aa mov x16, x8
0xfffffe000818f054 f10314aa mov x17, x20
0xfffffe000818f058 f1ddfaf2 movk x17, #0xd6ef, lsl #48
0xfffffe000818f05c 301ac1da autda x16, x17
0xfffffe000818f060 08fe44f9 ldr x8, [x16, #0x9f8]
0xfffffe000818f064 a80000b4 cbz x8, #0xfffffe000818f078
0xfffffe000818f068 0b0140b9 ldr w11, [x8]
0xfffffe000818f06c 6b000034 cbz w11, #0xfffffe000818f078
0xfffffe000818f070 082140b9 ldr w8, [x8, #0x20]
0xfffffe000818f074 03000014 b #0xfffffe000818f080
0xfffffe000818f078 287540b9 ldr w8, [x9, #0x74]
0xfffffe000818f07c 085d1753 ubfx w8, w8, #0x17, #1
0xfffffe000818f080 89008052 mov w9, #4
0xfffffe000818f084 5f110071 cmp w10, #4
0xfffffe000818f088 4931891a csel w9, w10, w9, lo
0xfffffe000818f08c 1f010071 cmp w8, #0
0xfffffe000818f090 e803891a csel w8, wzr, w9, eq
0xfffffe000818f094 8bfcff17 b #0xfffffe000818e2c0
0xfffffe000818f098 03058052 mov w3, #0x28
0xfffffe000818f09c a2ffff17 b #0xfffffe000818ef24
0xfffffe000818f0a0 03058052 mov w3, #0x28
0xfffffe000818f0a4 d7008052 mov w23, #6
0xfffffe000818f0a8 9fffff17 b #0xfffffe000818ef24
0xfffffe000818f0ac e0031aaa mov x0, x26
0xfffffe000818f0b0 e10318aa mov x1, x24
0xfffffe000818f0b4 22008052 mov w2, #1
0xfffffe000818f0b8 3873fa97 bl #0xfffffe000802bd98
0xfffffe000818f0bc 42ffff17 b #0xfffffe000818edc4
0xfffffe000818f0c0 e0031aaa mov x0, x26
0xfffffe000818f0c4 e10318aa mov x1, x24
0xfffffe000818f0c8 4e76fa97 bl #0xfffffe000802ca00
0xfffffe000818f0cc 4fffff17 b #0xfffffe000818ee08
0xfffffe000818f0d0 e0031aaa mov x0, x26
0xfffffe000818f0d4 e10318aa mov x1, x24
0xfffffe000818f0d8 4a76fa97 bl #0xfffffe000802ca00
0xfffffe000818f0dc 5cffff17 b #0xfffffe000818ee4c
0xfffffe000818f0e0 8876ffd0 adrp x8, #0xfffffe0007061000
0xfffffe000818f0e4 08011d91 add x8, x8, #0x740
0xfffffe000818f0e8 89ea8052 mov w9, #0x754
0xfffffe000818f0ec e82700a9 stp x8, x9, [sp]
0xfffffe000818f0f0 8076ffd0 adrp x0, #0xfffffe0007061000
0xfffffe000818f0f4 00482291 add x0, x0, #0x892
0xfffffe000818f0f8 e0771694 bl #0xfffffe000872d078
0xfffffe000818f0fc 8876ffd0 adrp x8, #0xfffffe0007061000
0xfffffe000818f100 08011d91 add x8, x8, #0x740
0xfffffe000818f104 69ba8052 mov w9, #0x5d3
0xfffffe000818f108 e82700a9 stp x8, x9, [sp]
0xfffffe000818f10c 8076ffd0 adrp x0, #0xfffffe0007061000
0xfffffe000818f110 00802191 add x0, x0, #0x860
0xfffffe000818f114 d9771694 bl #0xfffffe000872d078
0xfffffe000818f118 e878ff90 adrp x8, #0xfffffe00070ab000
0xfffffe000818f11c 08cd1a91 add x8, x8, #0x6b3
0xfffffe000818f120 49398052 mov w9, #0x1ca
0xfffffe000818f124 e82700a9 stp x8, x9, [sp]
0xfffffe000818f128 e078ff90 adrp x0, #0xfffffe00070ab000
0xfffffe000818f12c 00681a91 add x0, x0, #0x69a
0xfffffe000818f130 d2771694 bl #0xfffffe000872d078
0xfffffe000818f134 8876ffd0 adrp x8, #0xfffffe0007061000
0xfffffe000818f138 08011d91 add x8, x8, #0x740
0xfffffe000818f13c 89ed8052 mov w9, #0x76c
0xfffffe000818f140 e82700a9 stp x8, x9, [sp]
0xfffffe000818f144 8076ffd0 adrp x0, #0xfffffe0007061000
0xfffffe000818f148 00d42291 add x0, x0, #0x8b5
0xfffffe000818f14c cb771694 bl #0xfffffe000872d078
0xfffffe000818f150 4b9a8052 mov w11, #0x4d2
0xfffffe000818f154 8876ffd0 adrp x8, #0xfffffe0007061000
0xfffffe000818f158 08011d91 add x8, x8, #0x740
0xfffffe000818f15c 09008852 mov w9, #0x4000
0xfffffe000818f160 8a76ffd0 adrp x10, #0xfffffe0007061000
0xfffffe000818f164 4a612091 add x10, x10, #0x818
0xfffffe000818f168 e8af01a9 stp x8, x11, [sp, #0x18]
0xfffffe000818f16c fca700a9 stp x28, x9, [sp, #8]
0xfffffe000818f170 ea0300f9 str x10, [sp]
0xfffffe000818f174 8076ffd0 adrp x0, #0xfffffe0007061000
0xfffffe000818f178 00381e91 add x0, x0, #0x78e
0xfffffe000818f17c bf771694 bl #0xfffffe000872d078
0xfffffe000818f180 08068152 mov w8, #0x830
0xfffffe000818f184 8976ffd0 adrp x9, #0xfffffe0007061000
0xfffffe000818f188 29011d91 add x9, x9, #0x740
0xfffffe000818f18c e9a300a9 stp x9, x8, [sp, #8]
0xfffffe000818f190 8876ffd0 adrp x8, #0xfffffe0007061000
0xfffffe000818f194 08612091 add x8, x8, #0x818
0xfffffe000818f198 e80300f9 str x8, [sp]
0xfffffe000818f19c 8076ffd0 adrp x0, #0xfffffe0007061000
0xfffffe000818f1a0 00382391 add x0, x0, #0x8ce
0xfffffe000818f1a4 b5771694 bl #0xfffffe000872d078
0xfffffe000818f1a8 48a28052 mov w8, #0x512
0xfffffe000818f1ac 8976ffd0 adrp x9, #0xfffffe0007061000
0xfffffe000818f1b0 29011d91 add x9, x9, #0x740
0xfffffe000818f1b4 8a76ffd0 adrp x10, #0xfffffe0007061000
0xfffffe000818f1b8 4a612091 add x10, x10, #0x818
0xfffffe000818f1bc e9a300a9 stp x9, x8, [sp, #8]
0xfffffe000818f1c0 ea0300f9 str x10, [sp]
0xfffffe000818f1c4 8076ffd0 adrp x0, #0xfffffe0007061000
0xfffffe000818f1c8 008c2091 add x0, x0, #0x823
0xfffffe000818f1cc ab771694 bl #0xfffffe000872d078