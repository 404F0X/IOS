"""Literal owner cold blocks generated from exact bound sptm-complete.asm."""
B=0xfffffff027000000
def diagnostic(r,entry):
 x=r.x
 if entry==0x8fae4:
  # 0x8fae4 e803092a mov w8, w9
  x[8]=(x[9]&0xffffffff)&0xffffffff
  # 0x8fae8 e903172a mov w9, w23
  x[9]=(x[23]&0xffffffff)&0xffffffff
  # 0x8faec 8a8dbf10 adr x10, #0xfffffff02700ec9c
  x[10]=(18446744005644446876)&((1<<64)-1)
  # 0x8faf0 1f2003d5 nop 
  # 0x8faf4 eb8cbf50 adr x11, #0xfffffff02700ec92
  x[11]=(18446744005644446866)&((1<<64)-1)
  # 0x8faf8 1f2003d5 nop 
  # 0x8fafc eae304a9 stp x10, x24, [sp, #0x48]
  r.write(0x8fafc,r.s["sp"]+72,x[10],8)
  r.write(0x8fafc,r.s["sp"]+80,x[24],8)
  # 0x8fb00 f42f02a9 stp x20, x11, [sp, #0x20]
  r.write(0x8fb00,r.s["sp"]+32,x[20],8)
  r.write(0x8fb00,r.s["sp"]+40,x[11],8)
  # 0x8fb04 8b92bf50 adr x11, #0xfffffff02700ed56
  x[11]=(18446744005644447062)&((1<<64)-1)
  # 0x8fb08 1f2003d5 nop 
  # 0x8fb0c 4c098052 mov w12, #0x4a
  x[12]=(74)&0xffffffff
  # 0x8fb10 ec2f01a9 stp x12, x11, [sp, #0x10]
  r.write(0x8fb10,r.s["sp"]+16,x[12],8)
  r.write(0x8fb10,r.s["sp"]+24,x[11],8)
  # 0x8fb14 8b8bbf70 adr x11, #0xfffffff02700ec87
  x[11]=(18446744005644446855)&((1<<64)-1)
  # 0x8fb18 1f2003d5 nop 
  # 0x8fb1c ec8abf70 adr x12, #0xfffffff02700ec7b
  x[12]=(18446744005644446843)&((1<<64)-1)
  # 0x8fb20 1f2003d5 nop 
  # 0x8fb24 ec2f00a9 stp x12, x11, [sp]
  r.write(0x8fb24,r.s["sp"]+0,x[12],8)
  r.write(0x8fb24,r.s["sp"]+8,x[11],8)
  # 0x8fb28 ab8ebf50 adr x11, #0xfffffff02700ecfe
  x[11]=(18446744005644446974)&((1<<64)-1)
  # 0x8fb2c 1f2003d5 nop 
  # 0x8fb30 eba703a9 stp x11, x9, [sp, #0x38]
  r.write(0x8fb30,r.s["sp"]+56,x[11],8)
  r.write(0x8fb30,r.s["sp"]+64,x[9],8)
  # 0x8fb34 6188bf70 adr x1, #0xfffffff02700ec43
  x[1]=(18446744005644446787)&((1<<64)-1)
  # 0x8fb38 1f2003d5 nop 
  # 0x8fb3c e81b00f9 str x8, [sp, #0x30]
  r.write(0x8fb3c,r.s["sp"]+48,x[8],8)
  # 0x8fb40 40068052 mov w0, #0x32
  x[0]=(50)&0xffffffff
  # 0x8fb44 c8130094 bl #0xfffffff027094a64
  r.invoke(0x8fb44,18446744005644995172,0x8fb48)
  return
 if entry==0x8fbf0:
  # 0x8fbf0 e92300f9 str x9, [sp, #0x40]
  r.write(0x8fbf0,r.s["sp"]+64,x[9],8)
  # 0x8fbf4 c9d6bf70 adr x9, #0xfffffff02700f6cf
  x[9]=(18446744005644449487)&((1<<64)-1)
  # 0x8fbf8 1f2003d5 nop 
  # 0x8fbfc 0ad6bf70 adr x10, #0xfffffff02700f6bf
  x[10]=(18446744005644449471)&((1<<64)-1)
  # 0x8fc00 1f2003d5 nop 
  # 0x8fc04 e82703a9 stp x8, x9, [sp, #0x30]
  r.write(0x8fc04,r.s["sp"]+48,x[8],8)
  r.write(0x8fc04,r.s["sp"]+56,x[9],8)
  # 0x8fc08 f42b02a9 stp x20, x10, [sp, #0x20]
  r.write(0x8fc08,r.s["sp"]+32,x[20],8)
  r.write(0x8fc08,r.s["sp"]+40,x[10],8)
  # 0x8fc0c 488abf50 adr x8, #0xfffffff02700ed56
  x[8]=(18446744005644447062)&((1<<64)-1)
  # 0x8fc10 1f2003d5 nop 
  # 0x8fc14 a90f8052 mov w9, #0x7d
  x[9]=(125)&0xffffffff
  # 0x8fc18 aad4bf30 adr x10, #0xfffffff02700f6ad
  x[10]=(18446744005644449453)&((1<<64)-1)
  # 0x8fc1c 1f2003d5 nop 
  # 0x8fc20 e92301a9 stp x9, x8, [sp, #0x10]
  r.write(0x8fc20,r.s["sp"]+16,x[9],8)
  r.write(0x8fc20,r.s["sp"]+24,x[8],8)
  # 0x8fc24 88d3bf70 adr x8, #0xfffffff02700f697
  x[8]=(18446744005644449431)&((1<<64)-1)
  # 0x8fc28 1f2003d5 nop 
  # 0x8fc2c 8189bf10 adr x1, #0xfffffff02700ed5c
  x[1]=(18446744005644447068)&((1<<64)-1)
  # 0x8fc30 1f2003d5 nop 
  # 0x8fc34 e82b00a9 stp x8, x10, [sp]
  r.write(0x8fc34,r.s["sp"]+0,x[8],8)
  r.write(0x8fc34,r.s["sp"]+8,x[10],8)
  # 0x8fc38 a0008052 mov w0, #5
  x[0]=(5)&0xffffffff
  # 0x8fc3c 8a130094 bl #0xfffffff027094a64
  r.invoke(0x8fc3c,18446744005644995172,0x8fc40)
  return
 if entry==0x8fc40:
  # 0x8fc40 e8068052 mov w8, #0x37
  x[8]=(55)&0xffffffff
  # 0x8fc44 c9d5bf30 adr x9, #0xfffffff02700f6fd
  x[9]=(18446744005644449533)&((1<<64)-1)
  # 0x8fc48 1f2003d5 nop 
  # 0x8fc4c e9a302a9 stp x9, x8, [sp, #0x28]
  r.write(0x8fc4c,r.s["sp"]+40,x[9],8)
  r.write(0x8fc4c,r.s["sp"]+48,x[8],8)
  # 0x8fc50 08d5bf50 adr x8, #0xfffffff02700f6f2
  x[8]=(18446744005644449522)&((1<<64)-1)
  # 0x8fc54 1f2003d5 nop 
  # 0x8fc58 0a128052 mov w10, #0x90
  x[10]=(144)&0xffffffff
  # 0x8fc5c e8e301a9 stp x8, x24, [sp, #0x18]
  r.write(0x8fc5c,r.s["sp"]+24,x[8],8)
  r.write(0x8fc5c,r.s["sp"]+32,x[24],8)
  # 0x8fc60 68d2bf30 adr x8, #0xfffffff02700f6ad
  x[8]=(18446744005644449453)&((1<<64)-1)
  # 0x8fc64 1f2003d5 nop 
  # 0x8fc68 a9d3bf50 adr x9, #0xfffffff02700f6de
  x[9]=(18446744005644449502)&((1<<64)-1)
  # 0x8fc6c 1f2003d5 nop 
  # 0x8fc70 01c1bf10 adr x1, #0xfffffff02700f490
  x[1]=(18446744005644448912)&((1<<64)-1)
  # 0x8fc74 1f2003d5 nop 
  # 0x8fc78 e8ab00a9 stp x8, x10, [sp, #8]
  r.write(0x8fc78,r.s["sp"]+8,x[8],8)
  r.write(0x8fc78,r.s["sp"]+16,x[10],8)
  # 0x8fc7c e90300f9 str x9, [sp]
  r.write(0x8fc7c,r.s["sp"]+0,x[9],8)
  # 0x8fc80 00018052 mov w0, #8
  x[0]=(8)&0xffffffff
  # 0x8fc84 78130094 bl #0xfffffff027094a64
  r.invoke(0x8fc84,18446744005644995172,0x8fc88)
  return
 if entry==0x8fc88:
  # 0x8fc88 680a4039 ldrb w8, [x19, #2]
  x[8]=r.read(0x8fc88,x[19]+2,1)
  # 0x8fc8c c980bf30 adr x9, #0xfffffff02700eca5
  x[9]=(18446744005644446885)&((1<<64)-1)
  # 0x8fc90 1f2003d5 nop 
  # 0x8fc94 e9db04a9 stp x9, x22, [sp, #0x48]
  r.write(0x8fc94,r.s["sp"]+72,x[9],8)
  r.write(0x8fc94,r.s["sp"]+80,x[22],8)
  # 0x8fc98 2980bf10 adr x9, #0xfffffff02700ec9c
  x[9]=(18446744005644446876)&((1<<64)-1)
  # 0x8fc9c 1f2003d5 nop 
  # 0x8fca0 8a7fbf50 adr x10, #0xfffffff02700ec92
  x[10]=(18446744005644446866)&((1<<64)-1)
  # 0x8fca4 1f2003d5 nop 
  # 0x8fca8 e9e303a9 stp x9, x24, [sp, #0x38]
  r.write(0x8fca8,r.s["sp"]+56,x[9],8)
  r.write(0x8fca8,r.s["sp"]+64,x[24],8)
  # 0x8fcac eaa302a9 stp x10, x8, [sp, #0x28]
  r.write(0x8fcac,r.s["sp"]+40,x[10],8)
  r.write(0x8fcac,r.s["sp"]+48,x[8],8)
  # 0x8fcb0 e87ebf50 adr x8, #0xfffffff02700ec8e
  x[8]=(18446744005644446862)&((1<<64)-1)
  # 0x8fcb4 1f2003d5 nop 
  # 0x8fcb8 49078052 mov w9, #0x3a
  x[9]=(58)&0xffffffff
  # 0x8fcbc 4a7ebf70 adr x10, #0xfffffff02700ec87
  x[10]=(18446744005644446855)&((1<<64)-1)
  # 0x8fcc0 1f2003d5 nop 
  # 0x8fcc4 e8cf01a9 stp x8, x19, [sp, #0x18]
  r.write(0x8fcc4,r.s["sp"]+24,x[8],8)
  r.write(0x8fcc4,r.s["sp"]+32,x[19],8)
  # 0x8fcc8 eaa700a9 stp x10, x9, [sp, #8]
  r.write(0x8fcc8,r.s["sp"]+8,x[10],8)
  r.write(0x8fcc8,r.s["sp"]+16,x[9],8)
  # 0x8fccc 687dbf70 adr x8, #0xfffffff02700ec7b
  x[8]=(18446744005644446843)&((1<<64)-1)
  # 0x8fcd0 1f2003d5 nop 
  # 0x8fcd4 617bbf70 adr x1, #0xfffffff02700ec43
  x[1]=(18446744005644446787)&((1<<64)-1)
  # 0x8fcd8 1f2003d5 nop 
  # 0x8fcdc e80300f9 str x8, [sp]
  r.write(0x8fcdc,r.s["sp"]+0,x[8],8)
  # 0x8fce0 e0058052 mov w0, #0x2f
  x[0]=(47)&0xffffffff
  # 0x8fce4 60130094 bl #0xfffffff027094a64
  r.invoke(0x8fce4,18446744005644995172,0x8fce8)
  return
 if entry==0x8fce8:
  # 0x8fce8 e803172a mov w8, w23
  x[8]=(x[23]&0xffffffff)&0xffffffff
  # 0x8fcec 897dbf10 adr x9, #0xfffffff02700ec9c
  x[9]=(18446744005644446876)&((1<<64)-1)
  # 0x8fcf0 1f2003d5 nop 
  # 0x8fcf4 ea7cbf50 adr x10, #0xfffffff02700ec92
  x[10]=(18446744005644446866)&((1<<64)-1)
  # 0x8fcf8 1f2003d5 nop 
  # 0x8fcfc f42b02a9 stp x20, x10, [sp, #0x20]
  r.write(0x8fcfc,r.s["sp"]+32,x[20],8)
  r.write(0x8fcfc,r.s["sp"]+40,x[10],8)
  # 0x8fd00 aa82bf50 adr x10, #0xfffffff02700ed56
  x[10]=(18446744005644447062)&((1<<64)-1)
  # 0x8fd04 1f2003d5 nop 
  # 0x8fd08 eb098052 mov w11, #0x4f
  x[11]=(79)&0xffffffff
  # 0x8fd0c eb2b01a9 stp x11, x10, [sp, #0x10]
  r.write(0x8fd0c,r.s["sp"]+16,x[11],8)
  r.write(0x8fd0c,r.s["sp"]+24,x[10],8)
  # 0x8fd10 aa7bbf70 adr x10, #0xfffffff02700ec87
  x[10]=(18446744005644446855)&((1<<64)-1)
  # 0x8fd14 1f2003d5 nop 
  # 0x8fd18 0b7bbf70 adr x11, #0xfffffff02700ec7b
  x[11]=(18446744005644446843)&((1<<64)-1)
  # 0x8fd1c 1f2003d5 nop 
  # 0x8fd20 eb2b00a9 stp x11, x10, [sp]
  r.write(0x8fd20,r.s["sp"]+0,x[11],8)
  r.write(0x8fd20,r.s["sp"]+8,x[10],8)
  # 0x8fd24 c181bf10 adr x1, #0xfffffff02700ed5c
  x[1]=(18446744005644447068)&((1<<64)-1)
  # 0x8fd28 1f2003d5 nop 
  # 0x8fd2c e9e303a9 stp x9, x24, [sp, #0x38]
  r.write(0x8fd2c,r.s["sp"]+56,x[9],8)
  r.write(0x8fd2c,r.s["sp"]+64,x[24],8)
  # 0x8fd30 e81b00f9 str x8, [sp, #0x30]
  r.write(0x8fd30,r.s["sp"]+48,x[8],8)
  # 0x8fd34 40028052 mov w0, #0x12
  x[0]=(18)&0xffffffff
  # 0x8fd38 4b130094 bl #0xfffffff027094a64
  r.invoke(0x8fd38,18446744005644995172,0x8fd3c)
  return
 if entry==0x8fd3c:
  # 0x8fd3c c874be70 adr x8, #0xfffffff02700cbd7
  x[8]=(18446744005644438487)&((1<<64)-1)
  # 0x8fd40 1f2003d5 nop 
  # 0x8fd44 09008152 mov w9, #0x800
  x[9]=(2048)&0xffffffff
  # 0x8fd48 e82700a9 stp x8, x9, [sp]
  r.write(0x8fd48,r.s["sp"]+0,x[8],8)
  r.write(0x8fd48,r.s["sp"]+8,x[9],8)
  # 0x8fd4c e072be50 adr x0, #0xfffffff02700cbaa
  x[0]=(18446744005644438442)&((1<<64)-1)
  # 0x8fd50 1f2003d5 nop 
  # 0x8fd54 3c130094 bl #0xfffffff027094a44
  r.invoke(0x8fd54,18446744005644995140,0x8fd58)
  return
 if entry==0x8fd58:
  # 0x8fd58 68e1be50 adr x8, #0xfffffff02700d986
  x[8]=(18446744005644441990)&((1<<64)-1)
  # 0x8fd5c 1f2003d5 nop 
  # 0x8fd60 e80300f9 str x8, [sp]
  r.write(0x8fd60,r.s["sp"]+0,x[8],8)
  # 0x8fd64 00e0be10 adr x0, #0xfffffff02700d964
  x[0]=(18446744005644441956)&((1<<64)-1)
  # 0x8fd68 1f2003d5 nop 
  # 0x8fd6c 46130094 bl #0xfffffff027094a84
  r.invoke(0x8fd6c,18446744005644995204,0x8fd70)
  return
 if entry==0x8fd70:
  # 0x8fd70 68e8be30 adr x8, #0xfffffff02700da7d
  x[8]=(18446744005644442237)&((1<<64)-1)
  # 0x8fd74 1f2003d5 nop 
  # 0x8fd78 e85300a9 stp x8, x20, [sp]
  r.write(0x8fd78,r.s["sp"]+0,x[8],8)
  r.write(0x8fd78,r.s["sp"]+8,x[20],8)
  # 0x8fd7c e0e6be50 adr x0, #0xfffffff02700da5a
  x[0]=(18446744005644442202)&((1<<64)-1)
  # 0x8fd80 1f2003d5 nop 
  # 0x8fd84 40130094 bl #0xfffffff027094a84
  r.invoke(0x8fd84,18446744005644995204,0x8fd88)
  return
 if entry==0x8fd88:
  # 0x8fd88 680a4039 ldrb w8, [x19, #2]
  x[8]=r.read(0x8fd88,x[19]+2,1)
  # 0x8fd8c ea03172a mov w10, w23
  x[10]=(x[23]&0xffffffff)&0xffffffff
  # 0x8fd90 2bfb3ed5 mrs x11, s3_6_c15_c11_1
  x[11]=r.a.read(B+0x8fd90,'s3_6_c15_c11_1')
  # 0x8fd94 6b415039 ldrb w11, [x11, #0x410]
  x[11]=r.read(0x8fd94,x[11]+1040,1)
  # 0x8fd98 ec7cbf10 adr x12, #0xfffffff02700ed34
  x[12]=(18446744005644447028)&((1<<64)-1)
  # 0x8fd9c 1f2003d5 nop 
  # 0x8fda0 eca705a9 stp x12, x9, [sp, #0x58]
  r.write(0x8fda0,r.s["sp"]+88,x[12],8)
  r.write(0x8fda0,r.s["sp"]+96,x[9],8)
  # 0x8fda4 297bbf70 adr x9, #0xfffffff02700ed0b
  x[9]=(18446744005644446987)&((1<<64)-1)
  # 0x8fda8 1f2003d5 nop 
  # 0x8fdac e9af04a9 stp x9, x11, [sp, #0x48]
  r.write(0x8fdac,r.s["sp"]+72,x[9],8)
  r.write(0x8fdac,r.s["sp"]+80,x[11],8)
  # 0x8fdb0 ea2300f9 str x10, [sp, #0x40]
  r.write(0x8fdb0,r.s["sp"]+64,x[10],8)
  # 0x8fdb4 497abf50 adr x9, #0xfffffff02700ecfe
  x[9]=(18446744005644446974)&((1<<64)-1)
  # 0x8fdb8 1f2003d5 nop 
  # 0x8fdbc aa76bf50 adr x10, #0xfffffff02700ec92
  x[10]=(18446744005644446866)&((1<<64)-1)
  # 0x8fdc0 1f2003d5 nop 
  # 0x8fdc4 e82703a9 stp x8, x9, [sp, #0x30]
  r.write(0x8fdc4,r.s["sp"]+48,x[8],8)
  r.write(0x8fdc4,r.s["sp"]+56,x[9],8)
  # 0x8fdc8 f32b02a9 stp x19, x10, [sp, #0x20]
  r.write(0x8fdc8,r.s["sp"]+32,x[19],8)
  r.write(0x8fdc8,r.s["sp"]+40,x[10],8)
  # 0x8fdcc 0876bf50 adr x8, #0xfffffff02700ec8e
  x[8]=(18446744005644446862)&((1<<64)-1)
  # 0x8fdd0 1f2003d5 nop 
  # 0x8fdd4 89088052 mov w9, #0x44
  x[9]=(68)&0xffffffff
  # 0x8fdd8 6a75bf70 adr x10, #0xfffffff02700ec87
  x[10]=(18446744005644446855)&((1<<64)-1)
  # 0x8fddc 1f2003d5 nop 
  # 0x8fde0 e92301a9 stp x9, x8, [sp, #0x10]
  r.write(0x8fde0,r.s["sp"]+16,x[9],8)
  r.write(0x8fde0,r.s["sp"]+24,x[8],8)
  # 0x8fde4 a874bf70 adr x8, #0xfffffff02700ec7b
  x[8]=(18446744005644446843)&((1<<64)-1)
  # 0x8fde8 1f2003d5 nop 
  # 0x8fdec 6176bf70 adr x1, #0xfffffff02700ecbb
  x[1]=(18446744005644446907)&((1<<64)-1)
  # 0x8fdf0 1f2003d5 nop 
  # 0x8fdf4 e82b00a9 stp x8, x10, [sp]
  r.write(0x8fdf4,r.s["sp"]+0,x[8],8)
  r.write(0x8fdf4,r.s["sp"]+8,x[10],8)
  # 0x8fdf8 00068052 mov w0, #0x30
  x[0]=(48)&0xffffffff
  # 0x8fdfc 1a130094 bl #0xfffffff027094a64
  r.invoke(0x8fdfc,18446744005644995172,0x8fe00)
  return
 if entry==0x8fe00:
  # 0x8fe00 c8dfbe10 adr x8, #0xfffffff02700d9f8
  x[8]=(18446744005644442104)&((1<<64)-1)
  # 0x8fe04 1f2003d5 nop 
  # 0x8fe08 e80300f9 str x8, [sp]
  r.write(0x8fe08,r.s["sp"]+0,x[8],8)
  # 0x8fe0c 60dcbe70 adr x0, #0xfffffff02700d99b
  x[0]=(18446744005644442011)&((1<<64)-1)
  # 0x8fe10 1f2003d5 nop 
  # 0x8fe14 1c130094 bl #0xfffffff027094a84
  r.invoke(0x8fe14,18446744005644995204,0x8fe18)
  return
 raise ValueError(("unknown owner diagnostic",hex(entry)))
