"""Literal owner cold blocks generated from exact bound sptm-complete.asm."""
B=0xfffffff027000000
def diagnostic(r,entry):
 x=r.x
 if entry==0x868fc:
  # 0x868fc 291f4092 and x9, x25, #0xff
  x[9]=(x[25]&255)
  # 0x86900 6a0a4039 ldrb w10, [x19, #2]
  x[10]=r.read(0x86900,x[19]+2,1)
  # 0x86904 ab26c450 adr x11, #0xfffffff02700edda
  x[11]=(18446744005644447194)&((1<<64)-1)
  # 0x86908 1f2003d5 nop 
  # 0x8690c 4c77c410 adr x12, #0xfffffff02700f7f4
  x[12]=(18446744005644449780)&((1<<64)-1)
  # 0x86910 1f2003d5 nop 
  # 0x86914 ebd706a9 stp x11, x21, [sp, #0x68]
  r.write(0x86914,r.s["sp"]+104,x[11],8)
  r.write(0x86914,r.s["sp"]+112,x[21],8)
  # 0x86918 eca305a9 stp x12, x8, [sp, #0x58]
  r.write(0x86918,r.s["sp"]+88,x[12],8)
  r.write(0x86918,r.s["sp"]+96,x[8],8)
  # 0x8691c 88fec250 adr x8, #0xfffffff02700c8ee
  x[8]=(18446744005644437742)&((1<<64)-1)
  # 0x86920 1f2003d5 nop 
  # 0x86924 e88304a9 stp x8, x0, [sp, #0x48]
  r.write(0x86924,r.s["sp"]+72,x[8],8)
  r.write(0x86924,r.s["sp"]+80,x[0],8)
  # 0x86928 e92300f9 str x9, [sp, #0x40]
  r.write(0x86928,r.s["sp"]+64,x[9],8)
  # 0x8692c c8fdc210 adr x8, #0xfffffff02700c8e4
  x[8]=(18446744005644437732)&((1<<64)-1)
  # 0x86930 1f2003d5 nop 
  # 0x86934 6923c470 adr x9, #0xfffffff02700eda3
  x[9]=(18446744005644447139)&((1<<64)-1)
  # 0x86938 1f2003d5 nop 
  # 0x8693c ea2303a9 stp x10, x8, [sp, #0x30]
  r.write(0x8693c,r.s["sp"]+48,x[10],8)
  r.write(0x8693c,r.s["sp"]+56,x[8],8)
  # 0x86940 f32702a9 stp x19, x9, [sp, #0x20]
  r.write(0x86940,r.s["sp"]+32,x[19],8)
  r.write(0x86940,r.s["sp"]+40,x[9],8)
  # 0x86944 8822c470 adr x8, #0xfffffff02700ed97
  x[8]=(18446744005644447127)&((1<<64)-1)
  # 0x86948 1f2003d5 nop 
  # 0x8694c 891c8052 mov w9, #0xe4
  x[9]=(228)&0xffffffff
  # 0x86950 0afcc230 adr x10, #0xfffffff02700c8d1
  x[10]=(18446744005644437713)&((1<<64)-1)
  # 0x86954 1f2003d5 nop 
  # 0x86958 e92301a9 stp x9, x8, [sp, #0x10]
  r.write(0x86958,r.s["sp"]+16,x[9],8)
  r.write(0x86958,r.s["sp"]+24,x[8],8)
  # 0x8695c 68fbc210 adr x8, #0xfffffff02700c8c8
  x[8]=(18446744005644437704)&((1<<64)-1)
  # 0x86960 1f2003d5 nop 
  # 0x86964 8127c450 adr x1, #0xfffffff02700ee56
  x[1]=(18446744005644447318)&((1<<64)-1)
  # 0x86968 1f2003d5 nop 
  # 0x8696c e82b00a9 stp x8, x10, [sp]
  r.write(0x8696c,r.s["sp"]+0,x[8],8)
  r.write(0x8696c,r.s["sp"]+8,x[10],8)
  # 0x86970 60038052 mov w0, #0x1b
  x[0]=(27)&0xffffffff
  # 0x86974 3c380094 bl #0xfffffff027094a64
  r.invoke(0x86974,18446744005644995172,0x86978)
  return
 if entry==0x86978:
  # 0x86978 405dc310 adr x0, #0xfffffff02700d520
  x[0]=(18446744005644440864)&((1<<64)-1)
  # 0x8697c 1f2003d5 nop 
  # 0x86980 41380094 bl #0xfffffff027094a84
  r.invoke(0x86980,18446744005644995204,0x86984)
  return
 if entry==0x86984:
  # 0x86984 60fbc270 adr x0, #0xfffffff02700c8f3
  x[0]=(18446744005644437747)&((1<<64)-1)
  # 0x86988 1f2003d5 nop 
  # 0x8698c 3e380094 bl #0xfffffff027094a84
  r.invoke(0x8698c,18446744005644995204,0x86990)
  return
 if entry==0x86b78:
  # 0x86b78 68eec230 adr x8, #0xfffffff02700c945
  x[8]=(18446744005644437829)&((1<<64)-1)
  # 0x86b7c 1f2003d5 nop 
  # 0x86b80 e85f00a9 stp x8, x23, [sp]
  r.write(0x86b80,r.s["sp"]+0,x[8],8)
  r.write(0x86b80,r.s["sp"]+8,x[23],8)
  # 0x86b84 00edc270 adr x0, #0xfffffff02700c927
  x[0]=(18446744005644437799)&((1<<64)-1)
  # 0x86b88 1f2003d5 nop 
  # 0x86b8c be370094 bl #0xfffffff027094a84
  r.invoke(0x86b8c,18446744005644995204,0x86b90)
  return
 if entry==0x86b90:
  # 0x86b90 a8edc230 adr x8, #0xfffffff02700c945
  x[8]=(18446744005644437829)&((1<<64)-1)
  # 0x86b94 1f2003d5 nop 
  # 0x86b98 e84f00a9 stp x8, x19, [sp]
  r.write(0x86b98,r.s["sp"]+0,x[8],8)
  r.write(0x86b98,r.s["sp"]+8,x[19],8)
  # 0x86b9c e0edc230 adr x0, #0xfffffff02700c959
  x[0]=(18446744005644437849)&((1<<64)-1)
  # 0x86ba0 1f2003d5 nop 
  # 0x86ba4 b8370094 bl #0xfffffff027094a84
  r.invoke(0x86ba4,18446744005644995204,0x86ba8)
  return
 if entry==0x86bc0:
  # 0x86bc0 28ecc230 adr x8, #0xfffffff02700c945
  x[8]=(18446744005644437829)&((1<<64)-1)
  # 0x86bc4 1f2003d5 nop 
  # 0x86bc8 e80300f9 str x8, [sp]
  r.write(0x86bc8,r.s["sp"]+0,x[8],8)
  # 0x86bcc 00eec270 adr x0, #0xfffffff02700c98f
  x[0]=(18446744005644437903)&((1<<64)-1)
  # 0x86bd0 1f2003d5 nop 
  # 0x86bd4 9c370094 bl #0xfffffff027094a44
  r.invoke(0x86bd4,18446744005644995140,0x86bd8)
  return
 if entry==0x86bd8:
  # 0x86bd8 68ebc230 adr x8, #0xfffffff02700c945
  x[8]=(18446744005644437829)&((1<<64)-1)
  # 0x86bdc 1f2003d5 nop 
  # 0x86be0 e85f00a9 stp x8, x23, [sp]
  r.write(0x86be0,r.s["sp"]+0,x[8],8)
  r.write(0x86be0,r.s["sp"]+8,x[23],8)
  # 0x86be4 e803152a mov w8, w21
  x[8]=(x[21]&0xffffffff)&0xffffffff
  # 0x86be8 e903162a mov w9, w22
  x[9]=(x[22]&0xffffffff)&0xffffffff
  # 0x86bec e92301a9 stp x9, x8, [sp, #0x10]
  r.write(0x86bec,r.s["sp"]+16,x[9],8)
  r.write(0x86bec,r.s["sp"]+24,x[8],8)
  # 0x86bf0 c0efc230 adr x0, #0xfffffff02700c9e9
  x[0]=(18446744005644437993)&((1<<64)-1)
  # 0x86bf4 1f2003d5 nop 
  # 0x86bf8 a3370094 bl #0xfffffff027094a84
  r.invoke(0x86bf8,18446744005644995204,0x86bfc)
  return
 if entry==0x86c40:
  # 0x86c40 a03ec350 adr x0, #0xfffffff02700d416
  x[0]=(18446744005644440598)&((1<<64)-1)
  # 0x86c44 1f2003d5 nop 
  # 0x86c48 8f370094 bl #0xfffffff027094a84
  r.invoke(0x86c48,18446744005644995204,0x86c4c)
  return
 if entry==0x8d644:
  # 0x8d644 4832c030 adr x8, #0xfffffff02700dc8d
  x[8]=(18446744005644442765)&((1<<64)-1)
  # 0x8d648 1f2003d5 nop 
  # 0x8d64c e84f00a9 stp x8, x19, [sp]
  r.write(0x8d64c,r.s["sp"]+0,x[8],8)
  r.write(0x8d64c,r.s["sp"]+8,x[19],8)
  # 0x8d650 c030c050 adr x0, #0xfffffff02700dc6a
  x[0]=(18446744005644442730)&((1<<64)-1)
  # 0x8d654 1f2003d5 nop 
  # 0x8d658 0b1d0094 bl #0xfffffff027094a84
  r.invoke(0x8d658,18446744005644995204,0x8d65c)
  return
 if entry==0x8d65c:
  # 0x8d65c 8831c030 adr x8, #0xfffffff02700dc8d
  x[8]=(18446744005644442765)&((1<<64)-1)
  # 0x8d660 1f2003d5 nop 
  # 0x8d664 e84f00a9 stp x8, x19, [sp]
  r.write(0x8d664,r.s["sp"]+0,x[8],8)
  r.write(0x8d664,r.s["sp"]+8,x[19],8)
  # 0x8d668 a031c070 adr x0, #0xfffffff02700dc9f
  x[0]=(18446744005644442783)&((1<<64)-1)
  # 0x8d66c 1f2003d5 nop 
  # 0x8d670 051d0094 bl #0xfffffff027094a84
  r.invoke(0x8d670,18446744005644995204,0x8d674)
  return
 raise ValueError(("unknown owner diagnostic",hex(entry)))
