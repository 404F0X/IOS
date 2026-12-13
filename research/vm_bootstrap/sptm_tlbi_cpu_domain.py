"""Narrow actual same-CPU VAALE1IS and post-writer barrier provider."""
from __future__ import annotations
import copy
import unicorn
from unicorn import arm64_const as A
CONTEXT=dict(backend='Unicorn 2.1.4 UC_TLB_CPU',processing_elements=1,memory='Normal RAM',writes_synchronous=True,DMA_or_async_observers=False,native_hardware_completion=False)
POST_CONTEXT=dict(CONTEXT,software_outstanding_transactions=0)
TLBI_WORD=0xd50883e9
POST_WORDS={0x87840:0xd5033b9f,0x87844:0xd5033fdf}
def is_known(c,base,kind,pc,word):
 if kind==20:return pc==base+0x86ee0 and word==TLBI_WORD and c.get('tlbi_cpu_domain')==CONTEXT
 if kind==11:return POST_WORDS.get(pc-base)==word and c.get('permissions_tlb_post_domain')==POST_CONTEXT
 return False
def issue_event(c,base,kind,pc,word,operand):
 known=is_known(c,base,kind,pc,word)
 return dict(kind=kind,pc=pc,word=word,operand=operand,known=known,execution='actual original same-live-CPU instruction'if known else'unknown CPU/post architecture domain',native_hardware_completion=False)
def step(cpu,c,base,kind,pc,word,operand):
 """Use an existing CPU and its own roots/TLB/keys. No replacement or flush."""
 ev=issue_event(c,base,kind,pc,word,operand)
 if not ev['known']:return False,ev
 if unicorn.__version__!='2.1.4':ev.update(known=False,reason='backend version outside probed context');return False,ev
 if not cpu.cpr_read(3,0,1,0,0)&1:ev.update(known=False,reason='live CPU MMU inactive');return False,ev
 if kind==20:cpu.reg_write(A.UC_ARM64_REG_X9,operand)
 cpu.emu_start(pc,0,count=1)
 assert cpu.reg_read(A.UC_ARM64_REG_PC)==pc+4
 return True,ev
