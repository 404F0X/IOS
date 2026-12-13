"""Explicit serialized software-domain DMB/ISB, separate from native hardware.

Only the two leaf-commit barriers are admitted. The bound instructions execute
on an unchanged software fetch context. No TTBR/SCTLR/TLB/DMA state is supplied.
"""
from __future__ import annotations
import inspect
import sptm_boot_allocate_check as allocate

B=allocate.B
PROFILE=dict(processing_elements=1,memory='Normal RAM',commit='synchronous program order',
    observers='no device, DMA or asynchronous observer',
    instruction_fetch='immutable bound words in unchanged software address context',
    native_observation=False)
SITES={B+0x88208:0xd5033bbf,B+0x8820c:0xd5033fdf}

class SerialDomain:
    """Derive ordering and context synchronization from this execution's writes."""
    def __init__(self,c):
        self.known=c.get('leaf_commit_barrier_domain',c.get('barrier_domain'))==PROFILE and not c.get('native_boot_admission',False)
        image_base=c.get('barrier_image_base',B)
        self.sites={image_base+offset:word for offset,word in
            ((0x88208,0xd5033bbf),(0x8820c,0xd5033fdf))}
        self.private=c.get('private_ranges',[])
        # Continuation callers derive these counters from their own witnessed
        # prefix. They describe software ordering, never a hardware completion.
        state=c.get('serial_barrier_state',{})
        assert set(state)<=set(('public_accesses','public_writes','order_epoch','fetch_epoch'))
        assert all(isinstance(v,int) and v>=0 for v in state.values())
        self.prior_accesses=state.get('public_accesses',0)
        self.prior_writes=state.get('public_writes',0)
        self.order_epoch=state.get('order_epoch',0)
        self.fetch_epoch=state.get('fetch_epoch',0)

    def event(self,pc,word,accesses):
        if not self.known or self.sites.get(pc)!=word:
            return dict(kind=11,pc=pc,operand=word,known=False)
        public=[row for row in accesses if not any(lo<=row[2]<hi for lo,hi in self.private)]
        beats=self.prior_accesses+sum((row[3]+7)//8 for row in public)
        writes=self.prior_writes+sum((row[3]+7)//8 for row in public if row[0]=='w')
        if word==0xd5033bbf:
            self.order_epoch+=1
            barrier,scope='dmb','ish'
        else:
            self.fetch_epoch+=1
            barrier,scope='isb','sy'
        return dict(kind=11,pc=pc,operand=word,known=True,barrier=barrier,scope=scope,
            committed_public_accesses=beats,committed_public_writes=writes,
            order_epoch=self.order_epoch,fetch_epoch=self.fetch_epoch,
            execution_domain='explicit serialized software RAM',
            instruction_context='unchanged bound code VA',hardware_completion_imported=False)

def original(c,w,d):
    """Reuse the strict allocator oracle; add this domain's barrier evaluator.

    PACIBSP/AUTIBSP/RETAB execute on the explicitly inactive PA CPU. All reads,
    writes, fault Frames and optional DC ZVA retain the existing raw oracle.
    """
    source=inspect.getsource(allocate.original)
    marker=" ns=dict(vars(oracle));"
    assert marker in source
    patch=''' text=text.replace('for _ in range(50000):','for _ in range(2000000):')
 text=text.replace("{c['registers'][30]&~0xfff}", "{c['registers'][30]&~0xfff,c.get('stop_pc',c['registers'][30])&~0xfff}")
 text=text.replace("if pc==c['registers'][30]:break", "if pc==c.get('stop_pc',c['registers'][30]):break")
 text=text.replace('initial=frame();before=initial;zva_seen=set()', 'initial=frame();before=initial;zva_seen=set();barriers=SerialDomain(c)')
 text=text.replace("        elif op=='paciza':", "        elif op in ('dsb','dmb','isb'):\\n            event=barriers.event(pc,word,accesses);events.append(event)\\n            if not event['known']:status=3;missing=word;break\\n            machine.emu_start(pc,0,count=1)\\n        elif op=='paciza':")
 text=text.replace("elif op=='pacibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)", "elif op=='pacibsp':machine.emu_start(pc,0,count=1)")
 text=text.replace("elif op=='autibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)", "elif op=='autibsp':machine.emu_start(pc,0,count=1)")
 text=text.replace("elif op=='retab':machine.reg_write(ar.UC_ARM64_REG_PC,machine.reg_read(ar.UC_ARM64_REG_LR))", "elif op=='retab':machine.emu_start(pc,0,count=1)")
'''
    source=source.replace(marker,patch+marker)
    source=source.replace("ns['B']=B;", "ns['B']=B;ns['SerialDomain']=SerialDomain;")
    namespace=dict(vars(allocate),SerialDomain=SerialDomain)
    exec(compile(source,__file__+':strict-serialized-domain','exec'),namespace)
    t=namespace['original'](c,w,d)
    t.update(opaque_return_PAC_ABI=False,actual_inactive_PA_instructions=True,
             barrier_domain=c.get('barrier_domain'),native_hardware_completion=False)
    return t
