"""Checkpoint-free entry contract for another component's own Bus/Frame.

The caller supplies its own BootArgs storage/provenance, stack and cap.
No VM RAM, PAC token, physical domain or boot result is imported here.
"""
import json
from pathlib import Path
B=0xfffffe0000000000

class NeedsBootInput(RuntimeError):
    def __init__(self,boundary):
        self.boundary=boundary
        super().__init__('NEEDS_BOOT_INPUT: '+', '.join(boundary['missing']))

def boot_input_boundary(bus,*,source):
    """Read observed fields; admission needs a sourced physical boot identity.

    This recovered Bus has no native loader snapshot/DRAM inventory. There
    is deliberately no caller-controlled native=True or aperture-size
    fallback. Even a candidate outside the known PCIe window stays missing
    until its actual loader/BootArgs/physical identity producer is restored.
    """
    observed={};unavailable=[]
    for name,offset in [('virtBase',8),('physBase',0x10),('memSize',0x18),('memSizeActual',0x478)]:
        address=source+offset
        try:
            if any(v in bus.uninitialized for v in range(address,address+8)):raise KeyError('unproduced')
            observed[name]=int.from_bytes(bus.read_backing(address,8),'little')
        except KeyError:unavailable.append(name)
    phys=observed.get('physBase');size=observed.get('memSize');overlap=None
    # Already confirmed original j717ap DT row1, not an inferred RAM map.
    if phys is not None and size is not None and phys<0xa00000000 and phys+size>=0x800000000:
        overlap=dict(row=1,address=hex(0x800000000),length=hex(0x200000000),signature='PCIe',flags=0x27,
            evidence='research/sptm_startup_memory/loader_io.md')
    return dict(status='NEEDS_BOOT_INPUT',source=hex(source),observed={k:hex(v)for k,v in observed.items()},
        unavailable_fields=unavailable,known_io_overlap=overlap,
        attached_physical_identity=dict(attached=getattr(bus,'physical',None)is not None,
            domain=getattr(bus,'domain',None)),
        missing=['sourced native BootArgs physical snapshot and handoff',
            'populated DRAM inventory bound to BootArgs fields and actual physical domain',
            'm1n1 host heap_top/carveouts if using the pinned loader',
            'actual memory_size parser/default decision'],
        aperture_is_installed_capacity=False,successor_executed=False)

def require_boot_input(bus,*,source):
    boundary=boot_input_boundary(bus,source=source)
    raise NeedsBootInput(boundary)

def function_abi():
    return dict(scope='component-ABI-experiment',
        bootargs_fields=dict(virtBase=(8,8),physBase=(0x10,8),memSize=(0x18,8),
            topOfKernelData=(0x20,8),deviceTreeP=(0x60,8),deviceTreeLength=(0x68,4),memSizeActual=(0x478,8)),
        bootargs_copy=dict(entry=B+0x814f6d8,end=B+0x814f6f8,
            source_register='x20',size=0x480,destination=B+0x79d89e8,published_pointer=B+0x7a65650),
        arm_vm_call=dict(entry=B+0x814fb50,callee=B+0x814fedc,return_pc=B+0x814fb60,
            cap_register='x19',bootargs='real ADRP/ADD selects the target const copy'),
        memory_size_source=dict(maxmem_parse_call=B+0x814fadc,maxmem_mib_shift=B+0x814fb08,
            default_memsize_call=B+0x814faf4,default_memsize_load=B+0x814fb10,
            no_override_mov=B+0x814fafc),
        mem_size=dict(writer=B+0x814ff30,field=B+0xab9bfb0,
            expression='((bootargs.physBase+bootargs.memSize)&~0x3fff)-bootargs.physBase; optional memory_size cap'),
        max_mem=dict(writer=B+0x8151060,field=B+0xaba2ac0,
            prerequisite='segment discovery, avail_start and surrounding physical-bootstrap state'),
        unmet_actual_boot=['physical XNU BootArgs handoff','memory_size parser/default decision',
            'SPTMArgs physmap_base/end and first_avail_phys','XNU DT initialization'])

def enter_bootargs_copy(frame,*,bus,source,stack_top):
    require_boot_input(bus,source=source)
    frame.pc=B+0x814f6d8;frame.sp=stack_top;frame.x[20]=source
    frame.error=frame.detail=0

def enter_memory_prefix(frame,*,bus,source,memory_size_cap):
    require_boot_input(bus,source=source)
    # The real caller block produces X1 and BL return identity itself.
    frame.pc=B+0x814fb50;frame.x[19]=memory_size_cap
    frame.error=frame.detail=0

def target_words(run_root):
    return {int(w[0],16):bytes.fromhex(w[1])
        for fn in json.loads((Path(run_root)/'source-receipt.json').read_text())['functions']for w in fn['words']}

def target_cases(run_root):
    return (Path(run_root)/'lifted.inc').read_text()
