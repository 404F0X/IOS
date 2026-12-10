"""Strict source boundary before the genuine arm_init/arm_vm_init ABI.

The preserved394-word experiment used the old LAB BootArgs. Original DT
evidence subsequently excluded that physical interval as PCIe. It remains
a historical algorithm diagnostic, never a real-boot continuation input.
"""
from bootstrap_model import *
from arm_vm_support import boot_input_boundary,require_boot_input

INPUT=P/'runs/vm-bootstrap-pmap/bootstrap-pmap-state.json.gz'
REJECTED_LAB_BOOTARGS=SPTM+0x58258

def input_state():
    with gzip.open(INPUT,'rt')as stream:data=json.load(stream)
    assert data['stop']==dict(pc=hex(B+0x814ca60),error=1,detail=hex(B+0xab9bfb0))
    return restore_bootstrap(data)

def prepare_arm_vm(state,*,source,stack_top,memory_size_cap=None):
    """Require sourced BootArgs/physical identity before modifying any Frame.

    The source/loader producer is still absent. The strict support gate
    reports NEEDS_BOOT_INPUT; neither arbitrary pointers nor a native=True
    assertion can make the old LAB state admissible.
    """
    bus,arch,frame=state
    require_boot_input(bus,source=source)

def current_boundary():
    bus,arch,frame=input_state()
    return boot_input_boundary(bus,source=REJECTED_LAB_BOOTARGS)
