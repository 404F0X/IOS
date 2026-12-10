"""Real Args/root/pmap initializer ABIs on the retained same-domain Bus."""
from model import *
SPTM=0xfffffff027000000
ARGS=SPTM+0xa5018
BOOTSTRAP_STACK=0x3c0000

def restore_bootstrap(data=saved):
    state=restore(data);b,a,f=state
    # The compact-ID table's first array/bitmap pointers are immutable
    # format8 chained fixups, not runtime allocator outputs. Reuse the
    # original firmware decoder and StrictImage fixup read provider.
    path=D.parent/'sep-ap-request-r58/fixups.py'
    scope=dict(struct=struct,source=types.SimpleNamespace(data=raw,
        read=lambda address,width:raw[address-B-0x7004000:address-B-0x7004000+width]))
    exec(compile(ast.Module(body=[node for node in ast.parse(path.read_text()).body
        if isinstance(node,ast.FunctionDef)and node.name=='members'],type_ignores=[]),str(path),'exec'),scope)
    b.image.fixups=scope['members']()
    b.image.fixup_bytes={address+j:address for address in b.image.fixups for j in range(8)}
    return state

def start():
    b,a,f=restore_bootstrap()
    assert val(b,ARGS+0x108)==0x800024000
    assert val(b,ARGS+0x68,4)==0x800
    # Source mem_size is a separate physical-bootstrap output, not max_mem.
    # The saved component has never run its BootArgs-dependent producer.
    missing=B+0xab9bfb0
    if not any(missing+j in b.image.overlay for j in range(8))and b.locate(missing,8)[0]is None:
        b.uninitialized.update(range(missing,missing+8))
    b.declare(BOOTSTRAP_STACK,bytes(0x10000))
    f.pc=B+0x814f6f8;f.sp=BOOTSTRAP_STACK+0xf000;f.x[21]=ARGS
    return b,a,f

def root_writer(state):
    b,a,f=state
    assert f.pc==B+0x814f718 and val(b,B+0x7ad54b0)==B+0x79d8e68
    f.pc=B+0x814ffc8
    return state

def pmap_entry(state):
    b,a,f=state
    assert f.pc==B+0x814fff8
    f.pc=B+0x8141acc;f.sp=BOOTSTRAP_STACK+0xf000;f.x[0]=0;f.x[30]=RETURN
    return state

def save(name,state,**extra):
    path=checkpoint(name,state,**extra)
    with gzip.open(path,'rt')as stream:d=json.load(stream)
    d.update(pmap_initializer_abi=dict(entry=hex(B+0x8141acc),stack=hex(BOOTSTRAP_STACK),
        size=0x10000,vstart=0,vstart_unexecuted_upstream='arm_vm_init dynamic_memory_begin rounding'),
        args_source=dict(address=hex(ARGS),provenance='retained actual same-domain SPTM shared-export RAM'),
        retained_kernel_map_fault=str(P/'runs/vm-bootstrap-kernel-map/kernel-map-initializer-state.json.gz'))
    d['unprovided_boot_resources'].append(dict(name='mem_size',address=hex(B+0xab9bfb0),width=8,
        producer='arm_vm_init(memory_size, boot_args*)',source='rounded/capped boot_args->physBase/memSize'))
    with gzip.open(path,'wt')as stream:json.dump(d,stream,separators=(',',':'))
    return path
