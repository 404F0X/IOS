"""Physical-input protocol for the real 88770 -> 88618 region producer.

No region is appended here.  A future call consumes an already registered
descriptor stream and its own BootArgs on the same Bus, before the original
layout stage.  The saved 0x810000000 descriptor is an explicit LAB GPA from
--guest-base; it is not a measured M4 RAM address.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from research.sptm import startup
from research.sptm_startup_memory.boot_layout_words import WORDS
from research.sptm_startup_memory.counter_setup import synchronize_component_pstate
from research.txm_sptm_panic.panic_target import B, images, image_read
from research.txm_exception_entry.fresh_loader_publisher import restore
from research.txm_exception_entry.txm_entry_publisher import live_properties

PIN = '1c6e5d8914628250709350418546f6bdc426f8cd'
CALL, REGION_RETURN = B+0x74F80, B+0x890A4
ARGS, DESCRIPTORS, REGION_ROWS = B+0xA5018, B+0xA5418, B+0xA5A60
BOOTARGS = B+0x58258


def runtime_loader_protocol(values):
    """Derive source loader placement from supplied measured runtime values.

    All five fields are mandatory; no native memory value is defaulted.
    'source' identifies the supplied runtime capture, not a firmware image.
    loaded_bytes is the final image_size, including runtime boot blobs/pool.
    """
    required = ('source','heap_top','boot_phys_base','boot_mem_size',
                'boot_mem_size_actual','loaded_bytes')
    missing = [k for k in required if k not in values]
    if missing:
        return dict(ready=False, missing=missing)
    if not values['source']:
        raise ValueError('runtime source required')
    for name in required[1:]:
        if type(values[name]) is not int or not 0 <= values[name] < 1<<64:
            raise ValueError('runtime integer '+name)
    heap = values['heap_top']
    top = values['boot_phys_base']+values['boot_mem_size']
    guest = heap+(32<<20)
    if not values['boot_phys_base'] <= heap < guest <= top:
        raise ValueError('runtime heap/guest placement outside supplied BootArgs RAM')
    return dict(ready=True, source=values['source'], address_space='m1n1 guest physical',
        physical_base=heap, guest_base=guest, mem_top=top, mem_size=top-heap,
        ram_base=heap&~0xFFFFFFFF, ram_size=values['boot_mem_size_actual'],
        top_of_kernel_data=guest+values['loaded_bytes'],
        virt_base=0xFFFFFE0010000000+(heap&((32<<20)-1)),
        source_assignments=dict(mem_top='hv/__init__.py:1441',
            heap_and_guest='hv/__init__.py:1766-1771',
            descriptors='hv/__init__.py:2143-2158',
            bootargs='hv/__init__.py:1826-1830'))


def target_protocol(root):
    """Bind the PA/VA fields and all producer boundary words to this target."""
    source = images(root)
    checks = (0x74F80,0x74F84,0x74F88,0x74F8C,0x887E4,0x887EC,0x887F8,
              0x888B0,0x88658,0x88660,0x8872C,0x88730,0x89094)
    for off in checks:
        assert image_read(source, B+off, 4) == WORDS[off][0].to_bytes(4,'little')
    # The original inline TXM-ro descriptor writer stores the DT base as
    # physical (+0x10); assigned virtual (+0x18) is produced later by88770.
    assert image_read(source, B+0x73E08, 4) == bytes.fromhex('480900f9')
    assert image_read(source, B+0x73E14, 4) == bytes.fromhex('48910039')
    return dict(source_pin=PIN, call=CALL, producer=B+0x88770,
        bootargs_fields=dict(virt_base=BOOTARGS+8, phys_base=BOOTARGS+0x10,
            mem_size=BOOTARGS+0x18, top_of_kernel_data=BOOTARGS+0x20),
        registers=dict(x0='BootArgs.virt_base:74f80', x1='BootArgs.phys_base:74f80',
            x2='a51a8, from BootArgs.top_of_kernel_data:74f0c/74f84',
            x3='BootArgs.mem_size:74f88'),
        descriptor_table=dict(count=B+0xA5410, rows=DESCRIPTORS, stride=0x28,
            fields={'name_pointer':0,'kind_u8':8,'physical':0x10,
                    'assigned_virtual':0x18,'pages_u32':0x20,'flags_u8':0x24},
            txm_ro_writer=dict(entry=B+0x73DA0, physical=B+0x73E08,
                pages=B+0x73E0C, kind=0x21, flags=0x48,
                assigned_virtual_writer=B+0x888B0),
            generic_publisher=B+0x883D4),
        regions=dict(call=B+0x89094, producer=B+0x88618,
            count=B+0xA5A58, rows=REGION_ROWS, stride=24,
            fields={'physical':0,'virtual':8,'pages_u32':16},
            rule='copy/merge descriptors only when both physical and assigned-VA ranges are adjacent; sort by pages',
            stores=[B+0x88658,B+0x88660,B+0x88678,B+0x8872C,B+0x88730]),
        sptm_args_exports=dict(writer=B+0x76064,
            count_pointer_field=ARGS+0xD8, rows_pointer_field=ARGS+0xE0,
            dense_physical_pair_writer=B+0x76074,
            dense_physical_start_field=ARGS+0xE8, dense_physical_end_field=ARGS+0xF0,
            virtual_pair_writer=B+0x76084, virtual_start_field=ARGS+0xF8,
            virtual_end_field=ARGS+0x100))


def snapshot(p, arch, root, description, *, runtime=None):
    """Same-Bus inputs and exact missing facts; target execution count is zero."""
    arch._bound(p.state['pc'])
    assert arch.memory is p.memory and arch.state is p.state and p.route.a is arch
    q = target_protocol(root)
    node, props = live_properties(p)
    boot = {name:p.backing.integer(address) for name,address in q['bootargs_fields'].items()}
    count = p.backing.integer(B+0xA5410,4)
    rows = []
    for i in range(count):
        address = DESCRIPTORS+i*0x28
        name_pointer = p.backing.integer(address)
        name = p.backing.read(0,name_pointer,32).split(b'\0',1)[0].decode()
        rows.append(dict(address=address, name=name,
            physical=p.backing.integer(address+0x10),
            assigned_virtual=p.backing.integer(address+0x18),
            pages=p.backing.integer(address+0x20,4),
            kind=p.backing.integer(address+8,1), flags=p.backing.integer(address+0x24,1)))
    txm = props['TXM-ro']['value']
    abi = description['allocation_abi']
    first = description['rows'][0]
    assert first['name'] == 'TXM-ro' and first['base'] == abi['guest_base']
    assert txm == [first['base'],first['length']]
    flags = p.backing.integer(B+0xA53F8)
    runtime_source = runtime_loader_protocol(runtime or {})
    blockers = []
    if not runtime_source['ready']:
        blockers.append('NEED_RUNTIME_M1N1_HEAP_AND_BOOTARGS_CAPTURE')
    else:
        for field in ('physical_base','guest_base'):
            if runtime_source[field] != abi[field]:
                blockers.append('LAYOUT_DIFFERS_FROM_RUNTIME_'+field.upper())
        for field,source_field in (('virt_base','virt_base'),('phys_base','physical_base'),
                ('mem_size','mem_size'),('top_of_kernel_data','top_of_kernel_data')):
            if boot[field] != runtime_source[source_field]:
                blockers.append('NEED_RUNTIME_BOOTARGS_'+field.upper())
    if not (boot['phys_base'] <= txm[0] and
            txm[0]+txm[1] <= boot['phys_base']+boot['mem_size']):
        blockers.append('TXM_RO_OUTSIDE_THIS_BOOTARGS_PHYSICAL_ENVELOPE')
    if not any(r['name']=='TXM-ro' and r['physical']==txm[0] and r['kind']==0x21 and
               r['flags']==0x48 and
               r['pages']==(txm[1]+0x3FFF)>>14 for r in rows):
        blockers.append('NEED_ORIGINAL_TXM_RO_DESCRIPTOR_REGISTRATION_BEFORE_88770')
    if flags&3 != 3:
        blockers.append('NEED_BOOTARGS_AND_DT_PRODUCER_RELEASES_BEFORE_88770')
    if flags&0x230:
        blockers.append('NEED_NEW_PRE_LAYOUT_BUS_STAGE_NOT_COMPLETED_LAYOUT')
    if description['next_required_input'] is not None:
        blockers.append('NEED_FINAL_LOADER_PLACEMENT_THROUGH_'+description['next_required_input'])
    # The projected layout is metadata, not payload relocation/storage.
    if not (p.backing.physical_base <= txm[0] and
            txm[0]+txm[1] <= p.backing.physical_base+len(p.backing.data)):
        blockers.append('NEED_LOADER_PHYSICAL_PAYLOAD_BACKING')
    return dict(ready=not blockers, blockers=blockers, target=q,
        cpu_pointer=p.context['cpu_data_pointer'], world_bank=p.context['bank'],
        bus_identity_scope='same Python memory/domain object only; not a hardware identity',
        flags=flags, bootargs=boot, descriptors=rows, runtime_loader=runtime_source,
        layout_origin=dict(provenance='explicit LAB allocator arguments',
            guest_base=abi['guest_base'], physical_base=abi['physical_base'],
            capacity=abi['capacity'], assignment='loader_layout.py:cursor=guest_base; first row TXM-ro.base=cursor',
            cli_source='research/recovery/sptm_loader_restore.py --guest-base/--physical-base defaults',
            txm_ro=list(txm), native_m4_ram_capture=False,
            supplied_slide=abi['guest_base']-abi['physical_base'],
            pinned_prepare_load_slide=32<<20,
            native_pcie_window_constraint='parent-confirmed 0x800000000..0xa00000000; current LAB GPA is inside'),
        memory_map_node=node,
        exported_sptm_args={name:p.backing.integer(address)
            for name,address in q['sptm_args_exports'].items() if name.endswith('_field')})


def resume_region_production(p, arch, root, description, *, runtime):
    """Execute the actual 74f80 caller/88770/88618; never append a region.

    Inputs must already belong to the supplied live Bus, including descriptor
    registration and the original 74f0c first-avail producer.  The explicit
    suffix ABI selects only its existing globals, never supplies PA/VA values.
    """
    source = snapshot(p, arch, root, description, runtime=runtime)
    if not source['ready']:
        return dict(status='INPUT_REQUIRED', executed_instructions=0, source=source)
    if p.backing.integer(B+0xA51A8) != source['bootargs']['top_of_kernel_data']:
        return dict(status='INPUT_REQUIRED', executed_instructions=0,
                    missing='NEED_ACTUAL_74F0C_FIRST_AVAIL_WRITER')
    p.domain._record(p.memory.actor,'new-region-producer-call-abi',None,None,0,
        entry=CALL, original_boot_caller_connected=False, same_bus_cpu=True)
    p.state['pc'] = CALL
    p.state['x'][21],p.state['x'][22] = BOOTARGS+8,B+0xA5000
    try:
        return startup.execute(p.route,p.token,CALL-B,return_pc=REGION_RETURN,limit=2000000)
    finally:
        synchronize_component_pstate(arch)


def main(args):
    p,arch,saved = restore(args)
    description = json.loads((args.checkpoint.parent/saved['loader_layout']['layout']).read_text())
    before = (p.state.copy(),bytes(p.backing.data),bytes(p.backing.storages[0]['data']))
    result = resume_region_production(p,arch,args.artifact_root,description,runtime={})
    assert result['status']=='INPUT_REQUIRED' and result['executed_instructions']==0
    assert before==(p.state.copy(),bytes(p.backing.data),bytes(p.backing.storages[0]['data']))
    args.out.mkdir(parents=True,exist_ok=False)
    (args.out/'input.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(status='INPUT_REQUIRED',executed_instructions=0,
        lab_origin=result['source']['layout_origin'],blockers=result['source']['blockers'])))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root',required=True,type=Path)
    parser.add_argument('--checkpoint',type=Path)
    parser.add_argument('--out',required=True,type=Path)
    args=parser.parse_args()
    args.checkpoint=args.checkpoint or args.artifact_root/'runs/txm-exception-entry-fresh-loader-20261210/continued.json'
    main(args)
