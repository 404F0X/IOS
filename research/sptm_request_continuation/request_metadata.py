"""Read-only producer dependency for request93e14; no guest/RAM mutation."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from research.sptm_startup_memory.boot_layout_words import WORDS as LAYOUT
from research.sptm_startup_memory.boot_caller_words import WORDS as CALLER

B=0xfffffff027000000
FIELDS=(
    ('dense_metadata_base',0x594e0,8),('managed_phys_low',0x5bb40,8),('managed_phys_high',0x5bb48,8),
    ('bootargs_virt_base',0x58260,8),('bootargs_phys_base',0x58268,8),('bootargs_mem_size',0x58270,8),
    ('bootargs_top_kernel_data',0x58278,8),('first_avail',0xa51a8,8),('initial_virt_alias',0x59220,8),
    ('bootkc_workspace_start',0x59250,8),('bootkc_workspace_end',0x59218,8),
    ('physical_virtual_region_count',0xa5a58,4),('physical_virtual_first_region',0xa5a60,24),
    ('pool2_first_page',0x59200,4),('pool2_used_pages',0x59204,4),
    ('metadata_physical_start',0x59258,8),('metadata_physical_last_page',0x59260,8),
    ('startup_flags',0xa53f8,8),('root_physical',0x5bb30,8))


def word(pc):
    w,text=(LAYOUT if pc in LAYOUT else CALLER)[pc]
    return dict(pc=B+pc,bytes=w.to_bytes(4,'little').hex(),instruction=text)


def plan():
    return dict(
        early_writer=dict(pc=B+0x88af8,global_address=B+0x594e0,
            source='X0 from real PA-to-VA lookup of X21=firstAvail; inside original88770',
            words=[word(p)for p in(0x88a94,0x88aa0,0x88ac0,0x88acc,0x88adc,0x88ae0,0x88ae4,0x88af0,0x88af4,0x88af8)]),
        final_alias_writer=dict(pc=B+0x89428,global_address=B+0x594e0,
            source='new VA alias of physical metadata start from59258 after actual TTBR/TLBI transition',
            words=[word(p)for p in(0x893d0,0x893d4,0x893fc,0x89400,0x89408,0x89418,0x8941c,0x89424,0x89428)]),
        physical_bounds=dict(low_writer=word(0x887ec),high_writer=word(0x887f8),
            sources='88770 X1=BootArgs.physBase; X3=BootArgs.memSize; high=X1+X3',
            physical_layout='BootArgs copied to58258: +08 virtBase,+10 physBase,+18 memSize,+20 topOfKernelData'),
        actual_argument_chain=dict(
            first_avail_publication=[word(p)for p in(0x74efc,0x74f04,0x74f08,0x74f0c)],
            call=[word(p)for p in(0x74f80,0x74f84,0x74f88,0x74f8c)],
            values='X0=BootArgs+08; X1=BootArgs+10; X2=a51a8 fromBootArgs+20; X3=BootArgs+18'),
        reservation=dict(
            source='metadata storage is reserved from actual firstAvail/pool2, not a87334 allocation result',
            formula='page_count=memSize>>14; bytes=ALIGN_UP(page_count*16,0x4000); start=firstAvail',
            writers=[word(p)for p in(0x88a30,0x88a34,0x88a38,0x88a40,0x88afc,0x88b04,0x88b08,0x88b18,0x88b20,0x88b34,0x88b40)],
            zero_and_initialization='88bac->6dcbc->6b9e0 clears real storage;88c08 writes region kind,88c68..88ca0 marks metadata pages kind2'),
        lifecycle_order=dict(
            before_request='real73638 BootArgs/loader ->74f8c/88770 range+pool+metadata -> loader regions/TTBR ->89428 final alias ->request',
            known_native_gap='890b0->72858 requires SPTM-ro; BootKC-ro/TXM-ro also missing;89384..893c8 transition remains unexecuted',
            rule='do not invoke startup88770 inside active93c60 request; current request component has no same-Bus startup ancestor'))


def inspect_checkpoint(checkpoint,output):
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    saved=json.loads(Path(checkpoint).read_text());memory={int(k,16):v for k,v in saved['memory'].items()}
    assert saved['frame']['pc']==B+0x93e14
    fields=[]
    for name,offset,width in FIELDS:
        address=B+offset;available=sum(address+j in memory for j in range(width))
        row=dict(name=name,address=address,width=width,defined_bytes=available)
        if available==width:row.update(value=int.from_bytes(bytes(memory[address+j]for j in range(width)),'little'))
        fields.append(row)
    inputs={f['name']:f for f in fields}
    assert inputs['dense_metadata_base']['defined_bytes']==0
    missing=[f['name']for f in fields if f['defined_bytes']!=f['width']]
    result=dict(result='BLOCKED_MISSING_ORDERED_STARTUP_INPUTS',writer_found=True,
        checkpoint=str(checkpoint),current_pc=saved['frame']['pc'],current_sp=saved['frame']['sp'],
        fields=fields,missing=missing,
        minimal_dependency='same-lifecycle pre-request88770 input: realBootArgs virtBase/physBase/memSize/topOfKernelData, sourced loader descriptors and available physical pages',
        present_bounds_origin='explicit parent request function ABI; not produced BootArgs/zone/page inventory',
        completion_scope=saved.get('completion',{}).get('scope'),
        original_instructions_executed=0,C_cases_executed=0,RAM_bytes_modified=0,
        original_request_preserved=True,other_Bus_memory_used=False)
    for name,value in [('source.json',plan()),('result.json',result)]:
        (out/name).write_text(json.dumps(value,indent=2)+'\n')
    print(json.dumps(dict(result=result['result'],early_writer=hex(B+0x88af8),final_alias_writer=hex(B+0x89428),
        missing=missing,original_instructions_executed=0,C_cases_executed=0,RAM_bytes_modified=0),indent=2))
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--checkpoint',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    inspect_checkpoint(**vars(p.parse_args()))
