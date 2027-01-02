"""Offline MCC property comparison and pinned-source interpretation.

Only captured properties and public source files are read. Controller register
apertures and configuration words never become a RAM size or a BootArgs value.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from research.device_snapshot.bind import (
    encoded_data,io_memory,json_file,raw_dt_nodes,translated_resources,
)

PIN='1c6e5d8914628250709350418546f6bdc426f8cd'
SOURCE_PATHS=(
    'src/mcc.c','src/mcc.h','proxyclient/m1n1/adt.py','src/hv/hv_amcc.c',
    'proxyclient/m1n1/hv/amcc.py','src/memory.c',
    'proxyclient/experiments/amcc_err_handler.py',
)


def decode(name,data):
    result=dict(bytes=len(data),hex=data.hex())
    if name in ('name','compatible','device_type'):
        result['strings']=[part.decode('ascii')for part in data.rstrip(b'\0').split(b'\0')]
    elif name in ('dram-base','dram-limit'):
        if len(data)!=8:raise ValueError('expected 64-bit MCC bound')
        result['u64le']=hex(int.from_bytes(data,'little'))
    elif len(data)%4==0:
        result['u32le']=list(struct.unpack('<'+'I'*(len(data)//4),data))
    return result


def analyze(source_dir,artifact_root,output,source_directory=None):
    source_dir,artifact_root,output=map(Path,(source_dir,artifact_root,output))
    source_directory=Path(source_directory)if source_directory else output/'source'
    live_path=source_dir/'mcc-live-supplement.json'
    live=json_file(live_path)
    if live['query']!={'name':'mcc'}:
        raise ValueError('MCC-only captured supplement required')
    dt_path=artifact_root/'firmware/DeviceTree.j717ap.im4p.payload'
    nodes=raw_dt_nodes(dt_path)
    node='/device-tree/arm-io/mcc'
    original=nodes[node]
    comparisons=[];added=[];changed=[];same=[]
    for name,value in sorted(live['properties'].items()):
        if name=='IODeviceMemory':
            comparisons.append(dict(property=name,status='LIVE_DERIVED_IO_RESOURCES',
                archive_has_property=name in original,
                role='IOKit translated register resources, not a physical RAM inventory'))
            continue
        data=encoded_data(value)
        raw=original.get(name)
        if raw is None:
            status='LIVE_ONLY';added.append(name)
        elif data!=raw:
            status='CHANGED';changed.append(name)
        else:
            status='IDENTICAL';same.append(name)
        comparisons.append(dict(property=name,status=status,live=decode(name,data),
            archive=None if raw is None else decode(name,raw)))
    # Uncaptured properties were filtered by collection; absence is not a
    # claim that the running device removed them.
    uncaptured=sorted(set(original)-set(live['properties']))
    properties=live['properties']
    u32=lambda name:int.from_bytes(encoded_data(properties[name]),'little')
    raw_ranges=nodes['/device-tree/arm-io']['ranges']
    resources=translated_resources(encoded_data(properties['reg']),raw_ranges)
    actual=io_memory(properties['IODeviceMemory'])
    resource_match=actual==[(int(row['address'],16),int(row['length'],16))for row in resources]
    if not resource_match:
        raise ValueError('MCC IODeviceMemory differs from raw-DT range translation')
    resource_roles=[]
    for index_name,count_name in (
        ('amcc_aperture_reg_idx','amcc_aperture_count'),
        ('socni_aperture_reg_idx','socni_aperture_count'),
        ('pmp_ptd_reg_idx',None),('mcw_ap_reg_idx',None),
    ):
        first=u32(index_name);count=u32(count_name)if count_name else 1
        if first+count>len(resources):raise ValueError('MCC aperture index exceeds reg array')
        resource_roles.append(dict(property=index_name,index=first,count=count,
            resources=resources[first:first+count],role='controller MMIO reg-array selection'))
    source_receipts=[];source_text={}
    for name in SOURCE_PATHS:
        path=source_directory/name.replace('/','_')
        data=path.read_bytes();source_text[name]=data.decode()
        source_receipts.append(dict(project='AsahiLinux/m1n1',commit=PIN,path=name,
            local=str(path),bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),
            url=f'https://github.com/AsahiLinux/m1n1/blob/{PIN}/{name}'))
    def cite(name,needle):
        lines=source_text[name].splitlines()
        matches=[n for n,line in enumerate(lines,1)if needle in line]
        if len(matches)!=1:
            raise ValueError('pinned source anchor must be unique: '+needle)
        line=matches[0]
        return dict(path=name,line=line,text=lines[line-1],
            url=f'https://github.com/AsahiLinux/m1n1/blob/{PIN}/{name}#L{line}')
    def constant(name):
        found=re.findall(r'^#define\s+'+re.escape(name)+r'\s+(0x[0-9a-fA-F]+)\s*$',
                         source_text['src/mcc.c'],re.MULTILINE)
        if len(found)!=1:raise ValueError('constant missing or ambiguous')
        return int(found[0],16)
    dram_words=list(struct.unpack('<II',encoded_data(properties['dramcfg-data'])))
    fast=[constant('T8103_DCC_DRAMCFG0_FAST'),constant('T8103_DCC_DRAMCFG1_FAST')]
    if dram_words!=fast:
        raise ValueError('new dramcfg values require a separate interpretation')
    config_data=encoded_data(properties['config-data'])
    config_words=list(struct.unpack('<'+'I'*(len(config_data)//4),config_data))
    config_rows=[config_words[n:n+10]for n in range(0,len(config_words),10)]
    base=int.from_bytes(encoded_data(properties['dram-base']),'little')
    limit=int.from_bytes(encoded_data(properties['dram-limit']),'little')
    if limit<base:raise ValueError('reversed MCC controller bounds')
    mcc_source=source_text['src/mcc.c']
    if 'int mcc_init_m4(int node, int *path)'not in mcc_source or 'mcc,t8132'not in mcc_source:
        raise ValueError('fixed source lacks T8132 topology handler')
    topology=dict(mcc_instances=u32('amcc_aperture_count'),
        planes_per_mcc=u32('plane-count-per-amcc'),dcs_per_mcc=u32('dcs-count-per-amcc'),
        source=cite('src/mcc.c','int mcc_init_m4(int node, int *path)'),
        reg_offset_source=cite('src/mcc.c','        int reg_offset = 7;'),
        role='MCC/cache/controller topology, not populated DRAM capacity')
    xnu_rel='sources/xnu-xnu-10063.141.1/osfmk/arm64/sptm/arm_init_sptm.c'
    xnu=(artifact_root/xnu_rel).read_text()
    xnu_lines=xnu.splitlines()
    next_read_lines={}
    for name in ('dram-base','dram-size'):
        matches=[n for n,line in enumerate(xnu_lines,1)
                 if f'SecureDTGetProperty(chosen, "{name}"'in line]
        if len(matches)!=1:raise ValueError('XNU actual-DRAM property anchor differs')
        next_read_lines[name]=matches[0]
    result=dict(status='PASS_OFFLINE_COMPARISON_RAM_SOURCE_STILL_MISSING',
        snapshot_build=live['build'],target_archive_build='21G101',
        archive_DT_identity='21G93/21G101 DT identity accepted from prior comparison',
        snapshot=dict(path=str(live_path),sha256=hashlib.sha256(live_path.read_bytes()).hexdigest()),
        raw_DT=dict(path='firmware/DeviceTree.j717ap.im4p.payload',
                    sha256=hashlib.sha256(dt_path.read_bytes()).hexdigest(),node=node),
        property_counts=dict(identical=len(same),changed=len(changed),live_only=len(added),derived=1),
        identical_properties=same,changed_properties=changed,live_only_properties=added,
        archive_properties_not_retained_in_capture=uncaptured,properties=comparisons,
        dramcfg=dict(raw=encoded_data(properties['dramcfg-data']).hex(),u32le=[hex(v)for v in dram_words],
            matches_named_constants=['T8103_DCC_DRAMCFG0_FAST','T8103_DCC_DRAMCFG1_FAST'],
            sources=[cite('src/mcc.c','#define T8103_DCC_DRAMCFG0_FAST'),
                     cite('src/mcc.c','#define T8103_DCC_DRAMCFG1_FAST'),
                     cite('proxyclient/m1n1/adt.py','"dramcfg-data": SafeGreedyRange(Int32ul)')],
            interpretation='exact match to older-chip FAST controller configuration constants; '
                           'fixed parser supplies u32 shape, no T8132 capacity decoder',
            T8132_bitfields='unresolved',installed_RAM_size_available=False),
        config_data=dict(bytes=len(config_data),u32le_count=len(config_words),u32le=config_words,
            groups_of_ten_for_display=config_rows,group_semantics='not defined by pinned parser',
            source=cite('proxyclient/m1n1/adt.py','"config-data": SafeGreedyRange(Int32ul)'),
            MCW_typed_structure_available=False),
        controller_bounds=dict(base=hex(base),limit=hex(limit),numerical_span=hex(limit-base),
            role='static MCC controller bounds; no source contract equates span with populated RAM',
            used_as_RAM=False),
        topology=topology,MMIO_resources=resources,IO_resources_match=True,resource_roles=resource_roles,
        ptd_ranges_u32le=list(struct.unpack('<II',encoded_data(properties['ptd-ranges']))),
        ptd_ranges_semantics='raw values; source does not define interval/count units',
        pmp_ptd_update_space_offset=hex(u32('pmp_ptd_update_space_offset')),
        pinned_RAM_source=cite('src/memory.c','    uint64_t ram_size = cur_boot_args.mem_size + cur_boot_args.phys_base - ram_base;'),
        minimum_next_read=dict(interface='read-only retained IODeviceTree properties at exact /chosen node',
            properties=[dict(name=name,expected_bytes=8,source=xnu_rel,line=line)
                        for name,line in next_read_lines.items()],
            reason='XNU SPTM path explicitly consumes iBoot actual DRAM base and size here, distinct from /arm-io/mcc',
            result='not captured; no new device query performed'),
        unscaled_parent_RSD_observation=dict(source='parent-supplied raw sysmontap observation',
            physMemSize=476807,vmUsedCount=442218,vmFreeCount=34589,
            units='not supplied by service',arithmetic_relation='476807 = 442218 + 34589',
            independently_reported_page_size=16384,conversion_to_bytes_performed=False),
        target_instructions_executed=0,new_device_queries=0,sources=source_receipts)
    output.mkdir(parents=True,exist_ok=True)
    destination=output/'mcc.json'
    if destination.exists():raise FileExistsError('preserving existing analysis: '+str(destination))
    destination.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(dict(status=result['status'],property_counts=result['property_counts'],
        changed=changed,live_only=added,dramcfg_u32=result['dramcfg']['u32le'],
        controller_bounds=result['controller_bounds'],topology={k:v for k,v in topology.items()
            if k in ('mcc_instances','planes_per_mcc','dcs_per_mcc')},
        next_properties=list(next_read_lines)),ensure_ascii=False))
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source-dir','artifact-root','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--source-directory',type=Path,help='already acquired pinned m1n1 text files')
    analyze(**vars(parser.parse_args()))
