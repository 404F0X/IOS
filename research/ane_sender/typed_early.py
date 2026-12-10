"""Locate retained own-ANE ancestors without rolling a late Bus backwards.

Only registry/seed checkpoints and their known recovery capsules are read.
An eligible new lifecycle needs a complete retained pre-expansion RAM image;
an old Frame embedded in metadata is not such an image.
"""
import argparse
import bisect
import json
from pathlib import Path
import struct
import tarfile
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from initializer_got import loader,macho,RejectImagePAC

B=0xfffffe0000000000
ZONE=B+0xAB61000
SEED_NAMES=('publisher-checkpoint.json','strict-counter-checkpoint.json',
            'random-return-checkpoint.json','checkpoint.json','checkpoint-checkpoint.json')
MISSING_PATHS=('ane-initializer-registry-permanent/checkpoint.json',
    'ane-initializer-registry-pool/allocator-checkpoint.json',
    'ane-initializer-registry-thread/checkpoint.json',
    'ane-initializer-registry/checkpoint.json',
    'ane-initializer-format/checkpoint.json')


def summary(name,saved):
    ram={int(r['address'],16)+n:v for r in saved['ram']for n,v in enumerate(bytes.fromhex(r['data']))}
    def integer(a,n):
        return int.from_bytes(bytes(ram[a+i]for i in range(n)),'little') if all(a+i in ram for i in range(n))else None
    expander=integer(ZONE+0x20,8)
    published=saved['architecture'].get('ap_thread',{}).get('registers',{}).get('tpidr_el1')
    thread=int(published,16)if published is not None else None
    owner=integer(expander+8,8)if expander else None
    seed=saved['initializer'].get('registry_seed',{})
    return dict(source=name,pc=saved['frame']['pc'],RAM_bytes=len(ram),
        expander=None if expander is None else hex(expander),
        expander_thread=None if owner is None else hex(owner),thread=None if thread is None else hex(thread),
        same_thread_expansion=bool(expander and owner==thread),
        retained_seed_stage_count=len(seed.get('stages',[])),seed_phase=seed.get('phase','before seed'),
        source_reference=saved['initializer'].get('source_checkpoint'),
        complete_pre_expansion_RAM=expander==0 or
            (expander is None and 'registry_permanent'not in saved['initializer']))


def function_starts(raw,inner,offset):
    cursor=offset+32;blob=None
    for _ in range(struct.unpack_from('<I',raw,offset+16)[0]):
        command,size=struct.unpack_from('<II',raw,cursor)
        if command==0x26:
            start,length=struct.unpack_from('<II',raw,cursor+8);blob=raw[start:start+length]
        cursor+=size
    if blob is None:raise ValueError('target LC_FUNCTION_STARTS absent')
    current=next(s['va']for s in inner['segments']if s['file_offset']==offset)
    result=[];value=shift=0
    for byte in blob:
        value|=(byte&127)<<shift
        if byte&128:shift+=7
        else:
            if not value:break
            current+=value;result.append(current);value=shift=0
    return result


def discover(kernel,artifact_root,output_root,repo):
    retained=[];capsules=[];members=set()
    for name in SEED_NAMES:
        p=output_root/'ane-initializer-registry-seed'/name
        if p.is_file():retained.append(summary(str(p),json.loads(p.read_text())))
    # Inspect member names throughout the existing small capsules. Decode
    # only the allowed registry/permanent/seed checkpoint namespaces.
    for path in sorted((repo/'recovery-data').glob('*.tar.gz')):
        with tarfile.open(path,'r:gz')as archive:
            relevant=[]
            for member in archive:
                if not member.isfile():continue
                name=member.name.removeprefix('./');members.add(name)
                if name in MISSING_PATHS or name in ('ane-initializer-registry-seed/'+n for n in SEED_NAMES):
                    relevant.append(name)
                    if name in MISSING_PATHS:
                        saved=json.load(archive.extractfile(member))
                        retained.append(summary(str(path)+'!'+name,saved))
            if relevant:capsules.append(dict(path=str(path),members=relevant))
    missing=[p for p in MISSING_PATHS if not(output_root/p).is_file()and p not in members]
    raw,outer,ap,ap_image,fixups=loader(kernel,artifact_root)
    offset=next(e['file_offset']for e in outer['entries']if e['id']=='com.apple.kernel')
    inner=macho(raw,offset);image=type(ap_image)(raw,offset,fixups,RejectImagePAC())
    starts=function_starts(raw,inner,offset);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    functions=[]
    for name,inside in (('zone_init',B+0x8731B5C),('kalloc_init',B+0x872D778),
                        ('zone_set_map_sizes',B+0x87321B4)):
        idx=bisect.bisect_right(starts,inside)-1;entry,end=starts[idx:idx+2]
        records=[]
        for field,record in fixups.items():
            if record['target']!=entry:continue
            section=next((s for s in inner['sections']if s['va']<=field<s['va']+s['size']),None)
            if not section or 'init' not in section['name']:continue
            subsystem,rank=struct.unpack('<II',image.read(field-8,8))
            records.append(dict(function_field=hex(field),section=section['name'],
                subsystem=subsystem,rank=rank,arg=image.read(field+8,8).hex(),pointer=record))
        words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]
               for i in cs.disasm(image.read(entry,end-entry),entry)]
        functions.append(dict(name=name,entry=hex(entry),end=hex(end),
            word_count=len(words),startup_records=records,words=words))
    eligible=[r for r in retained if r['complete_pre_expansion_RAM']]
    earliest=min(retained,key=lambda r:r['retained_seed_stage_count'])if retained else None
    report=dict(status='NEEDS_PRE_EXPANSION_CHECKPOINT'if not eligible else'PRE_EXPANSION_CANDIDATE_RETAINED',
        target_instructions=0,eligible_ancestors=eligible,retained=retained,
        nearest_retained_full_ancestor=earliest,missing_earlier_checkpoints=missing,capsules=capsules,
        embedded_Frames_are_not_RAM_snapshots=True,late_RAM_reversed_or_cleared=False,
        original_expansion_entry='8085184 -> 808534c -> publish zone+20 -> 80859e0',
        required_rebuild_entry=dict(source='ane-initializer-format/checkpoint.json',
            registry_entry=hex(B+0x85EF82C),before_first_thread_consumer=hex(B+0x85C08EC),
            scheduling='produce AP CPU/thread context, then earlier KMEM/zone bootstrap and ZALLOC startup callbacks before resuming registry allocation',
            zone_init=hex(B+0x8731AC0),kalloc_init=hex(B+0x872D778),
            next_required_live_field=hex(B+0xAC1BE10),
            field='zone_map_range.min_address; consumed by zone_init@8731b14',
            producer_store=hex(B+0x87321B4),producer='zone_set_map_sizes; KMEM rank FIRST',
            further_resources='same-domain VM submaps, early zone metadata and physical allocation state'))
    return report,functions


def run(kernel,artifact_root,output_root,repo,output):
    report,functions=discover(kernel,artifact_root,output_root,repo)
    output.mkdir(parents=True,exist_ok=False)
    (output/'ancestry.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'startup-entry-words.json').write_text(json.dumps(functions,indent=2)+'\n')
    (output/'result.json').write_text(json.dumps(dict(status=report['status'],target_instructions=0,
        retained_checkpoints=len(report['retained']),eligible_ancestors=len(report['eligible_ancestors']),
        missing_earlier_checkpoints=report['missing_earlier_checkpoints']),indent=2)+'\n')
    print((output/'result.json').read_text())


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','output-root','repo','output'):p.add_argument('--'+n,type=Path,required=True)
    run(**vars(p.parse_args()))
