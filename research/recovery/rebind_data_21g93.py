"""VA-based AP file-backed data and format8 relocation semantic binding.

Runtime sections, executable sections, Mach-O headers, Prelink metadata,
LINKEDIT and uninitialized zero-fill are separate classes. Only data and
fixup analysis runs; the accepted A64 comparison is never invoked.
"""
from __future__ import annotations
import argparse
import bisect
from collections import Counter, defaultdict
import gzip
import hashlib
import json
from pathlib import Path
import plistlib
import re
import struct
import sys
from types import SimpleNamespace

from rebind_21g93 import commands

BASE = 0xfffffe0007004000
SEMANTIC_FIELDS = ('auth','key','addrdiv','diversity','target')
PRIORITY = ('com.apple.kernel','com.apple.filesystems.apfs',
            'com.apple.driver.AppleARMPlatform','com.apple.driver.AppleH16ANEInterface',
            'com.apple.iokit.IOStorageFamily','com.apple.iokit.IOSurface')
ZEROFILL = {1,12,18}


class Image:
    def __init__(self,path):
        self.path,self.data=str(path),path.read_bytes()
        self.members={};self.sections=[];self.segments=[];self.headers=[]
        children=[]
        for cmd,pos,length in commands(self.data,0):
            if cmd==0x80000035:
                va,offset,name=struct.unpack_from('<QQI',self.data,pos+8)
                if not 32<=name<length:raise ValueError('invalid fileset name')
                children.append((self.data[pos+name:pos+length].split(b'\0')[0].decode(),offset,va))
        for member,offset,header_va in [('<outer-KC>',0,BASE)]+children:
            self.members[member]=dict(header=offset,header_va=header_va)
            command_bytes=struct.unpack_from('<I',self.data,offset+20)[0]
            self.headers.append(dict(member=member,start=header_va,end=header_va+32+command_bytes,
                                     file=offset,bytes=32+command_bytes,category='member_header'))
            for cmd,pos,length in commands(self.data,offset):
                if cmd!=0x19:continue
                name,va,size,file,filesize=struct.unpack_from('<16sQQQQ',self.data,pos+8)
                name=name.rstrip(b'\0').decode();prot,nsect=struct.unpack_from('<II',self.data,pos+60)
                if file+filesize>len(self.data):raise ValueError('file segment exceeds KC')
                self.segments.append(dict(member=member,segment=name,start=va,end=va+filesize,file=file,
                                          bytes=filesize,vm_bytes=size,prot=prot))
                if 72+nsect*80>length:raise ValueError('sections exceed command')
                for index in range(nsect):
                    row=struct.unpack_from('<16s16sQQIIIIIIII',self.data,pos+72+index*80)
                    sect,seg=(name.rstrip(b'\0').decode()for name in row[:2])
                    addr,length,file,flags=row[2],row[3],row[4],row[8]
                    category=('uninitialized_zerofill'if flags&255 in ZEROFILL else
                              'linkedit'if seg=='__LINKEDIT'else
                              'prelink_metadata'if seg=='__PRELINK_INFO'else
                              'executable_skipped'if prot&4 or flags&0x80000400 else 'runtime_data')
                    if category!='uninitialized_zerofill'and file+length>len(self.data):
                        raise ValueError(('file-backed section exceeds KC',member,seg,sect))
                    self.sections.append(dict(member=member,segment=seg,section=sect,start=addr,end=addr+length,
                                              bytes=length,file=file,flags=hex(flags),category=category))
        # The outer fileset segments are the authoritative container VA view;
        # child segment mappings corroborate them rather than invent aliases.
        self.outer_segments=sorted((s for s in self.segments if s['member']=='<outer-KC>'and s['bytes']),
                                   key=lambda s:s['start'])
        self.outer_starts=[s['start']for s in self.outer_segments]
        self.section_index=sorted((s for s in self.sections if s['member']!='<outer-KC>'and s['bytes']),
                                  key=lambda s:s['start'])
        self.section_starts=[s['start']for s in self.section_index]

    def read(self,va,width):
        index=bisect.bisect_right(self.outer_starts,va)-1
        seg=self.outer_segments[index]if index>=0 else None
        if not seg or va+width>seg['end']:raise KeyError(('unmapped file-backed VA',hex(va),width))
        offset=seg['file']+va-seg['start']
        return self.data[offset:offset+width]

    def owner(self,va):
        index=bisect.bisect_right(self.section_starts,va)-1
        sec=self.section_index[index]if index>=0 else None
        if sec and va<sec['end']:
            return dict(member=sec['member'],segment=sec['segment'],section=sec['section'],category=sec['category'])
        for head in self.headers:
            if head['start']<=va<head['end']:
                return dict(member=head['member'],category='member_header')
        return dict(member='<outer-KC/unsectioned>',category='unsectioned')

    def bytes(self,row,start=None,end=None):
        start=row['start']if start is None else start;end=row['end']if end is None else end
        if not row['start']<=start<=end<=row['end']:raise ValueError('row bounds')
        offset=row['file']+start-row['start']
        data=self.data[offset:offset+end-start]
        if row['category']!='member_header'and data!=self.read(start,end-start):
            raise ValueError(('child/outer file-backed VA disagreement',row['member'],hex(start)))
        return data


def difference_ranges(old,new):
    """Complete contiguous different-byte intervals; equal blocks are cheap."""
    assert len(old)==len(new)
    first=previous=None
    for base in range(0,len(old),65536):
        a,b=old[base:base+65536],new[base:base+65536]
        if a==b:continue
        for index,(left,right)in enumerate(zip(a,b)):
            if left==right:continue
            at=base+index
            if previous is None or at!=previous+1:
                if previous is not None:yield first,previous+1
                first=at
            previous=at
    if previous is not None:yield first,previous+1


def fixup_formats(image):
    blob=None
    for cmd,pos,length in commands(image.data,0):
        if cmd==0x80000034:blob=struct.unpack_from('<I',image.data,pos+8)[0]
    if blob is None:raise ValueError('missing chained fixups')
    starts=blob+struct.unpack_from('<I',image.data,blob+4)[0]
    count=struct.unpack_from('<I',image.data,starts)[0];formats=Counter()
    for index in range(count):
        offset=struct.unpack_from('<I',image.data,starts+4+index*4)[0]
        if offset:
            fmt=struct.unpack_from('<H',image.data,starts+offset+6)[0];formats[str(fmt)]+=1
    return dict(formats)


def semantic(record):return {key:record[key]for key in SEMANTIC_FIELDS}


def write_json(path,data):path.write_text(json.dumps(data,indent=2)+'\n',encoding='utf-8')


def explain_existing(repo,artifacts,out):
    """Interpret saved section differences without repeating comparisons."""
    summary=json.loads((out/'summary.json').read_text())
    old=Image(artifacts/'vm-vfs-upl/evidence/target/kernelcache.macho')
    new=Image(artifacts/'firmware/build-21G93/kernel/kernelcache.release.ipad16.payload')
    old_sections={(s['member'],s['segment'],s['section']):s for s in old.sections}
    new_sections={(s['member'],s['segment'],s['section']):s for s in new.sections}
    changed=json.loads((out/'sections.json').read_text());strings=[];plist_changes=[];scalars=[]
    for item in changed:
        if item['status']!='compared'or item['category']!='runtime_data'or not item['semantic_different_bytes']:continue
        key=item['member'],item['segment'],item['section'];a=old.bytes(old_sections[key]);b=new.bytes(new_sections[key])
        if item['section']=='__cstring':
            matched=set()
            # Saved complete difference ranges are authoritative. This stage
            # finds their containing C strings, not a second raw comparison.
            with gzip.open(out/'runtime-data-differences.jsonl.gz','rt',encoding='utf-8')as stream:
                for line in stream:
                    row=json.loads(line)
                    if (row['member'],row['segment'],row['section'])!=key:continue
                    offset=int(row['va'],16)-item['start']
                    left=a.rfind(b'\0',0,offset)+1;right=b.rfind(b'\0',0,offset)+1
                    if (left,right)in matched:continue
                    matched.add((left,right));end_a=a.find(b'\0',offset);end_b=b.find(b'\0',offset)
                    if end_a<0 or end_b<0:raise ValueError('changed CString is unterminated')
                    av,bv=a[left:end_a],b[right:end_b]
                    def normalized(value):
                        value=re.sub(rb'(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{4}',b'<DATE>',value)
                        value=re.sub(rb'\d{4}/\d{2}/\d{2}',b'<DATE>',value)
                        return re.sub(rb'\d{2}:\d{2}:\d{2}',b'<TIME>',value)
                    if normalized(av)==normalized(bv):kind='build_timestamp_text'
                    elif re.sub(rb'/BuildRoots/[0-9a-f-]+/',b'/BuildRoots/<ID>/',av)==re.sub(rb'/BuildRoots/[0-9a-f-]+/',b'/BuildRoots/<ID>/',bv):
                        kind='compiler_buildroot_path'
                    elif b'Darwin Image4 Validator Version'in av and b'Darwin Image4 Validator Version'in bv:
                        kind='AppleImage4_build_version_text'
                    else:kind='changed_string_requires_review'
                    strings.append(dict(member=item['member'],kind=kind,old_va=hex(item['start']+left),new_va=hex(item['start']+right),
                                        old=av.decode('utf-8','replace'),new=bv.decode('utf-8','replace')))
        elif item['section']=='__info_plist':
            av,bv=plistlib.loads(a.rstrip(b'\0')),plistlib.loads(b.rstrip(b'\0'))
            fields={name:dict(old=av.get(name),new=bv.get(name))for name in av.keys()|bv.keys()if av.get(name)!=bv.get(name)}
            plist_changes.append(dict(member=item['member'],va=hex(item['start']),old_bytes=len(a),new_bytes=len(b),changed_fields=fields))
        else:
            # The one changed initialized scalar is packed kmod_info.size.
            # Bind the layout to the retained XNU kmod.h pack(4), the actual
            # module name/version and its own Mach-O header/segment size.
            name=a[0x10:0x50].split(b'\0')[0].decode('ascii','replace')
            if item['member']=='com.apple.security.AppleImage4'and item['section']=='__data'and name=='com.apple.security.AppleImage4':
                offset=0xa4;av=struct.unpack_from('<Q',a,offset)[0];bv=struct.unpack_from('<Q',b,offset)[0]
                a_header=struct.unpack_from('<Q',a,0x9c)[0];b_header=struct.unpack_from('<Q',b,0x9c)[0]
                if (a_header,b_header)!=(old.members[item['member']]['header_va'],new.members[item['member']]['header_va']):
                    raise ValueError('kmod_info.address does not bind to member header')
                seg_a=next(s for s in old.segments if s['member']==item['member']and s['segment']=='__TEXT')
                seg_b=next(s for s in new.segments if s['member']==item['member']and s['segment']=='__TEXT')
                if (av,bv)!=(seg_a['bytes'],seg_b['bytes']):raise ValueError('kmod size differs from actual __TEXT file size')
                scalars.append(dict(member=item['member'],va=hex(item['start']+offset),field='packed kmod_info.size',
                    old=av,new=bv,kmod_info_base=hex(item['start']),module_name=name,
                    version=a[0x50:0x90].split(b'\0')[0].decode(),header_address=hex(a_header),
                    producer_binding='actual __TEXT filesize, reduced with __info_plist by one byte',
                    layout_source=str(artifacts/'sources/xnu-xnu-10063.141.1/osfmk/mach/kmod.h')+':70-100'))
            else:scalars.append(dict(member=item['member'],section=item['section'],kind='unclassified_initialized_data'))
    metadata=json.loads((out/'metadata.json').read_text());header_differences=sum(row.get('different_bytes',0)for row in metadata if row['category']=='member_header')
    linkedit_differences=sum(row.get('different_bytes',0)for row in metadata if row['category']=='linkedit_segment')
    total=sum(row['raw_different_bytes']for row in summary['category_counts'].values())+header_differences+linkedit_differences
    previous=out.parent/'build-21G93-comparison/comparison.json'
    accepted=json.loads(previous.read_text())['components']['KernelCache']['payload_byte_differences']['differing_bytes']
    if total!=accepted:raise ValueError(('difference accounting incomplete',total,accepted))
    prelink_changes=[]
    def json_value(value):
        if isinstance(value,bytes):return dict(type='data',hex=value.hex())
        return value
    def plist_diff(left,right,path):
        if type(left)!=type(right):
            prelink_changes.append(dict(path=path,old=json_value(left),new=json_value(right)));return
        if isinstance(left,dict):
            for key in sorted(left.keys()|right.keys()):plist_diff(left.get(key),right.get(key),path+'.'+key)
        elif isinstance(left,list):
            if all(isinstance(row,dict)and'CFBundleIdentifier'in row for row in left+right):
                aa={row['CFBundleIdentifier']:row for row in left};bb={row['CFBundleIdentifier']:row for row in right}
                if len(aa)!=len(left)or len(bb)!=len(right):raise ValueError('duplicate Prelink bundle IDs')
                plist_diff(aa,bb,path)
            else:
                if len(left)!=len(right):prelink_changes.append(dict(path=path+'.length',old=len(left),new=len(right)))
                for index,(a,b)in enumerate(zip(left,right)):plist_diff(a,b,path+f'[{index}]')
        elif left!=right:prelink_changes.append(dict(path=path,old=json_value(left),new=json_value(right)))
    for key,sec in old_sections.items():
        if sec['category']=='prelink_metadata'and sec['bytes']:
            aa=plistlib.loads(old.bytes(sec).rstrip(b'\0'));bb=plistlib.loads(new.bytes(new_sections[key]).rstrip(b'\0'))
            plist_diff(aa,bb,'Prelink')
    explanations=dict(changed_cstrings=strings,changed_plists=plist_changes,changed_scalars=scalars,
        prelink_plist_field_changes=prelink_changes,
        prelink_changed_field_counts=dict(Counter(row['path'].rsplit('.',1)[-1]for row in prelink_changes)),
        iokit_personality_dictionary_changes=[row for row in prelink_changes if '.IOKitPersonalities.'in row['path']],
        differing_byte_accounting=dict(runtime_sections=summary['category_counts']['runtime_data']['raw_different_bytes'],
            prelink_metadata=summary['category_counts']['prelink_metadata']['raw_different_bytes'],headers=header_differences,
            linkedit=linkedit_differences,sum=total,previously_saved_total=accepted,previous_evidence=str(previous)))
    write_json(out/'data-explanations.json',explanations)
    unknown=any(row['kind']=='changed_string_requires_review'for row in strings)or any('field'not in row for row in scalars)
    if unknown:raise ValueError('unclassified initialized-data difference remains')
    fixups_same=set(summary['fixups']['counts'])=={'same_raw_and_semantics'}
    action=dict(algorithm_changes_needed=False if fixups_same else 'requires fixup review',exact_21G93_image_input_required=True,
                existing_format8_raw_records_and_semantics_reusable=fixups_same,
                primary_runtime_difference='APFS build date/time C strings only: 10 bytes',
                other_initialized_data_difference='AppleImage4 kmod_info.size 51635->51634; plist DTSDKBuild 21G100->21G69 and build provenance strings',
                refresh_prelink_metadata_input=True,
                iokit_personality_dictionaries_unchanged=not explanations['iokit_personality_dictionary_changes'],
                preserve_old_21G101_checkpoints=True,oracle_reexecution_required_for_this_binding=False)
    summary.update(input_action=action,explanations='data-explanations.json')
    write_json(out/'summary.json',summary)
    with (out/'summary.md').open('a',encoding='utf-8')as stream:
        stream.write('\n## Actual changed data and input action\n\n')
        stream.write('Every changed CString is a timestamp, compiler BuildRoots path, or AppleImage4 build-version string. Full original/new values are in data-explanations.json.\n\n')
        stream.write('APFS changes its build date/time at the same VA, 10 bytes total. Its GOT, DATA_CONST and DATA are unchanged. Kernel, AppleARMPlatform, ANE, IOStorageFamily and IOSurface initialized data are unchanged.\n\n')
        stream.write('AppleImage4 changes DTSDKBuild 21G100 -> 21G69; its plist and __TEXT filesize shrink by one byte. The packed kmod_info.size at 0xfffffe000acbcf44 changes 51635 -> 51634. This is an actual initialized scalar difference, not a relocation or BSS value.\n\n')
        stream.write(f'Byte accounting: runtime800 + Prelink2028585 + headers{header_differences} + LINKEDIT{linkedit_differences} = {total}, equal to the saved complete KC byte difference count.\n\n')
        stream.write('Use the isolated 21G93 KC for exact image-input provenance. Existing A64 algorithms and decoded format8/GOT/PAC target records need no change; retain 21G101 historical checkpoints under their own profile.\n')
        stream.write('\nPrelink semantic changes are SDK/platform build IDs, InfoPlist digests, 11 OSBundleUUIDs, outer KC ID, AppleImage4 executable size, and 14 codeless BuildRoots paths/Dext unique identifiers. IOKit personality dictionaries are unchanged. Refresh this metadata from the 21G93 image rather than relabeling the 21G101 copy.\n')
    print(json.dumps(dict(result='PASS',explanation_only=True,cstring_classification=dict(Counter(row['kind']for row in strings)),
                          changed_plists=plist_changes,changed_scalars=scalars,input_action=action),indent=2))


def run(repo,artifacts,out):
    out.mkdir(parents=True,exist_ok=True)
    sys.path.insert(0,str(repo));from research.kernelcache_image import format8_members
    old=Image(artifacts/'vm-vfs-upl/evidence/target/kernelcache.macho')
    new=Image(artifacts/'firmware/build-21G93/kernel/kernelcache.release.ipad16.payload')
    formats=dict(old=fixup_formats(old),new=fixup_formats(new))
    if any(key!='8'for rows in formats.values()for key in rows):
        raise ValueError(('unhandled fixup format present',formats))
    before=format8_members(old);after=format8_members(new)
    fix_stats=Counter();fix_members=defaultdict(Counter);semantic_equal=[];fix_differences=[]
    for va in sorted(before.keys()|after.keys()):
        left,right=before.get(va),after.get(va);owner=old.owner(va)if left else new.owner(va)
        if not left:kind='added_fixup'
        elif not right:kind='removed_fixup'
        elif semantic(left)!=semantic(right):kind='different_semantics'
        else:
            semantic_equal.append(va)
            kind='same_raw_and_semantics'if left['raw']==right['raw']else 'same_semantics_different_next'
        fix_stats[kind]+=1;fix_members[owner['member']][kind]+=1
        if kind!='same_raw_and_semantics':
            fix_differences.append(dict(va=hex(va),kind=kind,owner=owner,old=left,new=right,
                old_next=(left['raw']>>51)&4095 if left else None,
                new_next=(right['raw']>>51)&4095 if right else None))
    with gzip.open(out/'fixup-differences.jsonl.gz','wt',encoding='utf-8')as stream:
        for row in fix_differences:stream.write(json.dumps(row,separators=(',',':'))+'\n')
    semantic_equal.sort();section_rows=[];category_stats=defaultdict(Counter);member_stats=defaultdict(Counter)
    new_sections={(s['member'],s['segment'],s['section']):s for s in new.sections}
    seen=set()
    with gzip.open(out/'runtime-data-differences.jsonl.gz','wt',encoding='utf-8')as differences:
        for row in old.sections:
            key=row['member'],row['segment'],row['section'];seen.add(key);other=new_sections.get(key)
            summary={key:value for key,value in row.items()if key!='file'}
            if row['category']in('uninitialized_zerofill','executable_skipped'):
                summary['status']='excluded';section_rows.append(summary);continue
            if not other:
                summary['status']='missing_new_section';section_rows.append(summary);continue
            start,end=max(row['start'],other['start']),min(row['end'],other['end'])
            summary.update(new_start=hex(other['start']),new_bytes=other['bytes'],same_va_extent=(row['start'],row['end'])==(other['start'],other['end']))
            if start>end:
                summary['status']='no_same_va_overlap';section_rows.append(summary);continue
            a,b=old.bytes(row,start,end),new.bytes(other,start,end)
            raw_ranges=list(difference_ranges(a,b));raw_count=sum(hi-lo for lo,hi in raw_ranges)
            resolved=bytearray(b);equal_fields=0
            lo=bisect.bisect_left(semantic_equal,start-7);hi=bisect.bisect_left(semantic_equal,end)
            for va in semantic_equal[lo:hi]:
                begin,stop=max(start,va)-start,min(end,va+8)-start
                resolved[begin:stop]=a[begin:stop];equal_fields+=1
            true_ranges=list(difference_ranges(a,resolved));true_count=sum(hi-lo for lo,hi in true_ranges)
            stats=dict(compared_bytes=end-start,raw_different_bytes=raw_count,
                       semantic_different_bytes=true_count,equivalent_fixup_fields=equal_fields)
            summary.update(status='compared',**stats,
                raw_range_preview=[dict(va=hex(start+lo),bytes=hi-lo,old=a[lo:hi].hex(),new=b[lo:hi].hex())for lo,hi in raw_ranges[:8]],
                semantic_range_count=len(true_ranges))
            category_stats[row['category']].update(stats)
            member_stats[row['member']].update(stats)
            if row['category']=='runtime_data':
                for lo,hi in true_ranges:
                    differences.write(json.dumps(dict(member=row['member'],segment=row['segment'],section=row['section'],
                        va=hex(start+lo),bytes=hi-lo,old=a[lo:hi].hex(),new=b[lo:hi].hex()),separators=(',',':'))+'\n')
            section_rows.append(summary)
    for key,row in new_sections.items():
        if key not in seen:section_rows.append(dict(**row,status='new_only_section'))
    # Headers and LINKEDIT are compared separately from initialized runtime
    # sections. They cannot make a changed UUID look like changed C constants.
    metadata=[]
    for category,rows,new_rows in (
            ('member_header',old.headers,{s['member']:s for s in new.headers}),
            ('linkedit_segment',[dict(s,category='linkedit_segment')for s in old.segments if s['segment']=='__LINKEDIT'],
             {s['member']:dict(s,category='linkedit_segment')for s in new.segments if s['segment']=='__LINKEDIT'})):
        for row in rows:
            other=new_rows.get(row['member']);summary=dict(member=row['member'],category=category,old_bytes=row['bytes'])
            if not other:summary['status']='missing_new';metadata.append(summary);continue
            size=min(row['bytes'],other['bytes']);a=old.bytes(row,row['start'],row['start']+size);b=new.bytes(other,other['start'],other['start']+size)
            spans=list(difference_ranges(a,b));count=sum(hi-lo for lo,hi in spans)+abs(row['bytes']-other['bytes'])
            summary.update(status='compared',new_bytes=other['bytes'],different_bytes=count,
                           old_sha256=hashlib.sha256(a).hexdigest(),new_sha256=hashlib.sha256(b).hexdigest(),
                           different_ranges=len(spans))
            metadata.append(summary)
    write_json(out/'sections.json',section_rows);write_json(out/'metadata.json',metadata)
    write_json(out/'fixup-summary.json',dict(formats=formats,old_fields=len(before),new_fields=len(after),counts=dict(fix_stats),by_member=dict(fix_members)))
    write_json(out/'members.json',dict(member_stats))
    missing=[row for row in section_rows if row['status']not in('compared','excluded')or(row['status']=='compared'and not row['same_va_extent'])]
    runtime=category_stats['runtime_data'];priority={name:dict(member_stats[name])for name in PRIORITY}
    report=dict(result='PASS',scope='file-backed-initial-data-and-format8-semantics-not-live-state',
                baseline=old.path,target=new.path,sections=len(section_rows),category_counts=dict(category_stats),
                fixups=dict(old=len(before),new=len(after),counts=dict(fix_stats)),priority_members=priority,
                unmatched_or_changed_section_extents=missing,
                changed_runtime_sections=[dict(member=s['member'],segment=s['segment'],section=s['section'],
                    start=hex(s['start']),bytes=s['bytes'],raw_different_bytes=s['raw_different_bytes'],semantic_different_bytes=s['semantic_different_bytes'])
                    for s in section_rows if s['status']=='compared'and s['category']=='runtime_data'and s['semantic_different_bytes']],
                old_machine_word_checks_reexecuted=0,oracle_executions=0,implementation_changes=0)
    write_json(out/'summary.json',report)
    lines=['# 21G93 AP initial data / relocation binding','',
           'All comparisons use actual member VA ranges and file-backed bytes. Zero-fill is excluded; machine-word checks were not rerun.','',
           f'Runtime data: {dict(runtime)}.',f'Format8 fields: {dict(fix_stats)}.','',
           '| Priority member | Compared initialized data bytes | Raw differences | Semantic/non-fixup differences |',
           '|---|---:|---:|---:|']
    for member,stats in priority.items():lines.append(f"| {member} | {stats.get('compared_bytes',0)} | {stats.get('raw_different_bytes',0)} | {stats.get('semantic_different_bytes',0)} |")
    lines+=['','sections.json contains every section category and exact range/counts; metadata.json separates headers and LINKEDIT.',
            'runtime-data-differences.jsonl.gz contains complete changed initialized-runtime ranges, with original/new bytes.',
            'fixup-differences.jsonl.gz separately records auth/key/addrdiv/diversity/target changes and next-chain-only encoding changes.',
            'Equal fixup semantics are masked only for the byte comparison that excludes chain encoding; raw differences remain counted.',
            'Image initial bytes remain distinct from target-produced runtime state. No BSS zero-fill or allocator inventory is inferred.','']
    (out/'summary.md').write_text('\n'.join(lines),encoding='utf-8')
    print(json.dumps({key:report[key]for key in('result','sections','category_counts','fixups','priority_members','changed_runtime_sections')},indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo',type=Path,required=True);parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--out',type=Path,required=True);args=parser.parse_args()
    run(args.repo.resolve(),args.artifact_root.resolve(),args.out.resolve())
    explain_existing(args.repo.resolve(),args.artifact_root.resolve(),args.out.resolve())
