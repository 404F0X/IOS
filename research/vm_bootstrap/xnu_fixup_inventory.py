"""Read-only inventory of the fixed 21G93 KC's actual chained-fixup records.

No CPU, startup state, pointer signing, or runtime RAM is created. Runtime VAs
are arithmetic annotations using the caller-supplied AP runtime base.
"""
from __future__ import annotations
import argparse,collections,gzip,json,mmap,re,struct
from pathlib import Path

HERE=Path(__file__).resolve().parent
R=HERE.parents[1]
Q=R.parent.parent
P=R.parent/'recovered-artifacts'
MASK=(1<<64)-1
LINK_AP=0xfffffe0000000000
KEYS=('IA','IB','DA','DB')

class InventoryError(ValueError):pass

def save(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,indent=2)+'\n')

def commands(raw,header=0):
    if raw[header:header+4]!=b'\xcf\xfa\xed\xfe':raise InventoryError(('not Mach-O64',hex(header)))
    count,size=struct.unpack_from('<II',raw,header+16)
    pos,end=header+32,header+32+size
    if end>len(raw):raise InventoryError('load commands exceed file')
    for index in range(count):
        if pos+8>end:raise InventoryError('short load-command header')
        command,length=struct.unpack_from('<II',raw,pos)
        if length<8 or pos+length>end:raise InventoryError(('load-command bounds',hex(pos),length))
        yield index,command,pos,length
        pos+=length
    if pos!=end:raise InventoryError('load-command count/size mismatch')

def hx(value):return None if value is None else f'0x{value:016x}'

def slot_cost(fmt,auth,key):
    # Exact steady-state path lengths in the bound A8C83D8..A8C84F0 loop.
    # Includes raw load, optional signing, final store and next-chain decision;
    # excludes page/segment/load-command traversal. No instruction is executed.
    return (28 if fmt==8 else 24)+((22 if key==3 else 23)if auth else 0)

def percentile(values,n):
    return sorted(values)[((len(values)-1)*n+99)//100]if values else 0

def inventory(a):
    out=a.output;out.mkdir(parents=True,exist_ok=True)
    public=a.sources
    chains_header=public/'EXTERNAL_HEADERS/mach-o/fixup-chains.h'
    walker_header=public/'osfmk/mach/dyld_kernel_fixups.h'
    header_text=chains_header.read_text();walker_text=walker_header.read_text()
    assert 'target     : 30'in header_text and 'next       : 12'in header_text
    assert 'chainContent.fixup64.next * 4'in walker_text
    assert 'case DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE:'in walker_text
    with a.kernel.open('rb')as file,mmap.mmap(file.fileno(),0,access=mmap.ACCESS_READ)as raw:
        segments=[];members=[];fixups=[];outer_commands=[]
        for index,cmd,pos,size in commands(raw):
            outer_commands.append(dict(index=index,command=hex(cmd),file_offset=hex(pos),size=size))
            if cmd==0x19:
                name,vm,vs,fo,fs=struct.unpack_from('<16sQQQQ',raw,pos+8)
                segments.append(dict(index=len(segments),name=name.rstrip(b'\0').decode(),vmaddr=vm,vmsize=vs,fileoff=fo,filesize=fs,command_fileoff=pos))
            elif cmd==0x80000034:
                offset,length=struct.unpack_from('<II',raw,pos+8)
                fixups.append(dict(command_fileoff=pos,command=raw[pos:pos+size].hex(),dataoff=offset,datasize=length))
            elif cmd==0x80000035:
                vm,fo,name=struct.unpack_from('<QQI',raw,pos+8)
                members.append(dict(header_fileoff=fo,vmaddr=vm,name=raw[pos+name:pos+size].split(b'\0')[0].decode()))
        if len(fixups)!=1:raise InventoryError(('expected one outer chained-fixup command',len(fixups)))
        child_fixups=[dict(member=member['name'],command_fileoff=hex(pos))for member in members
                      for _,cmd,pos,_ in commands(raw,member['header_fileoff'])if cmd==0x80000034]
        if child_fixups:raise InventoryError(('additional member fixup tables require distinct traversal',child_fixups))
        base=next(row['vmaddr']for row in segments if row['name']=='__TEXT')
        slide=(a.runtime_base-LINK_AP)&MASK;runtime_mh=(base+slide)&MASK
        def location(va,size):
            matches=[row for row in segments if row['vmaddr']<=va and va+size<=row['vmaddr']+row['filesize']]
            if len(matches)!=1:raise InventoryError(('not uniquely file-backed',hx(va),size))
            seg=matches[0];fo=seg['fileoff']+va-seg['vmaddr']
            if fo+size>len(raw):raise InventoryError(('record outside file',hex(fo)))
            return fo
        blob=fixups[0];start,end=blob['dataoff'],blob['dataoff']+blob['datasize']
        if end>len(raw):raise InventoryError('fixup blob exceeds file')
        version,starts_off,imports_off,symbols_off,imports_count,imports_format,symbols_format=struct.unpack_from('<7I',raw,start)
        if version!=0 or imports_count:raise InventoryError(('unsupported fixup header',version,imports_count))
        starts=start+starts_off
        seg_count=struct.unpack_from('<I',raw,starts)[0]
        if seg_count!=len(segments):raise InventoryError(('segment count mismatch',seg_count,len(segments)))
        if starts+4+seg_count*4>end:raise InventoryError('starts offsets exceed blob')
        # Bind actual target loop words and every available C switch comment.
        cfile=HERE/'sptm_xnu_slide.c';ctext=cfile.read_text()
        cwords={int(pc,16):int(word,16)for pc,word in re.findall(r'case 0x([0-9a-f]+):\s*/\* ([0-9A-F]{8})',ctext)}
        loop_binding=[]
        for pc in range(0xa8c83d8,0xa8c84f4,4):
            fo=location(LINK_AP+pc,4);word=struct.unpack_from('<I',raw,fo)[0]
            if pc in cwords and cwords[pc]!=word:raise InventoryError(('C/target word mismatch',hex(pc)))
            loop_binding.append(dict(offset=hex(pc),source_file_offset=hex(fo),word=f'{word:08X}',present_in_C_switch=pc in cwords))
        save(out/'binding.json',dict(kernel=str(a.kernel),kernel_bytes=len(raw),header_file_offset=0,
            header=raw[:32].hex(),commands=outer_commands,segments=segments,members=len(members),
            child_fixup_tables=child_fixups,fixup_command=blob,fixup_header=dict(version=version,starts_offset=starts_off,
            imports_offset=imports_off,symbols_offset=symbols_off,imports_count=imports_count,imports_format=imports_format,symbols_format=symbols_format),
            starts_file_offset=hex(starts),starts_blob=raw[starts:end].hex(),
            linked_mach_header=hx(base),runtime_mach_header=hx(runtime_mh),runtime_AP_base=hx(a.runtime_base),slide=hx(slide),
            format_source=str(chains_header),algorithm_source=str(walker_header),C_source=str(cfile),loop_binding=loop_binding))
        stats=collections.Counter();auths=collections.Counter();keys=collections.Counter();levels=collections.Counter()
        diversities=collections.Counter();addrdiv=collections.Counter();formats=collections.Counter();lengths=[]
        samples=[];key_samples={key:[]for key in KEYS};segment_rows=[];visited=set();ordinal=chain_ordinal=0;body_words=metadata_words=0
        with gzip.open(out/'slots.jsonl.gz','wt',compresslevel=6)as slot_out,gzip.open(out/'chains.jsonl.gz','wt',compresslevel=6)as chain_out:
            for si,seg in enumerate(segments):
                relative=struct.unpack_from('<I',raw,starts+4+si*4)[0]
                advance=3 if si==seg_count-1 else 4
                if not relative:metadata_words+=3+advance;continue
                info=starts+relative
                size,page_size,fmt,seg_off,max_valid,page_count=struct.unpack_from('<IHHQIH',raw,info)
                if info+size>end or size<22+2*page_count:raise InventoryError(('segment starts bounds',si,hex(info),size))
                if fmt not in(8,11):raise InventoryError(('unsupported pointer format',fmt,'segment',si,'fileoff',hex(info+6)))
                if page_size not in(0x1000,0x4000):raise InventoryError(('unsupported page size',page_size))
                if base+seg_off!=seg['vmaddr']:raise InventoryError(('segment offset disagreement',si))
                formats[str(fmt)]+=1
                sr=dict(segment_index=si,name=seg['name'],starts_file_offset=hex(info),starts_size=size,page_size=page_size,
                        pointer_format=fmt,segment_offset=hex(seg_off),page_count=page_count,empty_pages=0,chains=0,slots=0,keys=collections.Counter(),auth=collections.Counter())
                metadata_words+=7
                for pi in range(page_count):
                    page_start=struct.unpack_from('<H',raw,info+22+pi*2)[0]
                    if page_start==0xffff:
                        sr['empty_pages']+=1;metadata_words+=8 if pi==page_count-1 else 9;continue
                    if page_start&0x8000:
                        # The target kernel walker rejects MULTI at A8C83A4;
                        # do not invent an execution count for this path.
                        raise InventoryError(('MULTI page unsupported by actual kernel walker',si,pi,hex(page_start)))
                    if page_start>=page_size:raise InventoryError(('invalid page offset',si,pi,page_start))
                    va=base+seg_off+pi*page_size+page_start;first=va;chain_length=0;chain_body=0
                    sr['chains']+=1;chain_ordinal+=1
                    while True:
                        # A stride4 64-bit slot may start at page+3FFC and
                        # straddle the page. The real walker imposes no page
                        # bound on its 8-byte load or next-link arithmetic.
                        if va<first or va+8>seg['vmaddr']+seg['vmsize']:
                            raise InventoryError(('chain leaves its segment',si,pi,hx(va)))
                        fo=location(va,8)
                        if fo in visited:raise InventoryError(('duplicate/cyclic slot',hex(fo)))
                        visited.add(fo);value=struct.unpack_from('<Q',raw,fo)[0]
                        target=value&0x3fffffff;level=(value>>30)&3;div=(value>>32)&0xffff
                        ad=(value>>48)&1;key=(value>>49)&3;nxt=(value>>51)&0xfff;auth=value>>63
                        if level!=0:raise InventoryError(('runtime basePointers[level] absent',level,'slot',hx(va)))
                        runtime_slot=(va+slide)&MASK;rebased=(runtime_mh+target)&MASK
                        mod=(((runtime_slot&((1<<48)-1))|(div<<48))if div else runtime_slot)if ad else div
                        cost=slot_cost(fmt,auth,key)
                        record=dict(ordinal=ordinal,segment_index=si,page_index=pi,chain=chain_ordinal-1,index_in_chain=chain_length,
                            source_file_offset=hex(fo),slot_linked=hx(va),slot_runtime=hx(runtime_slot),raw=f'0x{value:016x}',
                            pointer_format=fmt,next=nxt,auth=auth,key=KEYS[key]if auth else None,cache_level=level,
                            target_offset=hex(target),diversity=div,addr_div=ad,rebased=hx(rebased),
                            modifier=hx(mod)if auth else None,static_loop_words=cost)
                        slot_out.write(json.dumps(record,separators=(',',':'))+'\n')
                        if len(samples)<16:samples.append(record)
                        if auth and len(key_samples[KEYS[key]])<4:key_samples[KEYS[key]].append(record)
                        stats['slots']+=1;auths[str(auth)]+=1;levels[str(level)]+=1
                        if (va&~(page_size-1))!=((va+7)&~(page_size-1)):stats['page_straddling_slots']+=1
                        if auth:keys[KEYS[key]]+=1;addrdiv[str(ad)]+=1;diversities['zero'if div==0 else'nonzero']+=1;sr['keys'][KEYS[key]]+=1
                        sr['auth'][str(auth)]+=1;sr['slots']+=1;ordinal+=1;chain_length+=1;chain_body+=cost;body_words+=cost
                        if not nxt:break
                        va+=nxt*(4 if fmt==8 else 1)
                    lengths.append(chain_length)
                    metadata_words+=18 if pi==page_count-1 else 19
                    chain_out.write(json.dumps(dict(chain=chain_ordinal-1,segment_index=si,page_index=pi,slots=chain_length,
                        first_runtime=hx(first+slide),last_runtime=hx(va+slide),first_source_file_offset=hex(location(first,8)),
                        static_slot_loop_words=chain_body),separators=(',',':'))+'\n')
                metadata_words+=2+advance;segment_rows.append(sr)
        if not samples:raise InventoryError('empty fixup inventory')
        first=samples[0]
        expected=dict(slot_runtime='0xfffffe0039048000',rebased='0xfffffe0039da8e98',modifier='0xfffffe0039048000',key='IA')
        if a.runtime_base==0xfffffe0031684000:
            if any(first[key]!=value for key,value in expected.items()):raise InventoryError(('first known slot disagreement',first))
        loop_total=body_words+metadata_words
        # Prefix/load-command/string work is outside the slot loop; reserve a
        # deliberately stated bound, not a claimed executed instruction count.
        estimate=loop_total+20000
        summary=dict(result='PASS_FIXED_KC_CHAINED_FIXUP_INVENTORY',CPU_instructions_executed=0,
            slots=ordinal,chains=chain_ordinal,page_straddling_slots=stats['page_straddling_slots'],formats_by_segment=dict(formats),auth=dict(auths),authenticated_keys=dict(keys),
            cache_levels=dict(levels),authenticated_addr_div=dict(addrdiv),authenticated_diversity=dict(diversities),segments=segment_rows,
            chain_length=dict(min=min(lengths),median=percentile(lengths,50),p90=percentile(lengths,90),p99=percentile(lengths,99),max=max(lengths),histogram=dict(sorted(collections.Counter(lengths).items()))),
            first_known_binding=dict(parsed=first,provided_signed_value='0x3191fe0039da8e98',signing_performed=False),
            static_cost=dict(slot_loop_words=body_words,page_segment_loop_words=metadata_words,loop_total=loop_total,
                estimated_with_prefix_reserve=estimate,prefix_reserve=20000,unauth_slot_words=28,auth_IA_IB_DA_slot_words=51,auth_DB_slot_words=50,
                estimate_scope='target chain loop only plus explicit prefix reserve; no guest execution or later image work'),
            raw_trace_size_estimate=dict(bytes_per_instruction_assumed=[200,500],uncompressed_bytes=[estimate*200,estimate*500],
                note='logging-schema estimate; gzip size and Python object expansion depend on collector'),
            chunk_recommendation=dict(step_budget=100000,max_dense_page_slot_loop_words=max(lengths)*51,
                expected_fixups_per_100k_words=[100000//51,100000//28],
                checkpoint='after a complete page when possible; retain PC/registers for a budget break within a chain',
                logging='stream raw fetch/access/event rows to separate gzip JSONL files; summarize counts per chunk'),
            output_bytes={name:(out/name).stat().st_size for name in('slots.jsonl.gz','chains.jsonl.gz')})
        save(out/'first-slots.json',samples);save(out/'key-samples.json',key_samples);save(out/'summary.json',summary)
        printed={key:summary[key]for key in('result','slots','chains','page_straddling_slots','formats_by_segment','auth','authenticated_keys','static_cost','raw_trace_size_estimate','chunk_recommendation')}
        printed['chain_length']={key:value for key,value in summary['chain_length'].items()if key!='histogram'}
        print(json.dumps(printed,indent=2))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=P/'firmware/build-21G93/kernel/kernelcache.release.ipad16.payload')
    p.add_argument('--sources',type=Path,default=P/'sources/xnu-xnu-10063.141.1')
    p.add_argument('--runtime-base',type=lambda text:int(text,0),default=0xfffffe0031684000)
    p.add_argument('--output',type=Path,default=Q/'xnu-fixup-inventory');a=p.parse_args()
    try:inventory(a)
    except(Exception,)as error:
        save(a.output/'error.json',dict(error=repr(error),CPU_instructions_executed=0));raise

if __name__=='__main__':main()
