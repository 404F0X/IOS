"""Read-only AP A64 receipt rebinding: retained 21G101 -> downloaded 21G93.

No oracle or generated C is executed/changed. A source word is admitted only
through an AP executable section/segment and exact recorded 21G101 bytes. SPTM,
TXM and ANE firmware payloads are outside the explicit source-directory set.
"""
from __future__ import annotations
import argparse
import bisect
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path
import re
import struct

AP_RESEARCH = {'apfs_pageout', 'vm_bootstrap', 'vm_upl_lifetime', 'vm_upl_target',
               'vm_vfs_upl', 'vfs_mount', 'ane_sender', 'avd', 'xnu_bootstrap'}
NAMES = re.compile(r'(?:^|[-_])(source|sources|words|receipt)(?:[-_.]|$)')


def commands(raw, offset):
    if raw[offset:offset+4] != b'\xcf\xfa\xed\xfe':
        raise ValueError(('not Mach-O64', hex(offset)))
    count, size = struct.unpack_from('<II', raw, offset+16)
    pos, end = offset+32, offset+32+size
    if end > len(raw):
        raise ValueError('load commands exceed KC')
    for _ in range(count):
        cmd, length = struct.unpack_from('<II', raw, pos)
        if length < 8 or pos+length > end:
            raise ValueError('bad command bounds')
        yield cmd, pos, length
        pos += length
    if pos != end:
        raise ValueError('load-command count mismatch')


class KC:
    def __init__(self, path):
        self.path, self.raw = str(path), path.read_bytes()
        members = []
        for cmd, pos, length in commands(self.raw, 0):
            if cmd == 0x80000035:
                va, off, name = struct.unpack_from('<QQI', self.raw, pos+8)
                if not 32 <= name < length:
                    raise ValueError('invalid member name')
                text = self.raw[pos+name:pos+length].split(b'\0')[0].decode()
                members.append((text, off, va))
        self.members, self.sections, self.exec_segments = {}, [], []
        for name, off, va in members:
            item = dict(name=name, header=off, va=va, functions=[], code=[])
            text, function_data = None, None
            for cmd, pos, length in commands(self.raw, off):
                if cmd == 0x19:
                    segname, addr, size, file, filesize = struct.unpack_from('<16sQQQQ', self.raw, pos+8)
                    segname = segname.rstrip(b'\0').decode()
                    initprot, nsect = struct.unpack_from('<II', self.raw, pos+60)
                    if initprot & 4 and filesize:
                        if file+filesize > len(self.raw):raise ValueError('executable segment exceeds KC')
                        self.exec_segments.append(dict(member=name,segment=segname,section='<executable-segment-padding>',
                            start=addr,end=addr+filesize,file=file,bytes=filesize,padding=True))
                    if segname == '__TEXT':
                        text = addr
                    if 72+nsect*80 > length:
                        raise ValueError('section table exceeds segment command')
                    for j in range(nsect):
                        sec = struct.unpack_from('<16s16sQQIIIIIIII', self.raw, pos+72+j*80)
                        sectname, section_segment = (x.rstrip(b'\0').decode() for x in sec[:2])
                        start, size, file, flags = sec[2], sec[3], sec[4], sec[8]
                        if not size or not (initprot & 4 or flags & 0x80000400):
                            continue
                        if file+size > len(self.raw) or start % 4 or size % 4:
                            raise ValueError(('invalid A64 instruction section', name, sectname))
                        row = dict(member=name, segment=section_segment, section=sectname,
                                   start=start, end=start+size, file=file, bytes=size)
                        self.sections.append(row); item['code'].append(row)
                elif cmd == 0x26:
                    function_data = struct.unpack_from('<II', self.raw, pos+8)
            if function_data and text is not None:
                at, size = function_data
                current, delta, shift = text, 0, 0
                for byte in self.raw[at:at+size]:
                    delta |= (byte & 127) << shift
                    if byte & 128:
                        shift += 7
                        continue
                    if delta == 0:
                        break
                    current += delta; item['functions'].append(current)
                    delta = shift = 0
            self.members[name] = item
        self.sections.sort(key=lambda x:x['start'])
        self.starts = [row['start'] for row in self.sections]
        self.exec_segments.sort(key=lambda x:x['start'])
        self.segment_starts = [row['start'] for row in self.exec_segments]
        for left, right in zip(self.sections, self.sections[1:]):
            if left['end'] > right['start']:
                raise ValueError(('overlapping executable member sections', left, right))

    def section(self, pc):
        index = bisect.bisect_right(self.starts, pc)-1
        row = self.sections[index] if index >= 0 else None
        if row and pc+4 <= row['end']:return row
        index = bisect.bisect_right(self.segment_starts, pc)-1
        row = self.exec_segments[index] if index >= 0 else None
        return row if row and pc+4 <= row['end'] else None

    def word(self, pc):
        sec = self.section(pc)
        if not sec:
            return None, None
        offset = sec['file']+pc-sec['start']
        return self.raw[offset:offset+4], sec

    def function(self, pc, member):
        starts = self.members[member]['functions']
        index = bisect.bisect_right(starts, pc)-1
        if index < 0:
            return None
        start = starts[index]
        sec = self.section(start)
        if not sec or sec['member'] != member:
            return None
        end = starts[index+1] if index+1 < len(starts) else sec['end']
        end = min(end,sec['end'])
        return dict(entry=hex(start),end=hex(end),source='member LC_FUNCTION_STARTS') if pc < end else None


def word_groups(value, pointer='$', label=None):
    if isinstance(value, dict):
        label = value.get('name') or value.get('entry') or label
        for key, child in value.items():
            if (key == 'words' or key.endswith('_words')) and isinstance(child, list):
                words = []
                for row in child:
                    if not isinstance(row, list) or len(row) < 2:
                        continue
                    try:
                        pc = int(row[0], 0) if isinstance(row[0], str) else row[0]
                        data = bytes.fromhex(row[1]) if isinstance(row[1], str) else None
                        if isinstance(pc,int) and data is not None and len(data) == 4 and pc % 4 == 0:
                            words.append((pc,data,row[2:]))
                    except (ValueError,TypeError):
                        pass
                if words:
                    yield dict(pointer=pointer+'.'+key, label=label, words=words)
            else:
                yield from word_groups(child, pointer+'.'+key, label)
    elif isinstance(value, list):
        for j, child in enumerate(value):
            yield from word_groups(child, pointer+f'[{j}]', label)


def candidates(repo, artifacts, generated):
    # Explicit AP source allowlist, not a high-VA heuristic. Independent
    # monitor / ANE-firmware inputs are never opened as AP receipts.
    roots = [repo/'research'/name for name in sorted(AP_RESEARCH)]
    roots += [artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77']
    roots += [path for path in (artifacts/'runs').iterdir() if path.is_dir()
              and path.name.startswith(('vfs-', 'vm-', 'apfs-'))]
    roots += [path for path in generated.iterdir() if path.is_dir()
              and path.name.startswith(('ane-', 'avd-', 'apfs-'))]
    files = set()
    for root in roots:
        if root.is_dir():
            files.update(path.resolve() for path in root.rglob('*.json') if NAMES.search(path.name)
                         and path.stat().st_size <= 16*1024**2)
    return sorted(files), roots


def whole_code_comparison(old, new):
    result = defaultdict(Counter)
    for sec in old.sections:
        stats = result[sec['member']]
        stats['old_executable_words'] += sec['bytes']//4
        other = new.section(sec['start'])
        data = old.raw[sec['file']:sec['file']+sec['bytes']]
        if other and other['member'] == sec['member'] and sec['end'] <= other['end']:
            offset = other['file']+sec['start']-other['start']
            newer = new.raw[offset:offset+len(data)]
            if data == newer:
                stats['same_pc_same_word'] += len(data)//4
            else:
                same = sum(data[j:j+4] == newer[j:j+4] for j in range(0,len(data),4))
                stats['same_pc_same_word'] += same
                stats['same_pc_different_word'] += len(data)//4-same
        else:
            for j in range(0,len(data),4):
                word, other = new.word(sec['start']+j)
                key = 'not_in_corresponding_member' if not other or other['member'] != sec['member'] else (
                    'same_pc_same_word' if word == data[j:j+4] else 'same_pc_different_word')
                stats[key] += 1
    return dict(result)


def source_references(repo, entries):
    result = defaultdict(list)
    wanted = {int(pc,16) for pc in entries}
    for name in AP_RESEARCH:
        for path in (repo/'research'/name).rglob('*'):
            if path.suffix not in ('.py','.c','.md'):
                continue
            for number, line in enumerate(path.read_text(encoding='utf-8',errors='replace').splitlines(),1):
                for token in re.findall(r'(?i)(?:0x)?(?:fffffe00[0-9a-f]{8}|[78ab][0-9a-f]{6})', line):
                    try:
                        address = int(token.removeprefix('0x'),16)
                        if address < 0x10000000:
                            address += 0xfffffe0000000000
                        if address in wanted:
                            row = dict(path=str(path),line=number,text=line.strip()[:350])
                            if row not in result[hex(address)]:result[hex(address)].append(row)
                    except ValueError:
                        pass
    return result


def run(repo, artifacts, generated, out):
    out.mkdir(parents=True,exist_ok=True)
    old = KC(artifacts/'vm-vfs-upl/evidence/target/kernelcache.macho')
    new = KC(artifacts/'firmware/build-21G93/kernel/kernelcache.release.ipad16.payload')
    whole = whole_code_comparison(old,new)
    files, roots = candidates(repo,artifacts,generated)
    sources, skipped, coverage = [], [], defaultdict(dict)
    for path in files:
        try:
            data = json.loads(path.read_text(encoding='utf-8-sig'))
        except (UnicodeError,json.JSONDecodeError) as error:
            skipped.append(dict(path=str(path),reason=str(error)));continue
        groups = list(word_groups(data))
        if not groups:
            skipped.append(dict(path=str(path),reason='no explicit four-byte words arrays'));continue
        by_pc = defaultdict(list)
        for group in groups:
            for pc, word, assembly in group['words']:
                ref = dict(json_pointer=group['pointer'],function=group['label'],recorded=word.hex(),assembly=assembly)
                if ref not in by_pc[pc]:by_pc[pc].append(ref)
        source_id = len(sources);stats = Counter(); members = defaultdict(Counter);padding = 0
        for pc, refs in by_pc.items():
            before, sec = old.word(pc)
            if sec and sec.get('padding'):padding += 1
            if sec is None:
                status = 'outside_AP_executable_image'
            elif any(bytes.fromhex(ref['recorded']) != before for ref in refs):
                status = 'baseline_receipt_word_mismatch'
            else:
                after, other = new.word(pc)
                status = 'not_in_corresponding_member' if other is None or other['member'] != sec['member'] else (
                    'same_pc_same_word' if before == after else 'same_pc_different_word')
                coverage[pc][source_id] = refs
            stats[status] += 1
            if sec:members[sec['member']][status] += 1
        sources.append(dict(id=source_id,path=str(path),explicit_word_rows=sum(len(g['words'])for g in groups),
                            unique_pcs=len(by_pc),counts=dict(stats),members=dict(members),
                            executable_padding_pcs=padding,
                            groups=[dict(json_pointer=g['pointer'],label=g['label'],words=len(g['words']))for g in groups]))
    member_coverage = defaultdict(Counter); affected = []; functions = defaultdict(lambda:dict(pcs=set(),sources=set()))
    for pc, origins in sorted(coverage.items()):
        before, sec = old.word(pc);after, other = new.word(pc)
        status = 'not_in_corresponding_member' if other is None or other['member'] != sec['member'] else (
            'same_pc_same_word' if before == after else 'same_pc_different_word')
        member_coverage[sec['member']][status] += 1
        if status != 'same_pc_same_word':
            function = old.function(pc,sec['member'])
            refs = [dict(source_id=sid,rows=rows)for sid,rows in sorted(origins.items())]
            row = dict(pc=hex(pc),member=sec['member'],status=status,old_word_bytes=before.hex(),
                       old_a64_word=hex(int.from_bytes(before,'little')),new_word_bytes=after.hex()if after else None,
                       new_a64_word=hex(int.from_bytes(after,'little'))if after else None,
                       new_member=other['member']if other else None,old_function=function,
                       new_function=new.function(pc,other['member'])if other else None,implementations=refs)
            affected.append(row)
            key = (sec['member'],function['entry']if function else hex(pc))
            functions[key]['pcs'].add(pc);functions[key]['sources'].update(origins)
    entries = sorted({entry for member,entry in functions})
    references = source_references(repo,entries)
    function_rows = [dict(member=member,old_entry=entry,affected_pcs=len(value['pcs']),
                         first_affected_pc=hex(min(value['pcs'])),last_affected_pc=hex(max(value['pcs'])),
                         source_ids=sorted(value['sources']),source_entry_references=references.get(entry,[]))
                     for (member,entry),value in functions.items()]
    for name,value in (('whole-executable-members.json',whole),('sources.json',sources),
                       ('affected-functions.json',function_rows),('excluded-source-files.json',skipped)):
        (out/name).write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8')
    with gzip.open(out/'affected-words.jsonl.gz','wt',encoding='utf-8')as stream:
        for row in affected:stream.write(json.dumps(row,separators=(',',':'))+'\n')
    counts = Counter()
    for stats in member_coverage.values():counts.update(stats)
    whole_totals = Counter()
    for stats in whole.values():whole_totals.update(stats)
    report = dict(result='PASS',scope='static-AP-target-words-only',old_kernel=old.path,new_kernel=new.path,
                  source_roots=[str(p)for p in roots],source_files=len(sources),
                  deduplicated_implemented_pcs=len(coverage),implemented_counts=dict(counts),
                  deduplicated_executable_padding_pcs=sum(bool(old.section(pc).get('padding'))for pc in coverage),
                  by_member=dict(member_coverage),affected_functions=len(function_rows),
                  whole_executable_totals=dict(whole_totals),whole_executable_members=len(whole),
                  affected_sources=[dict(id=row['id'],path=row['path'],counts=row['counts'])for row in sources
                      if row['counts'].get('same_pc_different_word',0)or row['counts'].get('not_in_corresponding_member',0)],
                  rejected_baseline_words=sum(row['counts'].get('baseline_receipt_word_mismatch',0)for row in sources),
                  outputs=dict(affected_words='affected-words.jsonl.gz',functions='affected-functions.json',sources='sources.json',
                               whole_executable_members='whole-executable-members.json'),
                  oracle_executions=0,implementation_changes=0)
    (out/'summary.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    lines=['# 21G93 AP machine-word rebinding','',
           'Read-only exact-PC comparison; no oracle or C implementation was executed or changed.','',
           f"Implemented receipt union: {len(coverage)} PCs; counts: {dict(counts)}.",
           f"Affected functions: {len(function_rows)}. Explicit source files: {len(sources)}.",'',
           f"All {len(whole)} old AP members with executable sections: {dict(whole_totals)}.",'',
           '| Fileset member | Same PC/word | Same PC, changed word | Not in matching member |',
           '|---|---:|---:|---:|']
    for member,stats in sorted(member_coverage.items()):
        lines.append(f"| {member} | {stats['same_pc_same_word']} | {stats['same_pc_different_word']} | {stats['not_in_corresponding_member']} |")
    lines += ['', 'sources.json gives every receipt path, JSON word groups, map-level counts and member coverage.',
              'affected-words.jsonl.gz gives every affected PC, all four original/new bytes, little-endian A64 encoding, member/function and implementation references.',
              'affected-functions.json uses actual per-member LC_FUNCTION_STARTS and source entry references; it does not infer a replacement function.',
              'Whole executable-section comparisons are broader than implemented coverage and are in whole-executable-members.json.',
              'Only explicit words arrays are counted. Source/discovery JSON coverage can exceed compiled map coverage; source paths distinguish them.',
              'Executable-segment alignment padding in old receipts is byte-bound too; executable_padding_pcs separates it from instruction-section coverage.',
              'Standalone monitor/ANE firmware directories are excluded by explicit AP source roots. A high virtual address alone never admits a word.',
              'Baseline receipt mismatches are excluded from the implemented-PC union and counted separately. Same-word equality binds instruction bytes, not changed data/fixups or a runtime result.', '']
    (out/'summary.md').write_text('\n'.join(lines),encoding='utf-8')
    print(json.dumps({key:report[key]for key in('result','source_files','deduplicated_implemented_pcs','implemented_counts',
                                              'affected_functions','rejected_baseline_words','affected_sources')},indent=2))


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo',type=Path,required=True)
    parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--generated-root',type=Path,required=True)
    parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args()
    run(args.repo.resolve(),args.artifact_root.resolve(),args.generated_root.resolve(),args.out.resolve())
