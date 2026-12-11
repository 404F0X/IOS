"""Only new permission/subpage access cases; reuse the accepted table fixture."""
import argparse
from collections import Counter
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

from community import OriginalSource, PhysicalInputs, TranslationSession
from community_access import AccessSession, EVIDENCE, LINUX_PIN


def save(path, value):
    path.write_text(json.dumps(value, indent=2)+'\n')


def check_snapshot_retention(source_root, fixture, output, *, expect_aliasing=False):
    """One new regression: retain live pending objects across both resumes."""
    directory = output/'snapshot-retention'/('before-fix' if expect_aliasing else 'after-fix')
    directory.mkdir(parents=True,exist_ok=True)
    if (directory/'checks.json').exists():
        raise ValueError('this retention result already exists; inspect its saved output')
    save(directory/'experiment.json',dict(
        hypothesis='retained pending reports and snapshots remain byte-identical while the live session and a restored branch resume independently',
        expected='first 4096 approved bytes stay fixed in the retained objects; both branches approve the same 24576 bytes in the same leaf order',
        reject='shared nested ranges, leaves, events, reports or restored state mutate a retained checkpoint',
        old_12_access_calls_executed=0,old_11_cases_executed=0,
        phase='reproduce original aliasing' if expect_aliasing else 'new corrected retention regression'))
    source=OriginalSource(source_root)
    fixture_saved=json.loads(fixture.read_text())
    translation=TranslationSession(source,fixture_saved['binding'],input_kind='software_abi')
    translation.inputs=PhysicalInputs.restore(translation.binding,fixture_saved['inputs'])
    translation.inputs.events=[]
    access=AccessSession(translation)
    first=int(fixture_saved['request']['iova'],16)
    missing=0x90000c000+29
    removed=access.inputs.memory.pop(missing)
    original_origin=access.inputs.origins.pop(missing)
    save(directory/'input.json',dict(session=access.snapshot(),
        invocation=dict(iova=hex(first),length=0x6000,kind='r',origin='new retained-snapshot software function ABI'),
        explicit_resume_input=dict(physical_address=hex(missing),data=bytes([removed]).hex(),origin=original_origin+'; explicit retention-case byte')))
    pending=access.access(first,0x6000,'r',origin='new retained-snapshot software function ABI')
    assert pending['status']=='pending' and pending['checked_length']==0x1000
    assert sum(r['length'] for r in pending['checked_ranges'])==0x1000
    checkpoint=access.snapshot()
    encode=lambda value:json.dumps(value,sort_keys=True,separators=(',',':')).encode()
    pending_before,checkpoint_before=encode(pending),encode(checkpoint)
    save(directory/'pending-before.json',pending)
    save(directory/'checkpoint-before.json',checkpoint)
    def complete(branch):
        before=len(branch.inputs.events)
        branch.inputs.supply_physical(missing,bytes([removed]),
            origin=original_origin+'; explicit retention-case byte')
        result=branch.resume()
        page_reads=[e['physical_address'] for e in branch.inputs.events[before:]
            if e.get('operation')=='physical_read']
        assert result['status']=='complete' and result['checked_length']==0x6000
        assert page_reads==['0x90000c000'],page_reads
        return result
    live_result=complete(access)
    pending_unchanged_after_live=encode(pending)==pending_before
    checkpoint_unchanged_after_live=encode(checkpoint)==checkpoint_before
    save(directory/'live-result.json',live_result)
    save(directory/'pending-after-live-resume.json',pending)
    save(directory/'checkpoint-after-live-resume.json',checkpoint)
    restored=AccessSession.restore(source,checkpoint)  # original retained object, not a JSON repair
    restored_result=complete(restored)
    save(directory/'restored-result.json',restored_result)
    save(directory/'checkpoint-after-restored-resume.json',checkpoint)
    unchanged=(pending_unchanged_after_live and checkpoint_unchanged_after_live and
        encode(pending)==pending_before and encode(checkpoint)==checkpoint_before)
    branch_results_equal=encode(live_result)==encode(restored_result)
    valid_lengths=all(sum(r['length'] for r in result['checked_ranges'])==0x6000
        for result in (live_result,restored_result))
    expected_leaf_order=['0x90000bff8','0x90000c000','0x90000c008']
    leaf_order_equal=all([r['descriptor_physical_address'] for r in result['pte_sources']]==expected_leaf_order
        for result in (live_result,restored_result))
    if expect_aliasing:
        assert not unchanged and not branch_results_equal and not valid_lengths
    else:
        assert unchanged and branch_results_equal and valid_lengths and leaf_order_equal
    report=dict(status='REPRODUCED_ALIASING' if expect_aliasing else 'PASS',
        new_regressions=1,access_calls=1,resume_calls=2,
        retained_pending_unchanged=pending_unchanged_after_live,
        retained_checkpoint_unchanged=checkpoint_unchanged_after_live,
        retained_objects_byte_identical_through_both_resumes=unchanged,
        branch_results_equal=branch_results_equal,range_lengths_match_checked_length=valid_lengths,
        exact_leaf_order=leaf_order_equal,
        live_range_bytes=sum(r['length'] for r in live_result['checked_ranges']),
        restored_range_bytes=sum(r['length'] for r in restored_result['checked_ranges']),
        old_12_access_calls_executed=0,old_11_cases_executed=0,native_Bus_writes=0)
    save(directory/'checks.json',report)
    print(json.dumps(report))


def check(source_root, fixture, output):
    output.mkdir(parents=True, exist_ok=True)
    if (output/'checks.json').exists():
        raise ValueError('results already exist; inspect the saved new cases instead of replaying them')
    save(output/'experiment.json', dict(
        hypothesis='unchanged T8110 walker leaf values can enforce source-defined read/write prohibitions and full-page subpage pair, in request order',
        expected='known denied bit stops before later table lookup; partial subpage windows stay pending; cached leaf remains the one actually used; missing input restores without replaying approved pages',
        reject='borrow T8020/AGX meanings, interpret UNCACHABLE as SP_DIS, guess partial bounds, issue DMA, or inject native Bus values',
        old_checks_executed=0))
    linux = output/'io-pgtable-dart.c'
    driver = output/'apple-dart.c'
    text = linux.read_text()
    assert '#define APPLE_DART2_PTE_PROT_NO_READ\tBIT(3)' in text
    assert '#define APPLE_DART2_PTE_PROT_NO_WRITE\tBIT(2)' in text
    assert '.fmt = APPLE_DART2,' in driver.read_text()
    source = OriginalSource(source_root)
    original = json.loads(fixture.read_text())
    first = int(original['request']['iova'], 16)
    second = (first & -0x4000)+0x4000
    first_slot = 0x900008000+2047*8
    second_slot = 0x90000c000
    # Independent raw-mask C, tied to the primary Linux DART2 definitions.
    # No upstream Register/PTE class participates in this reference.
    cfile = output/'access_reference.c'
    cfile.write_text('''#include <stdint.h>
int classify(uint64_t p, int write) {
    if (p & (write ? UINT64_C(4) : UINT64_C(8))) return 1;
    if ((p >> 52) != 0 || ((p >> 40) & 4095) != 4095) return 2;
    return 0;
}
''')
    subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC', str(cfile), '-o', str(output/'access_reference.so')], check=True)
    reference = ctypes.CDLL(str((output/'access_reference.so').resolve())).classify
    reference.argtypes, reference.restype = [ctypes.c_uint64, ctypes.c_int], ctypes.c_int
    save(output/'source.json', dict(m1n1=source.receipt, linux_commit=LINUX_PIN,
        evidence=EVIDENCE, files={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (linux,driver,cfile)},
        accepted_fixture=str(fixture), no_partial_subpage_rule_found=True))
    calls = Counter()
    original_file = str((Path(source_root)/'proxyclient/m1n1/hw/dart8110.py').resolve())
    def profile(frame, event, arg):
        if event == 'call' and frame.f_code.co_filename == original_file:
            calls[frame.f_code.co_qualname] += 1
    def fresh():
        session = TranslationSession(source, original['binding'], input_kind='software_abi')
        session.inputs = PhysicalInputs.restore(session.binding, original['inputs'])
        session.inputs.events = []
        return AccessSession(session)
    def word(access, address):
        return int.from_bytes(bytes(access.inputs.memory[address+n] for n in range(8)), 'little')
    def replace(access, address, **fields):
        pte = source.hw.PTE(word(access,address))
        for key, value in fields.items():
            setattr(pte,key,value)
        access.inputs.supply_physical(address, int(pte).to_bytes(8,'little'), replace=True,
            origin='new explicitly supplied software access-case leaf '+repr(fields))
    rows = []
    def run(name, access, address=first, length=16, kind='r'):
        save(output/(name+'-input.json'), dict(session=access.snapshot(),
            invocation=dict(iova=hex(address),length=length,kind=kind,origin='new software permission ABI '+name)))
        result = access.access(address,length,kind,origin='new software permission ABI '+name)
        save(output/(name+'-result.json'), result)
        rows.append(dict(name=name, result=result))
        for leaf in result['pte_sources']:
            verdict = reference(int(leaf['raw_pte'],16), kind=='w')
            if result['status']=='complete':
                assert verdict == 0
            if result['status']=='denied' and leaf is result['pte_sources'][-1]:
                assert verdict == 1
            if result.get('kind')=='unknown_t8110_partial_subpage_semantics' and leaf is result['pte_sources'][-1]:
                assert verdict == 2
        return result
    previous = sys.getprofile()
    sys.setprofile(profile)
    try:
        # Distinct access kinds consume the same exact original cached leaf.
        access = fresh(); replace(access,first_slot,RDPROT=1)
        assert run('read-prohibited',access)['reason']=='read_protected'
        assert run('write-allowed-on-read-protected-leaf',access,kind='w')['status']=='complete'
        access = fresh(); replace(access,first_slot,WRPROT=1)
        assert run('write-prohibited',access,kind='w')['reason']=='write_protected'
        assert run('read-allowed-on-write-protected-leaf',access)['status']=='complete'

        access = fresh(); replace(access,second_slot,WRPROT=1)
        result = run('cross-page-first-denial',access,length=0x6000,kind='w')
        assert result['checked_length']==0x1000 and result['first_denied_iova']==hex(second)
        assert len(result['pte_sources'])==2
        assert [int(x['descriptor_physical_address'],16) for x in result['pte_sources']]==[first_slot,second_slot]

        access = fresh(); replace(access,first_slot,RDPROT=1)
        # Omit future table input altogether: a prior denial must win.
        for address in range(0x90000c000,0x900010000):
            del access.inputs.memory[address]; del access.inputs.origins[address]
        result = run('first-denial-before-missing-later-page',access,length=0x6000)
        assert result['status']=='denied' and len(result['pte_sources'])==1
        assert not any(e.get('physical_address')=='0x90000c000' for e in access.inputs.events)

        access = fresh(); replace(access,first_slot,SP_START=1,SP_END=0xffe,UNCACHABLE=1)
        result = run('partial-window-unknown-even-uncacheable',access)
        assert result['kind']=='unknown_t8110_partial_subpage_semantics' and result['checked_length']==0
        save(output/'partial-window-pending-checkpoint.json',access.snapshot())
        access = fresh(); replace(access,first_slot,SP_START=1,SP_END=0xffe,WRPROT=1)
        assert run('known-denial-with-partial-window',access,kind='w')['reason']=='write_protected'

        access = fresh()
        # Only the new API's permissions are under test; this is the already
        # accepted hierarchy and address list, not a rerun of its old tests.
        result = run('cross-page-full-window-access',access,length=0x6000,kind='w')
        assert result['status']=='complete' and result['checked_ranges']==original['result']['physical_ranges']
        replace(access,first_slot,WRPROT=1)
        result = run('cached-leaf-stays-authoritative',access,kind='w')
        leaf = result['pte_sources'][0]
        assert result['status']=='complete' and leaf['original_get_pt_cache_hit']
        assert not leaf['physical_input_matches_used_leaf'] and not leaf['write_protected']

        access = fresh(); replace(access,second_slot,WRPROT=1)
        missing = second_slot+29
        removed, origin = access.inputs.memory.pop(missing), access.inputs.origins.pop(missing)
        result = run('cross-page-missing-table-byte',access,length=0x6000,kind='w')
        assert result['status']=='pending' and result['checked_length']==0x1000
        assert result['dependency']['kind']=='physical_bytes'
        assert result['dependency']['first_missing_physical_address']==hex(missing)
        save(output/'missing-byte-pending-checkpoint.json',access.snapshot())
        access = AccessSession.restore(source,json.loads(json.dumps(access.snapshot())))
        event_start = len(access.inputs.events)
        access.inputs.supply_physical(missing,bytes([removed]),origin=origin+'; explicit missing-byte producer input')
        save(output/'missing-byte-resume-input.json',access.snapshot())
        result = access.resume()
        save(output/'missing-byte-resume-result.json',result)
        assert result['status']=='denied' and result['first_denied_iova']==hex(second)
        assert result['checked_length']==0x1000 and len(result['pte_sources'])==2
        assert not any(e.get('operation')=='physical_read' and e.get('physical_address')!='0x90000c000'
                       for e in access.inputs.events[event_start:])
        save(output/'missing-byte-resumed-checkpoint.json',access.snapshot())
        rows.append(dict(name='missing-byte-resume-without-approved-page-replay',result=result))
    finally:
        sys.setprofile(previous)
    save(output/'cases.json',rows)
    report = dict(status='PASS',new_access_calls=len(rows),original_calls=dict(calls),
        old_11_cases_executed=0,native_Bus_writes=0,upstream_source_changes=0,
        partial_subpage_semantics='pending unless canonical 0/fff full-page pair',
        cached_leaf_provenance=True,first_denial_ordering=True,pending_restore=True,
        independent_raw_mask_C=True)
    save(output/'checks.json',report)
    print(json.dumps(report))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root',type=Path,required=True)
    parser.add_argument('--fixture',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--snapshot-retention-only',action='store_true')
    parser.add_argument('--expect-aliasing',action='store_true')
    args=vars(parser.parse_args())
    retention=args.pop('snapshot_retention_only')
    expect_aliasing=args.pop('expect_aliasing')
    if retention:
        check_snapshot_retention(**args,expect_aliasing=expect_aliasing)
    else:
        if expect_aliasing:
            parser.error('--expect-aliasing requires --snapshot-retention-only')
        check(**args)
