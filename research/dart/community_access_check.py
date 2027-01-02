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


def check_segment_bridge(source_root, fixture, output, *, ane_segments):
    """Only new OutputHost64 -> checked access -> ANE consumer inputs."""
    output.mkdir(parents=True,exist_ok=True)
    if (output/'checks.json').exists():
        raise ValueError('segment bridge results already exist; inspect the saved output')
    save(output/'experiment.json',dict(
        hypothesis='exact OutputHost64 descriptor bytes can reach the existing ANE consumer only after the whole r/w access passes',
        expected='allow preserves high IOVA; denied/pending/unknown preserve their prefix and never decode for delivery; restored missing-byte input resumes the remaining pages only',
        reject='substitute physical addresses, narrow IOVA, lose descriptor provenance, deliver a prefix, or replay an approved page',
        old_permission_calls_executed=0,old_retention_cases_executed=0,old_translation_cases_executed=0))
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
    from community_ane_check import format_segment
    from community_ane import TargetSegment, CommunityANE, NeedInput as ANENeedInput
    from community import NeedInput
    source=OriginalSource(source_root)
    fixture_saved=json.loads(fixture.read_text())
    address=int(fixture_saved['request']['iova'],16)
    length=fixture_saved['request']['length']
    existing=json.loads(ane_segments.read_text())
    matching=next((r for r in existing['new_cases']
        if struct.unpack('<QQ',bytes.fromhex(r['segment_bytes']))==(address,length)),None)
    formatter_calls=0
    origin='explicit software OutputHost64 segment matching accepted DART fixture; no native DMA mapping'
    if matching is None:
        discovery_path=Path(existing['target_discovery'])
        discovery=json.loads(discovery_path.read_text())
        function=next(f for f in discovery['functions'] if int(f['entry'],16)==0xfffffe0008656dc0)
        save(output/'formatter-input.json',dict(address=hex(address),length=length,bits=64,
            origin=origin,target_discovery=str(discovery_path),source_words=function['words']))
        descriptor,trace=format_segment(discovery,address=address,length=length,bits=64,
            label='new access-checked high-IOVA OutputHost64 ABI')
        save(output/'formatter-target.json',trace)
        formatter_calls=1
    else:
        descriptor=bytes.fromhex(matching['segment_bytes'])
        save(output/'formatter-cached-source.json',dict(source=str(ane_segments),record=matching))
    assert descriptor==struct.pack('<QQ',address,length) and address>0xffffffff
    save(output/'segment-source.json',dict(descriptor=descriptor.hex(),iova=hex(address),length=length,
        origin=origin,input_kind='software_abi',source_formatter='OutputHost64@fffffe0008656dc0',
        accepted_dart_fixture=str(fixture),existing_ane_segment_receipt=str(ane_segments),
        new_formatter_invocations=formatter_calls))
    calls=Counter()
    dart_file=str((Path(source_root)/'proxyclient/m1n1/hw/dart8110.py').resolve())
    def profile(frame,event,arg):
        if event=='call' and (frame.f_code.co_filename==dart_file or
                frame.f_code is TargetSegment.decode.__code__):
            calls[frame.f_code.co_qualname]+=1
    def fresh():
        translation=TranslationSession(source,fixture_saved['binding'],input_kind='software_abi')
        translation.inputs=PhysicalInputs.restore(translation.binding,fixture_saved['inputs'])
        translation.inputs.events=[]
        return AccessSession(translation)
    def replace(access,slot,**fields):
        raw=bytes(access.inputs.memory[slot+n] for n in range(8))
        pte=source.hw.PTE(int.from_bytes(raw,'little'))
        for key,value in fields.items():
            setattr(pte,key,value)
        access.inputs.supply_physical(slot,int(pte).to_bytes(8,'little'),replace=True,
            origin='explicit new segment-access software leaf '+repr(fields))
    handoff=dict(handle=7,tile=0)
    def run(name,access,kind):
        save(output/(name+'-input.json'),dict(session=access.snapshot(),
            invocation=dict(method='access_segment64',descriptor=descriptor.hex(),kind=kind,origin=origin),
            handoff=handoff))
        result=access.access_segment64(descriptor,kind,origin=origin)
        save(output/(name+'-access-result.json'),result)
        assert result['request']['segment64']==descriptor.hex()
        assert result['request']['origin']==origin
        return result
    def deliver(name,access):
        segment=access.to_ane_segment(**handoff)
        consumed=segment.decode()  # existing actual ANE segment consumer
        assert segment.descriptor==descriptor and segment.bits==64 and segment.origin==origin
        assert consumed==(address,length)
        assert consumed[0] != int(access.result['checked_ranges'][0]['physical_address'],16)
        receipt=dict(descriptor=segment.descriptor.hex(),bits=segment.bits,origin=segment.origin,
            handle=segment.handle,tile=segment.tile,decoded_iova=hex(consumed[0]),decoded_length=consumed[1])
        save(output/(name+'-delivery.json'),receipt)
        return segment
    def blocked(name,access):
        before=calls['TargetSegment.decode']
        try:
            access.to_ane_segment(**handoff)
        except NeedInput as need:
            save(output/(name+'-delivery-blocked.json'),need.state)
            assert need.state['kind']=='ane_segment_access_not_allowed'
            assert need.state['access_state']==(access.pending or access.result)
        else:
            raise AssertionError('incomplete access reached ANE segment delivery')
        assert calls['TargetSegment.decode']==before
    previous=sys.getprofile()
    sys.setprofile(profile)
    try:
        access=fresh()
        allowed=run('allowed-write',access,'w')
        assert allowed['status']=='complete' and allowed['checked_length']==length
        save(output/'allowed-checkpoint.json',access.snapshot())
        segment=deliver('allowed-write',access)
        restored=AccessSession.restore(source,json.loads(json.dumps(access.snapshot())))
        deliver('allowed-restored',restored)
        # Existing eiln/ane accepts only u32 IOVAs. Execute its real Python
        # validation on this new checked segment, retaining its strict width
        # boundary instead of substituting a translated PA or truncating it.
        consumer=CommunityANE(ane_segments.parent/'build/community-original.so')
        fields=dict(tsk_size=1,td_size=128,td_count=1,page_shift=14,
            task_origin='new explicit software ANE submit ABI for checked high-IOVA boundary',
            target_context=dict(scope='checked segment only; native program state absent'))
        save(output/'high-iova-consumer-input.json',dict(fields=fields,
            descriptor=segment.descriptor.hex(),origin=segment.origin,handle=segment.handle,tile=segment.tile))
        try:
            consumer.prepare([segment],**fields)
        except ANENeedInput as need:
            width_stop=need.detail
            save(output/'high-iova-consumer-stop.json',width_stop)
            assert width_stop['kind']=='community_32bit_IOVA_window' and int(width_stop['address'],16)==address
        else:
            raise AssertionError('existing u32 consumer narrowed the checked high IOVA')

        access=fresh();replace(access,0x90000c000,WRPROT=1)
        denied=run('denied-second-page',access,'w')
        assert denied['status']=='denied' and denied['checked_length']==0x1000
        assert denied['first_denied_iova']==hex((address & -0x4000)+0x4000)
        blocked('denied-second-page',access)

        access=fresh()
        missing=0x90000c000+29
        byte,byte_origin=access.inputs.memory.pop(missing),access.inputs.origins.pop(missing)
        pending=run('missing-second-table-byte',access,'r')
        assert pending['status']=='pending' and pending['checked_length']==0x1000
        blocked('missing-second-table-byte',access)
        checkpoint=access.snapshot()
        save(output/'missing-byte-checkpoint.json',checkpoint)
        access=AccessSession.restore(source,json.loads(json.dumps(checkpoint)))
        assert access.request['segment64']==descriptor.hex() and access.request['origin']==origin
        access.inputs.supply_physical(missing,bytes([byte]),origin=byte_origin+'; explicit segment-bridge byte producer')
        save(output/'missing-byte-resume-input.json',access.snapshot())
        before=len(access.inputs.events)
        completed=access.resume()
        save(output/'missing-byte-resume-result.json',completed)
        assert completed['status']=='complete' and completed['checked_length']==length
        page_reads=[e['physical_address'] for e in access.inputs.events[before:] if e.get('operation')=='physical_read']
        assert page_reads==['0x90000c000'],page_reads
        assert [p['descriptor_physical_address'] for p in completed['pte_sources']]==[
            '0x90000bff8','0x90000c000','0x90000c008']
        deliver('missing-byte-restored',access)
        save(output/'missing-byte-complete-checkpoint.json',access.snapshot())
        assert checkpoint['cursor']==hex((address & -0x4000)+0x4000)
        assert checkpoint['request']['segment64']==descriptor.hex()

        access=fresh();replace(access,0x900008000+2047*8,SP_START=1)
        unknown=run('unknown-subpage',access,'r')
        assert unknown['kind']=='unknown_t8110_partial_subpage_semantics'
        blocked('unknown-subpage',access)
    finally:
        sys.setprofile(previous)
    report=dict(status='PASS',new_segment_access_calls=4,new_access_resumes=1,
        new_target_formatter_invocations=formatter_calls,new_target_formatter_instructions=7*formatter_calls,
        original_calls=dict(calls),allowed_handoffs=3,blocked_handoffs=3,
        original_descriptor_and_origin_preserved=True,high_iova_preserved=hex(address),
        consumer_width_stop=width_stop,approved_page_replays_on_restore=0,
        old_permission_calls_executed=0,old_retention_cases_executed=0,old_translation_cases_executed=0,
        native_Bus_writes=0,actual_DMA_transactions=0)
    save(output/'checks.json',report)
    print(json.dumps(report))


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
    parser.add_argument('--segment-bridge-only',action='store_true')
    parser.add_argument('--ane-segments',type=Path)
    parser.add_argument('--expect-aliasing',action='store_true')
    args=vars(parser.parse_args())
    retention=args.pop('snapshot_retention_only')
    segment_bridge=args.pop('segment_bridge_only')
    ane_segments=args.pop('ane_segments')
    expect_aliasing=args.pop('expect_aliasing')
    if segment_bridge:
        if retention or expect_aliasing or ane_segments is None:
            parser.error('--segment-bridge-only requires --ane-segments and excludes retention flags')
        check_segment_bridge(**args,ane_segments=ane_segments)
    elif retention:
        check_snapshot_retention(**args,expect_aliasing=expect_aliasing)
    else:
        if expect_aliasing:
            parser.error('--expect-aliasing requires --snapshot-retention-only')
        check(**args)
