"""New original-DART cases only; no ANE/SEP target instruction checks."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys
from community import OriginalSource, TranslationSession, target_binding, PAGE_SIZE


def save(path, value):
    path.write_text(json.dumps(value, indent=2)+'\n')


def check_resume_enable(source_root, device_tree, output):
    """One new state-transition case, reusing the accepted software fixture."""
    save(output/'resume-enable-experiment.json', dict(
        hypothesis='explicit ENABLE_STREAMS updates are reflected on method resumption without discarding the original page cache',
        expected='all eight explicit zero words pause; only an explicitly supplied SID bit permits translation; disable/JSON-restore/re-enable retains cached pages',
        reject='stale enabled_streams, automatic stream enable, changed physical inputs, or loss/re-read of retained page tables'))
    source = OriginalSource(source_root)
    fixture = json.loads((output/'software-translation-checkpoint.json').read_text())
    session = TranslationSession(source, fixture['binding'], input_kind='software_abi')
    session.inputs = session.inputs.restore(session.binding, fixture['inputs'])
    base = int(session.binding['register_physical_base'],16)
    sid = session.binding['stream']
    enable_pa = base+0xc00+4*(sid//32)
    for n in range(8):
        session.inputs.supply_register(base+0xc00+n*4,0,
            origin='new software ABI resume case: explicitly disabled ENABLE_STREAMS word')
    physical_before = session.inputs.snapshot()['physical_blocks']
    request = fixture['request']
    stopped = session.translate_segment64(bytes.fromhex(request['segment64']),
        origin='new software ABI resume-enable transition using accepted fixture')
    assert stopped['kind'] == 'stream_disabled' and session.engine.dart.enabled_streams == 0
    save(output/'resume-enable-disabled-checkpoint.json',session.snapshot())
    session.inputs.supply_register(enable_pa,1<<(sid%32),
        origin='new software ABI resume case: explicit stream enable producer input')
    translated = session.resume()
    assert translated['status'] == 'complete', translated
    assert translated['physical_ranges'] == fixture['result']['physical_ranges']
    cache_before = session.snapshot()['original_state']['pt_cache']
    assert cache_before

    session.inputs.supply_register(enable_pa,0,
        origin='new software ABI resume case: explicit stream disable producer input')
    stopped = session.translate_segment64(bytes.fromhex(request['segment64']),
        origin='new software ABI resume-enable transition after cache population')
    assert stopped['kind'] == 'stream_disabled' and session.engine.dart.enabled_streams == 0
    session = TranslationSession.restore(source,json.loads(json.dumps(session.snapshot())))
    assert session.snapshot()['original_state']['pt_cache'] == cache_before
    physical_reads = sum(e['operation']=='physical_read' for e in session.inputs.events)
    session.inputs.supply_register(enable_pa,1<<(sid%32),
        origin='new software ABI resume case: explicit re-enable after JSON restoration')
    final = session.resume()
    assert final['status'] == 'complete' and final['physical_ranges'] == translated['physical_ranges']
    assert session.snapshot()['original_state']['pt_cache'] == cache_before
    assert sum(e['operation']=='physical_read' for e in session.inputs.events) == physical_reads
    assert session.inputs.snapshot()['physical_blocks'] == physical_before
    save(output/'resume-enable-complete-checkpoint.json',session.snapshot())
    report = dict(status='PASS',new_cases=1,old_cases_executed=0,
        transitions=['explicit all-zero enables -> stream_disabled',
            'explicit SID enable -> original translation complete',
            'explicit disable -> stream_disabled',
            'JSON restore + explicit SID re-enable -> original cached translation complete'],
        original_cached_pages_preserved=len(cache_before),
        cached_resume_physical_page_reads=0,physical_inputs_unchanged=True,
        native_Bus_writes=0,result=final['physical_ranges'])
    save(output/'resume-enable-checks.json',report)
    print(json.dumps(report))


def check(source_root, device_tree, output):
    output.mkdir(parents=True, exist_ok=True)
    save(output/'experiment.json', dict(
        hypothesis='original pinned DART8110 walker can translate an explicitly supplied physical page hierarchy for the archived ANE mapper identity and retain strict missing-input checkpoints',
        expected='DT resolves t8110/16KiB/SID0 or11; original functions merge contiguous PA ranges across an L1 boundary; missing registers/pages stop and resume from serialized state',
        reject='silent IOVA masking, PA substituted for segment IOVA, invented native registers or tables, changed source methods, or non-restorable missing input'))
    source = OriginalSource(source_root)
    binding = target_binding(device_tree)
    binding11 = target_binding(device_tree, mapper_index=1)
    save(output/'source.json', source.receipt)
    save(output/'target-binding.json', binding)
    save(output/'target-mpm-binding.json', binding11)
    assert binding['compatible'] == 'dart,t8110' and binding['page_size'] == 0x4000
    assert binding['stream'] == 0 and binding11['stream'] == 11
    assert int(binding['register_physical_base'],16) == 0x501800000
    assert [(x['kind'],x['instance']) for x in binding['instances']] == [('DART',0),('DART',1),('DART',2),('DAPF',0)]
    base, vm_base = int(binding['register_physical_base'],16), int(binding['vm_base'],16)
    assert vm_base == 0x10000000000 and int(binding['vm_size'],16) == 0x30000000000
    iova, length = vm_base+0x1fff000, 0x6000
    descriptor = struct.pack('<QQ', iova, length)
    root, l1, left, right = 0x900000000, 0x900004000, 0x900008000, 0x90000c000
    pa0, pa1, pa2 = 0x1000000000, 0x1000004000, 0x1100000000
    # These complete zero-initialized pages are NEW SOFTWARE ABI inputs.
    # Only original PTE/Register classes encode their fields, no target Bus.
    def pte(address):
        return int(source.hw.PTE(OFFSET=address>>14, SP_START=0, SP_END=0xfff, VALID=1))
    def page(entries):
        words = [0]*2048
        for index,value in entries.items():
            words[index] = value
        return struct.pack('<2048Q',*words)
    pages = {root:page({16:pte(l1)}), l1:page({0:pte(left),1:pte(right)}),
        left:page({2047:pte(pa0)}), right:page({0:pte(pa1),1:pte(pa2)})}
    expected = [dict(iova=hex(iova),physical_address=hex(pa0+0x3000),length=0x5000),
        dict(iova=hex(vm_base+0x2004000),physical_address=hex(pa2),length=0x1000)]
    cases = []
    calls = Counter()
    original_files = {str((Path(source_root)/'proxyclient/m1n1'/p).resolve()) for p in ('hw/dart.py','hw/dart8110.py')}
    def profile(frame, event, arg):
        if event == 'call' and frame.f_code.co_filename in original_files:
            calls[frame.f_code.co_qualname] += 1
    previous_profile = sys.getprofile()
    sys.setprofile(profile)
    try:
        def record(name, value):
            assert value
            cases.append(dict(name=name,status='PASS'))
        def enables(session):
            sid = session.binding['stream']
            address = int(session.binding['register_physical_base'],16)
            for n in range(8):
                session.inputs.supply_register(address+0xc00+n*4,
                    (1<<sid) if n == 0 else 0, origin='new software ABI: all eight ENABLE_STREAMS words')
        def registers(session, *, tcr=9, ttbr=True):
            enables(session)
            sid = session.binding['stream']
            session.inputs.supply_register(base+0x1000+sid*4,tcr,
                origin='new software ABI: explicit TCR; FOUR_LEVELS is not inferred from DT')
            if ttbr:
                session.inputs.supply_register(base+0x1400+sid*4,
                    int(source.hw.R_TTBR(ADDR=root>>14,VALID=1)), origin='new software ABI: physical table root')
        def inputs(session):
            registers(session)
            for address,data in pages.items():
                session.inputs.supply_physical(address,data,origin='new software ABI table at '+hex(address))

        native = TranslationSession(source,binding,input_kind='native_missing')
        stopped = native.translate_segment64(descriptor,origin='explicit query IOVA/length; no real DMA segment supplied')
        assert stopped['kind'] == 'register' and stopped['physical_address'] == hex(base+0xc00)
        save(output/'native-missing-checkpoint.json',native.snapshot())
        again = TranslationSession.restore(source,json.loads(json.dumps(native.snapshot())))
        record('native entry remains missing first ENABLE_STREAMS register', again.resume() == stopped and not again.inputs.memory)

        session = TranslationSession(source,binding,input_kind='software_abi')
        enables(session)
        stopped = session.translate_segment64(descriptor,origin='new software ABI IOVM segment, archived ANE aperture')
        assert stopped['kind'] == 'register' and stopped['physical_address'] == hex(base+0x1000)
        save(output/'missing-TCR-checkpoint.json',session.snapshot())
        session = TranslationSession.restore(source,json.loads(json.dumps(session.snapshot())))
        session.inputs.supply_register(base+0x1000,9,origin='new software ABI FOUR_LEVELS + TRANSLATE_ENABLE')
        stopped = session.resume()
        record('missing TCR restores and reaches missing TTBR',stopped['kind']=='register' and stopped['physical_address']==hex(base+0x1400))
        session.inputs.supply_register(base+0x1400,int(source.hw.R_TTBR(ADDR=root>>14,VALID=1)),origin='new software ABI physical TTBR')
        stopped = session.resume()
        assert stopped['kind'] == 'physical_bytes' and stopped['physical_address'] == hex(root) and stopped['bytes'] == PAGE_SIZE
        save(output/'missing-root-checkpoint.json',session.snapshot())
        record('missing physical root does not manufacture a page', not session.inputs.memory)
        for number,(address,data) in enumerate(pages.items()):
            session = TranslationSession.restore(source,json.loads(json.dumps(session.snapshot())))
            session.inputs.supply_physical(address,data,origin='new software ABI table at '+hex(address))
            value = session.resume()
            if number < 3:
                assert value['kind'] == 'physical_bytes' and value['physical_address'] == hex(list(pages)[number+1])
                save(output/('missing-table-'+str(number+1)+'-checkpoint.json'),session.snapshot())
        assert value['physical_ranges'] == expected
        assert value['source_iova'] == hex(iova) and value['length'] == length
        save(output/'software-translation.json',value)
        save(output/'software-translation-checkpoint.json',session.snapshot())
        record('original walker crosses L1 boundary and merges only contiguous physical pages',True)
        table_reads=[e for e in session.inputs.events if e['operation']=='physical_read']
        record('retained original cache avoids re-reading already completed tables', [int(e['physical_address'],16) for e in table_reads]==list(pages))
        segment = session.to_ane_segment(handle=1,tile=0)
        assert segment.decode() == (iova,length)
        assert segment.decode()[0] != int(expected[0]['physical_address'],16)
        save(output/'ane-segment-handoff.json',dict(
            consumer='research/ane_ap_notify/community_ane.py:TargetSegment.decode',
            descriptor=segment.descriptor.hex(), bits=segment.bits, origin=segment.origin,
            decoded_IOVA=hex(segment.decode()[0]),length=segment.decode()[1],
            physical_ranges=expected, native_Bus_written=False,
            remaining='existing ane_submit u32 admission rejects this high IOVA; native prepared DMA/mapper state remains external'))
        record('existing ANE segment consumer receives unchanged IOVA and length with software origin',True)

        read_session = TranslationSession.restore(source,json.loads(json.dumps(session.snapshot())))
        stopped = read_session.read(iova,length,origin='new software ABI backing read through original DART.ioread')
        assert stopped['kind']=='physical_bytes' and stopped['physical_address']==hex(pa0+0x3000) and stopped['bytes']==0x5000
        save(output/'missing-data-checkpoint.json',read_session.snapshot())
        read_session = TranslationSession.restore(source,json.loads(json.dumps(read_session.snapshot())))
        first = bytes((n*7+3)&255 for n in range(0x5000))
        last = bytes((n*11+5)&255 for n in range(0x1000))
        read_session.inputs.supply_physical(pa0+0x3000,first,origin='new software ABI contiguous physical backing')
        read_session.inputs.supply_physical(pa2,last,origin='new software ABI discontiguous physical backing')
        read_result=read_session.resume()
        record('original ioread restores missing physical backing and reads both PA ranges',bytes.fromhex(read_result['data'])==first+last)
        save(output/'software-read-checkpoint.json',read_session.snapshot())

        unmapped = TranslationSession(source,binding,input_kind='software_abi')
        inputs(unmapped)
        unmapped.inputs.supply_physical(left,page({}),origin='new software ABI invalid leaf PTE',replace=True)
        stopped=unmapped.translate(iova,0x1000,origin='new software ABI unmapped last leaf')
        assert stopped['kind']=='unmapped_iova' and stopped['iova']==hex(iova)
        save(output/'invalid-PTE-checkpoint.json',unmapped.snapshot())
        unmapped=TranslationSession.restore(source,json.loads(json.dumps(unmapped.snapshot())))
        unmapped.inputs.supply_physical(left,pages[left],origin='new software ABI replacement valid leaf',replace=True)
        fixed=unmapped.resume()
        record('original cached invalid-PTE refresh consumes explicit replacement page',fixed['physical_ranges']==[dict(iova=hex(iova),physical_address=hex(pa0+0x3000),length=0x1000)])
        save(output/'invalid-PTE-restored-checkpoint.json',unmapped.snapshot())

        mpm=TranslationSession(source,binding11,input_kind='software_abi')
        inputs(mpm)
        translated=mpm.translate(iova,length,origin='new software ABI mapper index1 / SID11')
        record('target second iommu-parent resolves SID11 without using community ANE qid4',translated['stream']==11 and translated['physical_ranges']==expected)

        narrow=TranslationSession(source,binding,input_kind='software_abi')
        registers(narrow,tcr=1)
        stopped=narrow.translate(iova,length,origin='new software ABI unsupported 36-bit mode at target high aperture')
        record('reject original silent 36-bit IOVA truncation',stopped['kind']=='original_address_mask_would_truncate' and not narrow.inputs.memory)
        save(output/'36-bit-mode-mismatch.json',narrow.snapshot())
        remap=TranslationSession(source,binding,input_kind='software_abi')
        registers(remap,tcr=0x89)
        record('unknown remap mode remains explicit boundary',remap.translate(iova,length,origin='new software ABI remap mode')['kind']=='unsupported_mode')
        save(output/'cases.json',cases)
    finally:
        sys.setprofile(previous_profile)
    required=['DART.__init__','DART.iotranslate','DART.ioread','DART8110.__init__','DART8110.iotranslate','DART8110.get_pt']
    assert all(calls[name] for name in required)
    report=dict(status='PASS',cases=len(cases),original_calls=dict(calls),
        target_compatible=binding['compatible'],target_page_size=PAGE_SIZE,
        target_register_physical_base=binding['register_physical_base'],mapper_streams=[binding['stream'],binding11['stream']],
        native_entry='pending first ENABLE_STREAMS at'+hex(base+0xc00),native_page_table_bytes=0,
        software_translation_ranges=expected,original_read_bytes=length,
        existing_consumer='community_ane.TargetSegment.decode; IOVA preserved, PA remains separate',
        native_hardware_mapping_produced=False,native_Bus_writes=0,
        old_ANE_SEP_checks_executed=0)
    save(output/'checks.json',report)
    print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source-root','device-tree','output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--resume-enable-only', action='store_true')
    args = vars(p.parse_args())
    selected = check_resume_enable if args.pop('resume_enable_only') else check
    selected(**args)
