"""Continue the saved allocation Frame through actual target DT/range handling."""
import argparse
import copy
import ctypes as C
from datetime import datetime, timezone
import json
from pathlib import Path
import struct
import subprocess
import sys
import traceback

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from research.sptm import adapter
from research.sptm_startup_memory.check import prepare, ARENA, METADATA
from research.sptm_startup_memory.device_tree import DeviceTreeArch, project_template, B
from research.sptm_startup_memory.dt_words import WORDS
from research.sptm_startup_memory.sort_check import raw_original, state_json
from research.sptm_startup_memory.runtime import resume

PRIOR = ROOT/'runs/sptm-startup-memory/20261210T072910.583966Z'
DT = B+0x200000
BOOTARGS = B+0x260000


def check_phase(p, arch, key_b, key_a, boundary, name, out):
    before, initial = bytes(p.backing.data), copy.deepcopy(p.state)
    first = len(p.domain.events)
    try:
        outcome = resume(p.route, p.token, return_pc=boundary, limit=300000)
    except BaseException:
        (out/(name+'-partial.json')).write_text(json.dumps(dict(frame=state_json(p.state),
            tail=p.domain.events[-100:]), indent=2)+'\n')
        raise
    raw, frame, effects, visited, auths = raw_original(before, initial, key_b, key_a,
        code_words=arch.code_words, boundary=boundary)
    assert {k:p.state[k] for k in frame} == frame, name+' all frame fields'
    assert bytes(p.backing.data) == raw, name+' complete RAM'
    native = [[('w' if e['kind']=='write' else 'r'),e['pc'],e['address'],e['value']]
        for e in p.domain.events[first:]
        if e['kind'] in ('read','write','completed-acquire') and e['pc']!=e['address']]
    def beats(rows):
        return [(kind,pc,address+i,byte) for kind,pc,address,data in rows
                for i,byte in enumerate(bytes.fromhex(data))]
    if beats(native) != beats(effects):
        left,right = beats(native),beats(effects)
        i = next((i for i,(a,b) in enumerate(zip(left,right)) if a!=b),min(len(left),len(right)))
        (out/(name+'-difference.json')).write_text(json.dumps(dict(index=i,
            native=left[max(0,i-8):i+16],raw=right[max(0,i-8):i+16],lengths=[len(left),len(right)]),indent=2))
        raise AssertionError(name+' complete ordered access bytes')
    return dict(phase=name, result='PASS', outcome=outcome, raw_instructions=len(visited),
                data_accesses=len(effects), authenticated_compares=len(auths),
                pc=hex(p.state['pc']), sp=hex(p.state['sp']))


def run(a, out):
    checkpoint = json.loads((PRIOR/'mmu-startup-allocation-loop.json').read_text())
    ram = (PRIOR/checkpoint['ram']['path']).read_bytes()
    blob, changes, nodes = project_template(a.device_tree.read_bytes())
    ranges = nodes['/device-tree/defaults']['pmap-io-ranges']
    assert len(ranges) == 88*24
    # Source binding is confined to the newly admitted DT/caller closure.
    sys.path.insert(0, str(ROOT/'research/txm_sptm_panic'))
    from panic_target import images, image_read
    sources = images(a.artifact_root)
    for pc,(word,_) in WORDS.items():
        assert image_read(sources, B+pc, 4) == word.to_bytes(4,'little'), hex(pc)
    (out/'runtime-input.dtb').write_bytes(blob)
    p, _, old_arch, key_b = prepare(adapter.load_artifacts(a.artifact_root), mmu=True)
    p.backing.data[:] = ram
    p.backing.data.extend(bytes([0xa5])*(0x280000-len(p.backing.data)))
    restored = copy.deepcopy(checkpoint['frame'])
    restored['q'] = [bytes.fromhex(q) for q in restored['q']]
    p.state.clear(); p.state.update(restored)
    p.context.clear(); p.context.update(copy.deepcopy(checkpoint['execution_context']))
    p.bank_arch.stack_context = copy.deepcopy(checkpoint['stack_banks'])
    p.token.clear(); p.token.update(checkpoint['fetch_token'])
    old_arch.pipeline_arch.pipeline['epoch'] = p.token['epoch']
    old_arch.pipeline_arch.pipeline['prefetched'].clear()
    old_arch.local_epoch = p.token['epoch']
    # The previous dump predates architectural-inventory serialization. The new
    # continuation declares completed old maintenance and a fresh finite leaf
    # mapping as inputs, rather than fabricating a recovered cache history.
    for entry in p.finite.entries:
        entry['valid'] = False
    for access in p.finite.accesses:
        access['complete'] = True
    p.finite.requests.clear()
    inputs = []
    def seed(address, value, width=8, reason=''):
        data = value if isinstance(value,bytes) else value.to_bytes(width,'little')
        p.memory.write(0,address,data)
        inputs.append(dict(address=hex(address),size=len(data),reason=reason))
    seed(DT,blob+bytes((-len(blob))%4096),reason='whole projected target DT and explicit mapped padding')
    args = bytearray(0x488)
    struct.pack_into('<QI',args,0x60,DT,len(blob))
    seed(BOOTARGS,bytes(args),reason='complete staged caller BootArgs; only DT address/length are nonzero')
    # The copied 2112B table needs one further real kind2 allocation. Supply the
    # not-previously-used page21 leaf as boot-mapping input, not an allocation.
    va = ARENA+21*0x4000
    shift = p.backing.integer(B+0xfc80+3*0x38+0x10)
    mask = p.backing.integer(B+0xfc80+3*0x38+0x18)
    slot = ARENA+0x60000+((va&mask)>>shift)*8
    assert p.backing.integer(slot) == 0
    seed(slot,0x254000|0xff,reason='explicit initial page21 leaf PTE for additional allocator input')
    refcount = METADATA+((0x260000-0x200000)>>14)*16+8
    seed(refcount,11,2,reason='mapping inventory now contains the additional page21 leaf')
    entry = copy.deepcopy(p.finite.entries[0])
    entry.update(id='dt-range-page21',va=va,valid=True)
    p.finite.entries.append(entry)
    key_a = dict(key_b,key_name='APIA',enia=key_b['enib']); del key_a['enib']
    key_a['key_lo'] ^= 0x1111111111111111
    key_a['key_hi'] ^= 0x2222222222222222
    arch = DeviceTreeArch(p.route.a,p.bank_arch,p.memory,p.state,key_b=key_b,key_a=key_a,
        cpu_context=old_arch.cpu_context, finite=p.finite,pipeline_arch=old_arch.pipeline_arch,
        scope_inventory=old_arch.scope_inventory)
    p.route.a = arch
    arch.begin(p.state['pc'],p.token)
    request_frame = copy.deepcopy(p.state)
    request_banks = copy.deepcopy(p.bank_arch.stack_context)
    # Explicit producer-fragment ABI, separate from the paused allocator caller.
    # The actual 73684 instructions choose destination/size and call memmove and
    # 72924. No host writes to the DT wrapper or memory-map pointer are made.
    p.state['pc'] = B+0x73684
    p.state['x'][1] = BOOTARGS
    arch.set_sp(p.state['pc'],B+0xd8000)
    phases = [check_phase(p,arch,key_b,key_a,B+0x73698,'bootargs-dt-publication',out)]
    assert p.backing.integer(B+0x58228) == DT
    assert p.backing.integer(B+0x58230) == len(blob)
    assert p.backing.integer(B+0xa53f8) == 0x302
    assert DT <= p.backing.integer(B+0x586f8) < DT+len(blob)
    publication = dict(wrapper=[hex(p.backing.integer(B+0x58228)),p.backing.integer(B+0x58230)],
                       memory_map_node=hex(p.backing.integer(B+0x586f8)),flags=0x302)
    p.state.clear();p.state.update(request_frame)
    p.bank_arch.stack_context = request_banks
    # Resume the unchanged real X0..X30 and return frame at72440 on that RAM.
    phases.append(check_phase(p,arch,key_b,key_a,B+0x8a264,'dt-ranges-and-sort',out))
    count = p.backing.integer(B+0x59138,4)
    address = p.backing.integer(B+0x59130)
    actual = bytes(p.backing.data[address-B:address-B+count*24])
    so = out/'io_ranges.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(Path(__file__).with_name('io_ranges.c')),str(Path(__file__).with_name('sort.c'))],check=True,timeout=45)
    lib = C.CDLL(str(so.resolve()))
    lib.sptm_prepare_io_ranges.argtypes = [C.c_void_p,C.c_uint32,C.c_uint64,C.c_uint64,C.c_void_p,C.POINTER(C.c_uint32)]
    lib.sptm_range_sort.argtypes = [C.c_void_p,C.c_size_t]
    source = C.create_string_buffer(ranges,len(ranges))
    dest = C.create_string_buffer(len(ranges));c_count=C.c_uint32()
    rc = lib.sptm_prepare_io_ranges(source,len(ranges),0x200000,0x280000,dest,C.byref(c_count))
    assert rc == 0 and count == c_count.value == 88, (rc,count,c_count.value)
    lib.sptm_range_sort(dest,count)
    assert actual == dest.raw, 'independent readable validation/copy/sort'
    assert address == va and p.backing.integer(B+0x59204,4) == 22
    assert p.backing.integer(METADATA+21*16+2,1) == 2
    assert not p.backing.integer(B+0xa53f8)&0x800
    (out/'internal-ranges.bin').write_bytes(actual)
    (out/'continued.ram.bin').write_bytes(p.backing.data)
    final = dict(frame=dict(p.state,q=[q.hex() for q in p.state['q']]),
        ram=dict(base=hex(B),path='continued.ram.bin'),stack_banks=p.bank_arch.stack_context,
        execution_context=p.context,fetch_token=p.token,finite_context=p.finite.context,
        finite_entries=p.finite.entries,finite_accesses=p.finite.accesses,finite_requests=p.finite.requests,
        pipeline=arch.pipeline_arch.pipeline,maintenance=dict(window=arch.window,
            local_epoch=arch.local_epoch,last_dsb=arch.last_dsb,completed_requests=arch.completed_requests),
        explicit_inputs=inputs,producer_invocation='73684 fragment on auxiliary stack; paused72440 Frame restored on same RAM',
        outer_pac='89ed8 caller frame inherited from old RAM; its active signer must be restored before its RETAB',
        effective_key_source='existing explicit lab APIA/APIB configuration, keys not serialized')
    (out/'continued.json').write_text(json.dumps(final,indent=2)+'\n')
    report = dict(result='PASS',new_cases=1,phases=phases,source_words=len(WORDS),
        template_bytes=len(blob),template_nodes=len(nodes),loader_length_changes=changes,
        projection='clear only86 property-length bit31 flags; preserve all property values; iBoot/mBoot producer not executed',
        publication=publication,rows=count,internal_table=hex(address),pool2_used=22,
        inputs=inputs,prior_checkpoint=str(PRIOR.relative_to(ROOT)),
        checks='raw full Frame/RAM/ordered bytes in both phases; independent C validation/copy/sort persistent bytes',
        next='8a264 needs the earlier594d0 record-table producer; bit11 not published')
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=1,phases=phases,rows=count,pool2_used=22,output=str(out))))


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root',required=True,type=Path)
    parser.add_argument('--device-tree',required=True,type=Path)
    args=parser.parse_args()
    out=ROOT/'runs/sptm-startup-dt'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    out.mkdir(parents=True)
    try: run(args,out)
    except BaseException:
        (out/'failure.txt').write_text(traceback.format_exc())
        raise
