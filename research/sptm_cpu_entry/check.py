"""Only the new real CPU initializer -> event0 -> TXM-entry producer cases."""
import argparse
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import struct
import sys
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from research.sptm import adapter, event5, startup
from research.sptm.caller_checks import prepare_owner_return
from research.sptm.owner_pac_checks import lab_config
from research.txm_sptm_panic.projection import RegisterProjection
from research.sptm_cpu_entry import entry

B = entry.B


def source_binding(api):
    with (api.artifact_root/'firmware/sptm.t8132.release.im4p.payload').open('rb') as f:
        h = struct.unpack('<8I', f.read(32)); commands = f.read(h[5]); cursor = 0; segments = []
        for _ in range(h[4]):
            cmd, size = struct.unpack_from('<II', commands, cursor)
            if cmd == 25:
                row = struct.unpack_from('<II16sQQQQIIII', commands, cursor)
                segments.append((row[3], row[5], row[6]))
            cursor += size
        def read(a, n):
            va, offset, _ = next(s for s in segments if s[0] <= a and a+n <= s[0]+s[2])
            f.seek(offset+a-va); data = f.read(n); assert len(data) == n; return data
        for pc, (word, _) in entry.WORDS.items():
            assert read(B+pc, 4) == word.to_bytes(4, 'little'), hex(pc)
        table = read(entry.TABLE, 32)
        next_state, raw, kind, flags = struct.unpack('<4Q', table)
        assert (next_state, raw, kind, flags) == (2, entry.RAW_FIXUP, 0, 0)
        assert min(s[0] for s in segments)+(raw&0xffffffff) == entry.ACTION
        assert ((raw>>49)&3, (raw>>48)&1, (raw>>32)&0xffff) == (0, 0, 0xd7e1)
    return dict(words=len(entry.WORDS), row=hex(entry.TABLE), next_state=2,
                raw_fixup=hex(raw), action=hex(entry.ACTION), key='APIA', diversity=0xd7e1,
                addrDiv=0, kind=0, flags=0)


def frame_json(state):
    return dict(state, q=[bytes(v).hex() for v in state['q']])


def run(api, out):
    binding = source_binding(api)
    # Reuse the established live Frame/order/fetch constructor, not its old cases.
    p = prepare_owner_return(api)
    s, r, m = p.state, p.route, p.memory
    cpu = entry.CPU_ARRAY
    original_q = copy.deepcopy(s['q'])
    inputs = []
    def put(address, value, width=8, source='explicit-boot-memory'):
        data = value if isinstance(value, bytes) else value.to_bytes(width, 'little')
        m.write(0, address, data)
        inputs.append(dict(address=hex(address), width=len(data), value=data.hex(), source=source))
    # The actual CPU array address is used throughout. No copy of CPU180000.
    put(cpu, bytes([0xa5])*entry.CPU_STRIDE)
    put(cpu+1, 0, 1)                         # initializer's not-yet-online input
    put(cpu+0x428, B+0xc9000, source='explicit-monitor-stack; nearest-writer8985c')
    put(B+0x59268, 0x400000)                  # per-CPU physical arena base
    put(B+0xa5a58, 1, 4)
    put(B+0xa5a60, 0x400000)                  # explicit physical-to-VA map row
    put(B+0xa5a68, B+0xc0000)
    put(B+0xa5a70, 8, 4)
    put(B+0xa53f2, 0, 2)
    assert p.backing.integer(cpu+0x438, 1) == 0xa5
    key_b = lab_config()
    key_a = dict(key_b, key_name='APIA', enia=True); del key_a['enib']
    key_a['key_lo'] ^= 0x1111111111111111; key_a['key_hi'] ^= 0x2222222222222222
    signed = event5.qarma.sign_canonical48(entry.ACTION, 0xd7e1, key_a['key_lo'], key_a['key_hi'],
        algorithm=key_a['algorithm'], version=key_a['version'])
    put(entry.TABLE+8, signed, source='explicit-loader-authenticated-fixup; target-loader-not-executed')
    s.update(pstate_sp=1, active_sp_bank='SP_EL1', sp_world_bank=p.context['bank'])
    p.bank_arch.stack_context = dict(complete=True, current_el=1, guarded=True,
        world_bank=p.context['bank'], pstate_sp=1,
        sp_banks={'SP_EL0': B+0xc6000, 'SP_EL1': s['sp']})
    p.context['cpu_data_pointer'] = cpu        # explicit architectural CPU binding
    registers = dict(s3_6_c15_c10_6=0, s3_6_c15_c10_3=0,
        s3_6_c15_c1_5=0x123456789abcdef0, mdscr_el1=0x11223344,
        s3_1_c15_c1_5=0x10101010, s3_4_c15_c0_4=0xabcdef1f, sctlr_el1=0x30d00800)
    projection = RegisterProjection({B+pc:w.to_bytes(4, 'little') for pc,(w,_) in entry.WORDS.items()},
        registers, {0:B+0xc6000, 1:s['sp']}, spsel=1)
    arch = entry.CPUEntryArch(r.a, p.bank_arch, m, s, key_b=key_b, key_a=key_a,
        cpu_context=dict(complete=True, world_bank=p.context['bank'], mode=1, tpidr_el2=cpu),
        finite=p.finite, pipeline_arch=r.a, register_projection=projection)
    r.a = arch; arch.begin(s['pc'], p.token)
    s['x'][0] = 0; s['x'][30] = B+0x896c0; s['pc'] = B+0x89d5c
    before_sp, before_fp = s['sp'], s['x'][29]
    missing_mpidr = p.stop(lambda:entry.initialize(r, p.token, return_pc=B+0x896c0))
    assert missing_mpidr == dict(pc=hex(B+0x89e4c), reason='NEED_EXPLICIT_CPU_ENTRY_REGISTER_mpidr_el1')
    assert p.backing.integer(cpu+0x438, 1) == 0
    assert p.backing.integer(cpu+0xe38) == B+0xc0000
    projection.registers['mpidr_el1'] = 0
    result = startup.execute(r, p.token, 0x89e4c, return_pc=B+0x896c0)
    assert result == dict(status='RETURNED', pc=B+0x896c0)
    assert s['sp'] == before_sp and s['x'][29] == before_fp
    assert s['q'][1:] == original_q[1:] and s['q'][0] == p.backing.read(0, B+0xfb50, 16)
    initialized_q = copy.deepcopy(s['q'])
    assert p.backing.integer(B+0xa53f2, 2) == 1 and p.backing.integer(cpu+2, 1) == 1
    initialized = dict(cpu=hex(cpu), state=p.backing.integer(cpu+0x438, 1),
        per_cpu_va=hex(p.backing.integer(cpu+0xe38)), returned_pc=hex(s['pc']), frame=frame_json(s))
    # Explicit next nonreturning function call boundary. Intervening allocator/
    # boot caller code at896c0 is not skipped under a claim of full boot execution.
    s['pc'] = B+0x60de0
    original_env = dict(registers)
    saved_sprr = projection.registers.pop('s3_6_c15_c1_5')
    missing_sprr = p.stop(lambda:entry.enter_txm(r, p.token))
    assert missing_sprr == dict(pc=hex(B+0x60af8), reason='NEED_EXPLICIT_CPU_ENTRY_REGISTER_s3_6_c15_c1_5')
    assert p.backing.integer(cpu+0x438, 1) == 2
    assert s['sp'] == p.backing.integer(cpu+0x428) == B+0xc9000
    projection.registers['s3_6_c15_c1_5'] = saved_sprr
    stopped = p.stop(lambda:startup.execute(r, p.token, 0x60af8))
    assert stopped == dict(pc=hex(B+0x60b60), reason='NEED_EXPLICIT_GXF_ERET_TRANSITION')
    assert p.backing.integer(cpu+0x438, 1) == 2 and p.backing.integer(cpu+0x410, 1) == 0
    names = ('s3_6_c15_c1_5', 'mdscr_el1', 's3_1_c15_c1_5', 's3_4_c15_c0_4', 'sctlr_el1')
    assert [p.backing.integer(cpu+0x960+i*8) for i in range(5)] == [original_env[k] for k in names]
    writes = [e for e in p.domain.events if e['kind']=='write' and e['address']==cpu+0x438]
    assert [(e['pc'], e['value']) for e in writes] == [(B+0x89da0, '00'), (B+0x8ec48, '02')]
    assert any(e['kind']=='event5-action-authenticated' and e['target']==entry.ACTION for e in arch.events)
    assert s['q'] == initialized_q
    assert all(e['epoch']==p.token['epoch'] for e in p.domain.events
               if e['kind']=='compiled-fetch-admitted')
    ram = out/'checkpoint.ram.bin'; ram.write_bytes(bytes(p.backing.data))
    checkpoint = dict(format='sptm-cpu-entry-v1', cpu=hex(cpu), frame=frame_json(s),
        ram=dict(path=ram.name, base=hex(B), size=len(p.backing.data)),
        registers=dict(projection.registers, s3_6_c15_c11_1=cpu),
        stack_banks=p.bank_arch.stack_context, execution_context=p.context,
        fetch_token=p.token, pipeline=arch.pipeline_arch.pipeline,
        cpu_state_producers=[dict(pc=hex(e['pc']), address=hex(e['address']), value=e['value']) for e in writes],
        next_boundary=stopped, hardware_transition_executed=False,
        continuation='Use this same RAM for staged TXM panic/FE input; preserve CPU438=02. '
                     'The receiving hardware Frame/PSTATE/ESR remains explicit input.',
        public_experiment_key_config='research/sptm/owner_pac_checks.py:lab_config; APIA as check.py',
        explicit_monitor_stack_source='boot RAM input; nearest target writer8985c')
    (out/'checkpoint.json').write_text(json.dumps(checkpoint, indent=2)+'\n')
    report = dict(result='PASS', new_cases=3, uid=os.getuid(), binding=binding,
        missing_mpidr=missing_mpidr, missing_sprr=missing_sprr, final_stop=stopped,
        initialized=initialized, checkpoint='checkpoint.json',
        explicit_inputs=inputs, register_inputs=original_env,
        current_world='explicit guarded-EL1/PAC experiment; actual M4 EL/key/world binding unknown',
        initial_cpu_binding='actual target CPU-array VA; architectural TPIDR binding is explicit input',
        explicit_call_boundary='89d5c returns to actual896c0; next invocation is60de0; intervening boot allocator not executed',
        architecture_events=arch.events, register_storage_events=projection.events,
        ordered_events=p.domain.events)
    (out/'checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(result='PASS', new_cases=3, cpu=hex(cpu), state=2,
        checkpoint=str(out/'checkpoint.json'), final_stop=stopped)))


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--artifact-root'); args = parser.parse_args()
    api = adapter.load_artifacts(args.artifact_root)
    out = Path(__file__).resolve().parents[2]/'runs/sptm-cpu-entry'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    out.mkdir(parents=True)
    try: run(api, out)
    except BaseException: (out/'failure.txt').write_text(traceback.format_exc()); raise


if __name__ == '__main__': main()
