"""Check the target-bound six-instruction IPC fragment and fault ordering."""
import argparse
import json
from pathlib import Path

from ipc_buffer_validation import ENTRY, bind_target, run


def state():
    registers = [0x1234567800000000+i for i in range(31)]
    registers[20] = 0x1000
    return dict(x=registers, pc=ENTRY, nzcv=0xf0000000)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    binding = bind_target(args.payload.read_bytes())
    observations = []
    cases = [
        (3, 8, 'continue-command-state', 0x1923c, 0x80000000, 2),
        (4, 0, 'first-index-assertion', 0x19300, 0x60000000, 1),
        (0xffffffff, 0, 'first-index-assertion', 0x19300, 0xa0000000, 1),
        (0, 9, 'buffer-count-assertion', 0x19334, 0x60000000, 2),
        (0, 0xffffffff, 'buffer-count-assertion', 0x19334, 0xa0000000, 2),
    ]
    for index, count, expected, pc, flags, nreads in cases:
        s = state(); before = list(s['x']); reads = []
        memory = {0x1010: index, 0x1018: count}
        def read_u32(access_pc, address):
            reads.append([hex(access_pc), hex(address), 4])
            return memory[address]
        result = run(s, read_u32)
        assert (result, s['pc'], s['nzcv'], len(reads)) == (expected, pc, flags, nreads)
        assert s['x'][8] == index
        assert s['x'][9] == (count if nreads == 2 else before[9])
        assert all(s['x'][i] == before[i] for i in range(31) if i not in (8, 9))
        observations.append(dict(index=index, buffer_count=count, result=result,
                                 pc=hex(pc), nzcv=hex(flags), reads=reads))
    s = state(); old9 = s['x'][9]; reads = []
    def failing_read(pc, address):
        reads.append([hex(pc), hex(address), 4])
        if address == 0x1018:
            raise MemoryError('explicit missing second input')
        return 2
    try:
        run(s, failing_read)
    except MemoryError as error:
        assert str(error) == 'explicit missing second input'
    else:
        raise AssertionError('missing memory did not stop')
    assert s['pc'] == 0x19230 and s['x'][8] == 2 and s['x'][9] == old9
    assert s['nzcv'] == 0x80000000 and len(reads) == 2
    observations.append(dict(case='second-read-fault', pc=hex(s['pc']), reads=reads,
                             first_read_and_flags_preserved=True))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(dict(result='PASS', binding=binding,
                                           synthetic_inputs=True, cases=observations), indent=2), encoding='utf-8')
    print(f'PASS {len(observations)} target-bound IPC fragment cases')


if __name__ == '__main__':
    main()
