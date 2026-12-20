"""Execute normal APFS object Fletcher storage checksum in real KC and local C.

The independent vector transcription is confined to this module. It retains
all SIMD lanes, scalar scratch registers and ordered Bus accesses so the
A70EC2C frame can be consumed by the NXSB field validator.
"""
import argparse
import copy
import ctypes as C
from pathlib import Path
import re
import subprocess
from types import SimpleNamespace

from apfs_device_caller_check import add_words
from apfs_device_return_check import ACTORS, B, HERE, KC, LIVE, compressed, load, memory, parent, save, select, value
import apfs_parent_translate as scalar

ENTRY, END, RETURN = (B + x for x in (0xa70e9f8, 0xa70ec2c, 0xa70ec28))
SPANS = [(0xa70e9f8, 0xa70ea74), (0xa70ead8, 0xa70eae8),
         (0xa70ec28, 0xa70ec2c), (0xa6e97b0, 0xa6e9958)]


def image(k):
    return add_words(k, ({}, {}), SPANS)


def vector_index(s):
    return int(re.match(r'[vq](\d+)', s)[1]) * 2


def translate(pc, word, op, args):
    a = scalar.split(args)
    body = ''
    if op == 'umulh':
        body = scalar.put(a[0], f'(U)(((__uint128_t){scalar.val(a[1])}*{scalar.val(a[2])})>>64)')
    elif op == 'ld1':
        regs = re.findall(r'v\d+\.4s', a[0])
        address = scalar.val(a[1][1:-1])
        body = f'U address={address};'
        for j, r in enumerate(regs):
            v = vector_index(r)
            for lane in (0, 1):
                body += f'q[{v+lane}]=rd(h,{scalar.imm(pc)},address+{j*16+lane*8},8);'
        if len(a) == 3:
            body += scalar.put(a[1][1:-1], f'address+{scalar.val(a[2])}')
    elif op == 'mov' and any('.d[' in r for r in a):
        lane = next(r for r in a if '.d[' in r)
        idx = vector_index(lane) + int(lane.split('[')[1][:-1])
        body = (f'q[{idx}]={scalar.val(a[1])};' if a[0] == lane
                else scalar.put(a[0], f'q[{idx}]'))
    elif op in ('shl', 'uadalp', 'umlal', 'umlal2', 'umull', 'addp') or (op == 'add' and a[0].startswith('v')):
        d, s = map(vector_index, a[:2])
        if op == 'shl':
            sh = int(a[2][1:], 0)
            expr = [f'q[{s+i}]<<{sh}' for i in (0, 1)]
        elif op == 'uadalp':
            expr = [f'q[{d+i}]+(uint32_t)q[{s+i}]+(q[{s+i}]>>32)' for i in (0, 1)]
        else:
            t = vector_index(a[2])
            if op == 'addp':
                expr = [f'q[{v}]+q[{v+1}]' for v in (s, t)]
            elif op == 'add':
                expr = [f'q[{s+i}]+q[{t+i}]' for i in (0, 1)]
            else:
                # Two unsigned 32-bit products widen into 64-bit lanes.
                off = int(op == 'umlal2')
                expr = [f'(U)(uint32_t)(q[{s+off}]>>{i*32})*(U)(uint32_t)(q[{t+off}]>>{i*32})' for i in (0, 1)]
                if op != 'umull':
                    expr = [f'q[{d+i}]+({e})' for i, e in enumerate(expr)]
        body = f'U lanes[2]={{{expr[0]},{expr[1]}}};q[{d}]=lanes[0];q[{d+1}]=lanes[1];'
    else:
        return scalar.translate(pc, word, op, args)
    return f'case {scalar.imm(pc)}:{{ /* {op} {args} */ p={scalar.imm(pc+4)};{body}break;}}'


def build(root, k=None):
    root = Path(root); root.mkdir(parents=True, exist_ok=True)
    words = image(k or KC(select.KERNEL))
    translation = root/'apfs_object_sum_translation.inc'
    translation.write_text('\n'.join(translate(pc, int.from_bytes(words[0][pc], 'little'), *words[1][pc]) for pc in sorted(words[0]))+'\n')
    save(root/'source.json', [[pc, words[0][pc].hex(), *words[1][pc]] for pc in sorted(words[0])])
    so = root/'object-sum.so'
    subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-Wno-unused-function','-O2','-fPIC','-shared',
                    '-DAPFS_OBJECT_SUM_TRANSLATION="'+str(translation.resolve())+'"',
                    str(HERE/'apfs_object_sum.c'),'-o',str(so)], check=True)
    return C.CDLL(str(so.resolve()))


def compare(cases, words, fn, k=None):
    """Mutate only finite KC literal declarations/end; return execution pair/report."""
    before = cases['target']; x = before['registers']
    assert before['entry'] == ENTRY and x[30] == RETURN
    assert x[1] == 4096
    header = x[0]; sp = before['sp']
    k = k or KC(select.KERNEL)
    for c in cases.values():
        assert c['entry'] == ENTRY and c['registers'][30] == RETURN
        c['return_sentinel'] = END
        # Actual KC weights 16..1; no checksum result or intermediate is supplied.
        parent.declare(c, k, B+0xa6e9770, 64)
    t = parent.actual(before, *words)
    g = parent.reference(SimpleNamespace(apfs_parent_reference=fn), cases['C'])
    cells, beats = select.compare_memory(t, g)
    assert parent.frames(cases, t, g)
    assert not t['strict'] and t['stop'] == END
    f = t['frame']
    assert f == g['frame']
    assert f['sp'] == sp and f['x'][0] == 0 and f['x'][30] == RETURN
    assert f['x'][19:] == x[19:]
    assert f['q'] == g['frame']['q'] and f['nzcv'] == g['frame']['nzcv']
    assert (B+0xa6e9804) in t['trace'] and (B+0xa6e987c) in t['trace']
    payload = [(pc,a,n) for op,pc,a,n,_ in t['accesses'] if op=='r' and header+8<=a<header+4096]
    covered = {a+i for _,a,n in payload for i in range(n)}
    assert covered == set(range(header+8,header+4096))
    assert all(op != 'w' or not header <= a < header+4096 for op,_,a,_,_ in t['accesses'])
    return dict(target=t, C=g), dict(words=t['instructions'], accesses=beats,
        entry=hex(ENTRY), stop=hex(END), lr=hex(RETURN), result=f['x'][0],
        header=hex(header), bytes_checked=4088, checksum=hex(value(cells,header)),
        strict=t['strict'], scalar_registers=True, simd_lanes=True, nzcv=True, sp=True)


def advance(root, cases, k=None, lib=None):
    """Consume canonical A70E9F8 inputs; save resumable A70EC2C cases."""
    root = Path(root);root.mkdir(parents=True, exist_ok=True)
    k = k or KC(select.KERNEL); lib = lib or build(root, k)
    cases = copy.deepcopy(cases)
    pair, report = compare(cases, image(k), lib.apfs_object_sum_reference, k)
    for a in ACTORS:
        compressed(root/f'{a}-input.json.gz', cases[a])
        compressed(root/f'{a}-result.json.gz', pair[a])
        parent.resume(cases[a], pair[a])
        compressed(root/f'{a}.json.gz', cases[a])
    save(root/'compact.json', dict(status='PASS_APFS_OBJECT_SUM', **report))
    return pair, cases, report


def run(args):
    cases = {a:load(args.parent/f'checksum-{a}.json.gz') for a in ACTORS}
    _, _, report = advance(args.output, cases, KC(args.kernel))
    print('PASS_APFS_OBJECT_SUM', report, flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, default=select.KERNEL)
    p.add_argument('--parent', type=Path, default=LIVE/'apfs-nx-header/w1')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-object-sum/w1')
    run(p.parse_args())
