"""Differential check against unmodified QEMU C primitive and AddPAC body."""
import argparse
import ctypes
import json
from pathlib import Path
import subprocess
from qarma import compute, sign_canonical48, MASK
from provider import PACIAArch, B

PREFIX = r'''
#include <stdint.h>
#include <stdbool.h>
typedef struct {uint64_t lo,hi;} ARMPACKey;
static uint64_t mask64(unsigned n){return n==64?UINT64_MAX:(UINT64_C(1)<<n)-1;}
#define MAKE_64BIT_MASK(start,length) (mask64(length)<<(start))
static uint64_t extract64(uint64_t v,unsigned s,unsigned n){return (v>>s)&mask64(n);}
static uint32_t extract32(uint32_t v,unsigned s,unsigned n){return (uint32_t)extract64(v,s,n);}
static int64_t sextract64(uint64_t v,unsigned s,unsigned n){uint64_t t=extract64(v,s,n);return (t&(UINT64_C(1)<<(n-1)))?-(int64_t)((~t&mask64(n))+1):(int64_t)t;}
static uint64_t deposit64(uint64_t v,unsigned s,unsigned n,uint64_t f){uint64_t m=MAKE_64BIT_MASK(s,n);return (v&~m)|((f<<s)&m);}
typedef struct {bool qarma3;int feature;} ARMCPU;
typedef struct {ARMCPU cpu;} CPUARMState;
typedef int ARMMMUIdx;
typedef int ARMPauthFeature;
typedef struct {bool tbi;int tsz;} ARMVAParameters;
enum {PauthFeat_EPAC=1,PauthFeat_2=2};
#define cpu_isar_feature(which,cpu) ((cpu)->feature)
static ARMCPU *env_archcpu(CPUARMState *e){return &e->cpu;}
static ARMMMUIdx arm_stage1_mmu_idx(CPUARMState *e){(void)e;return 0;}
static ARMVAParameters aa64_va_parameters(CPUARMState *e,uint64_t p,ARMMMUIdx m,bool d,bool f){(void)e;(void)p;(void)m;(void)d;(void)f;return (ARMVAParameters){false,16};}
'''


def build(root, output):
    path = root / 'reconstruction/firmware-runtime/apfs-vnode-pagein-r77/qemu-v9.2.0-pauth_helper.c'
    source = path.read_text()
    license_header = source[:source.index('#include')]
    primitive = source[source.index('static uint64_t pac_cell_shuffle'):source.index('static uint64_t pauth_computepac_impdef')]
    add = source[source.index('static uint64_t pauth_addpac('):source.index('static uint64_t pauth_original_ptr(')]
    bridge = '''
static uint64_t pauth_computepac(CPUARMState *e,uint64_t d,uint64_t m,ARMPACKey k){return pauth_computepac_architected(d,m,k,e->cpu.qarma3);}
'''
    exports = '''
uint64_t raw_pac(uint64_t d,uint64_t m,uint64_t lo,uint64_t hi,int three){return pauth_computepac_architected(d,m,(ARMPACKey){lo,hi},three);}
uint64_t sign_ptr(uint64_t p,uint64_t m,uint64_t lo,uint64_t hi,int three,int v){CPUARMState e={{three,v}};ARMPACKey k={lo,hi};return pauth_addpac(&e,p,m,&k,false);}
'''
    output.mkdir(parents=True, exist_ok=True)
    (output / 'oracle.c').write_text(license_header + PREFIX + primitive + bridge + add + exports)
    # Keep QEMU's original uint64_t != -1 expression unchanged. Its normal
    # build flags suppress this diagnostic; all other warnings remain errors.
    result = subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wno-sign-compare', '-O2', '-shared', '-fPIC', str(output / 'oracle.c'), '-o', str(output / 'oracle.so')], capture_output=True, text=True, timeout=45)
    (output / 'build.json').write_text(json.dumps(dict(returncode=result.returncode, stderr=result.stderr), indent=2))
    if result.returncode:
        raise RuntimeError(result.stderr)
    library = ctypes.CDLL(str((output / 'oracle.so').resolve()))
    library.raw_pac.argtypes = [ctypes.c_uint64] * 4 + [ctypes.c_int]
    library.sign_ptr.argtypes = [ctypes.c_uint64] * 4 + [ctypes.c_int] * 2
    library.raw_pac.restype = library.sign_ptr.restype = ctypes.c_uint64
    return library


def check(args):
    oracle = build(args.artifact_root, args.output)
    # Public, synthetic patterns; no runtime key is read or logged.
    vectors = [(0, 0, 0, 0), (MASK, MASK, MASK, MASK),
               (B + 0x1b1c8, 0xa51f, 0x0123456789abcdef, 0xfedcba9876543210),
               (B + 0x1cb00, 0x7e51, 1, 0), (0x1234, 7, 0, 1 << 63),
               (0x7fffffffffff, MASK, 0xaaaaaaaaaaaaaaaa, 0x5555555555555555),
               (0xffff800000000000, 0, 0, MASK), (0, MASK, MASK, 0)]
    rows = []
    for algorithm in ('qarma5', 'qarma3'):
        for pointer, modifier, lo, hi in vectors:
            raw = compute(pointer, modifier, lo, hi, algorithm=algorithm)
            assert raw == oracle.raw_pac(pointer, modifier, lo, hi, algorithm == 'qarma3')
            for version in ('base', 'v2'):
                signed = sign_canonical48(pointer, modifier, lo, hi, algorithm=algorithm, version=version)
                assert signed == oracle.sign_ptr(pointer, modifier, lo, hi, algorithm == 'qarma3', 2 if version == 'v2' else 0)
                assert signed & ((1 << 48) - 1) == pointer & ((1 << 48) - 1)
                assert signed & (1 << 55) == pointer & (1 << 55)
                rows.append(dict(algorithm=algorithm, version=version, pointer=hex(pointer), modifier=hex(modifier), raw=hex(raw), signed=hex(signed)))
    # Missing context is a real stop, not an implicit algorithm or key choice.
    class Bus:
        code = {B + 0x1b378: bytes.fromhex('3002c1da')}
    class Reject:
        def operation(self, *args): raise KeyError('no architecture input')
    try:
        PACIAArch(Reject(), Bus()).operation(B + 0x1b378, 0xdac10230, B + 0x1b1c8, 0xa51f)
    except KeyError as exc:
        assert exc.args[0][0] == 'NEED_EXPLICIT_PACIA_CONTEXT'
    else:
        raise AssertionError('unknown PACIA context was accepted')
    report = dict(result='PASS', comparisons=len(rows), raw_primitive_comparisons=16,
                  rows=rows, source='unmodified QEMU9.2 QARMA and pauth_addpac bodies; explicit VA48/TBIoff feature stubs',
                  scope='software algorithm/configuration comparison; no Apple algorithm or real key binding')
    (args.output / 'checks.json').write_text(json.dumps(report, indent=2))
    print(json.dumps(dict(result='PASS', addpac_comparisons=len(rows), raw_comparisons=16, unknown_context='rejected')))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    check(parser.parse_args())
