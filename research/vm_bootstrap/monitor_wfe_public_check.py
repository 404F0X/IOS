"""Compile the pinned public XNU WFE configuration and boot argument parser."""
import ctypes as C
from pathlib import Path
import subprocess
import tempfile


HERE=Path(__file__).resolve().parent
PUBLIC=HERE.parents[2]/'recovered-artifacts/sources/xnu-xnu-10063.141.1'


def build(tmp):
    parser=(PUBLIC/'pexpert/gen/bootargs.c').read_text()
    machine=(PUBLIC/'osfmk/arm64/machine_routines.c').read_text()
    # Keep both original function bodies intact. Host shims supply the
    # ordinary global clock field, bit scan and boot command source.
    argument_source=(parser[parser.index('typedef boolean_t (*argsep_func_t)'):
                            parser.index('boolean_t\nPE_parse_boot_argn(')]
                     +parser[parser.index('static boolean_t\nisargsep(char c)'):
                             parser.index('boolean_t\nPE_imgsrc_mount_supported(')])
    configure=machine[machine.index('void\nwfe_timeout_configure(void)'):
                      machine.index('boolean_t\nml_delay_should_spin(')]
    source=Path(tmp)/'public-wfe.c'
    source.write_text('''#include <stdint.h>
#include <stddef.h>
#include <string.h>
#undef __x86_64__
typedef int boolean_t;
#define TRUE 1
#define FALSE 0
#define USEC_PER_SEC 1000000ULL
''' +argument_source+'''
static char *command;
static uint32_t arm64_eventi;
static struct { uint64_t timebase_frequency_hz; } gPEClockFrequencyInfo;
static int flsll(uint64_t value) {
    return value ? 64 - __builtin_clzll(value) : 0;
}
static boolean_t PE_parse_boot_argn(const char *key, void *out, unsigned size) {
    return PE_parse_boot_argn_internal(command, key, out, size, FALSE);
}
''' +configure+'''
uint64_t public_wfe_events(char *line) {
    uint64_t events = 0;
    if (!PE_parse_boot_argn_internal(line, "wfe_events_sec", &events, 8, FALSE))
        return USEC_PER_SEC;
    if (!events) return 1;
    return events > USEC_PER_SEC ? USEC_PER_SEC : events;
}
int public_wfe_checked(char *line, uint64_t hz, uint32_t *result) {
    uint64_t ticks = hz / public_wfe_events(line);
    /* The untouched public expression uses signed int 1 << bit_index.
     * Call it only where its shift and subtraction have defined C values. */
    if (!ticks || ticks >= (1ULL << 31)) return 1;
    command = line;
    gPEClockFrequencyInfo.timebase_frequency_hz = hz;
    arm64_eventi = UINT32_MAX;
    wfe_timeout_configure();
    *result = arm64_eventi;
    return 0;
}
''')
    library=Path(tmp)/'public-wfe.so'
    subprocess.run(['gcc','-std=c11','-O2','-fPIC','-shared',
                    '-fsanitize=undefined','-fno-sanitize-recover=undefined',
                    str(source),'-o',str(library)],check=True)
    lib=C.CDLL(str(library))
    lib.public_wfe_events.argtypes=[C.c_char_p]
    lib.public_wfe_events.restype=C.c_uint64
    lib.public_wfe_checked.argtypes=[C.c_char_p,C.c_uint64,C.POINTER(C.c_uint32)]
    lib.public_wfe_checked.restype=C.c_int
    return lib


def compare(lib,line:bytes,hz:int):
    """Return public arm64_eventi after checking its defined-domain arithmetic.

    The original C is not called for zero ticks or a signed-int shift of 31
    or more. These inputs raise ValueError so callers can keep their native
    machine-word studies separate from this public C reference.
    """
    if not isinstance(line,bytes) or b'\0' in line or len(line)>=1024:
        raise ValueError('expected a complete boot command shorter than 1024 bytes')
    if not isinstance(hz,int) or not 0<=hz<1<<64:
        raise ValueError('expected an unsigned 64-bit frequency')
    events=lib.public_wfe_events(line)
    ticks=hz//events
    if not 0<ticks<1<<31:
        raise ValueError('public WFE C expression is outside its defined shift range')
    # Ceiling log2(ticks), followed by the falling-edge bit adjustment.
    expected=max(0,(ticks-1).bit_length()-1)
    result=C.c_uint32()
    status=lib.public_wfe_checked(line,hz,C.byref(result))
    assert status==0 and result.value==expected,('public WFE',hz,events,status,result.value,expected)
    return result.value


def cases():
    rates=(1000000,19200000,24000000,25000000,48000000,100000000)
    lines=(b'',b'wfe_events_sec=0',b'wfe_events_sec=1',b'wfe_events_sec=1000',
           b'wfe_events_sec=375000',b'wfe_events_sec=750000',b'wfe_events_sec=1000000',
           b'wfe_events_sec=2000000',b'wfe_events_sec=0x1000',
           b'wfe_events_sec=1000 wfe_events_sec=500000')
    for hz in rates:
        for line in lines:
            yield line,hz
    # Deliberate exact powers, adjacent non-powers and the safe upper edge.
    for ticks in (1,2,3,4,7,8,9,16,17,24,32,33,1<<30,(1<<30)+1,(1<<31)-1):
        yield b'wfe_events_sec=1',ticks


def controls(lib):
    checked=0
    for line,hz in cases():
        compare(lib,line,hz)
        checked+=1
    assert compare(lib,b'',24000000)==4
    rejected=0
    for hz,line in ((0,b''),(999999,b''),(1<<31,b'wfe_events_sec=1')):
        try:
            compare(lib,line,hz)
        except ValueError:
            rejected+=1
        else:
            raise AssertionError('undefined public C input was accepted')
    return checked,rejected


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        checked,rejected=controls(build(tmp))
    print('PASS_PUBLIC_WFE_CONFIGURATION',checked,'UNDEFINED_INPUTS_REJECTED',rejected,flush=True)
