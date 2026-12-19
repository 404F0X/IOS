"""Compare the two AP selector reads with the pinned public XNU parser."""
import ctypes as C
from pathlib import Path
import subprocess
import tempfile

from monitor_cpu_first import Arguments

HERE=Path(__file__).resolve().parent
PUBLIC=HERE.parents[2]/'recovered-artifacts/sources/xnu-xnu-10063.141.1/pexpert/gen/bootargs.c'


def build(tmp):
    # Keep the original public parser, converters and separators intact.
    # Host-only types and the two calls replace the rest of the kernel.
    text=PUBLIC.read_text()
    src=Path(tmp)/'public-parser.c'
    src.write_text('''#include <stdint.h>
#include <string.h>
#undef __x86_64__
typedef int boolean_t;
#define TRUE 1
#define FALSE 0
''' + text[text.index('typedef boolean_t (*argsep_func_t)'):text.index('boolean_t\nPE_parse_boot_argn(')]
        + text[text.index('static boolean_t\nisargsep(char c)'):text.index('boolean_t\nPE_imgsrc_mount_supported(')]
        + '''
int from_source(char *args, uint32_t *limit, uint64_t *mask) {
    int a = PE_parse_boot_argn_internal(args, "cpus", limit, 4, FALSE);
    int b = PE_parse_boot_argn_internal(args, "cpumask", mask, 8, FALSE);
    return a | (b << 1);
}
''')
    path=Path(tmp)/'cpu-options.so'
    subprocess.run(['gcc','-std=c11','-O2','-shared','-fPIC',str(src),
                    str(HERE/'pmap_bootstrap_cpu_selection.c'),'-o',str(path)],check=True)
    lib=C.CDLL(str(path))
    lib.from_source.argtypes=[C.c_char_p,C.POINTER(C.c_uint32),C.POINTER(C.c_uint64)]
    lib.vm_boot_cpu_arguments.argtypes=[C.c_char_p,C.c_size_t,C.POINTER(Arguments)]
    return lib


def compare(lib,line):
    limit,mask=C.c_uint32(10),C.c_uint64(-1)
    present=lib.from_source(line,C.byref(limit),C.byref(mask))
    ours=Arguments()
    assert not lib.vm_boot_cpu_arguments(line,len(line)+1,C.byref(ours))
    assert (ours.limit,ours.mask,ours.command_bytes)==(limit.value,mask.value,len(line))
    assert (ours.limit_present | (ours.mask_present<<1))==present
    return ours


def controls(lib):
    lines=(b'',b'cpus=3',b'cpumask=64',b'cpumask=0',b'cpus=8\tcpumask=0x3C0',
           b'cpus=1 cpus=9',b'cpus2=1 -cpumask=4',b'cpus =3',b'cpumask=0b101',
           b'cpus=010',b'cpumask=-1',b'cpumask=1K',b'cpumask=abc',b'cpus',b'cpus=',
           b'cpumask=4  cpumask=0xff\t',b'cpus=5\tcpus =7',b'cpus=0 cpumask=0')
    for i,line in enumerate(lines):
        try:
            compare(lib,line)
        except AssertionError as exc:
            raise AssertionError(('CPU argument control',i)) from exc
    assert lib.vm_boot_cpu_arguments(b'cpus=3',6,C.byref(Arguments()))==-1
    return len(lines)


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        print('PASS_PUBLIC_CPU_ARGUMENTS',controls(build(tmp)))
