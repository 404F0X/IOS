"""Target-bound startup producer for the ANE thermal-sensor variable view.

XNU 10063.141.1 osfmk/kern/kalloc.c:902-1002,1881-2006 identifies
STARTUP(ZALLOC, THIRD) -> kalloc_init -> view_init_var -> view_parse(VAR)
-> view_copy(VAR, slide=false).  The target inlines mark_processed_var.

This component resumes an existing view_copy cursor, before its flags load.
It neither loads cold flags into RAM nor fabricates a boot caller.  The
real data-view path stops before assign_zone_var, which needs live heap state.
"""
import argparse
import json
from pathlib import Path
import struct
import tempfile

from capstone import Cs, CS_ARCH_ARM64
from initializer_got import loader
from initializer_registry_discover import kernel_functions, original

B = 0xFFFFFE0000000000
VIEW = B + 0x7C2EFC0
FLAGS = VIEW + 0x48
ENTRY = B + 0x872EF88
NEXT = B + 0x872EFEC
ASSIGN_ZONE_VAR = B + 0x872D97C
WINDOWS = ((ENTRY, B + 0x872EFB0), (B + 0x872EFDC, NEXT))

# The first block validates CHANGED/CHANGED2, writes PROCESSED and branches
# around VM views or into the data-only path.  The second prepares the real
# stack-based [view, view+1) pointer interval and heap index 0.
EXPECTED = (
    'a84a40b97f03286a61040054a222019109011132490000b9'
    '68002036080a80520900001488011837',
    'f51700f9e0a30091e11340f902008052',
)


def inspect_target(kernel, artifact_root):
    raw, outer, ane, _, fixups = loader(kernel, artifact_root)
    inner, _ = kernel_functions(raw, outer)
    section = next(s for s in ane['sections'] if s['name'] == '__kalloc_var')
    assert section['va'] <= VIEW < section['va'] + section['size']
    assert (VIEW - section['va']) % 0x50 == 0
    cold = original(raw, ane, VIEW, 0x50)
    cold_flags = struct.unpack_from('<I', cold, 0x48)[0]
    # These are immutable image declarations used to identify which startup
    # branch applies, never bytes to publish as initialized runtime state.
    assert cold_flags == 0x6C and cold[0:8] == bytes.fromhex('0100000010000000')
    assert struct.unpack_from('<Q', cold, 0x38)[0] == 0
    assert fixups[VIEW + 0x10]['target'] == B + 0x731D454
    assert fixups[VIEW + 0x40]['target'] == B + 0x731CB57
    words = []
    decoder = Cs(CS_ARCH_ARM64, 0)
    for (a, z), expected in zip(WINDOWS, EXPECTED):
        code = original(raw, inner, a, z - a)
        assert code.hex() == expected
        words.extend([[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
                      for i in decoder.disasm(code, a)])
    # Verify the actual FILESET caller passes slide=false and the data branch
    # calls the target's zone assignment function with KT_VAR_DATA_HEAP=0.
    assert original(raw, inner, B + 0x872F434, 8).hex() == '040080527cfeff97'
    assert original(raw, inner, NEXT, 4).hex() == '64faff97'
    return dict(
        view=hex(VIEW), flags=hex(FLAGS),
        declaration='site.H11ANEThermalSensorEntry', section_index=5,
        image_declaration_flags=hex(cold_flags),
        startup_flags_or_mask='0x8000', startup_flags_clear_mask='0x0',
        startup_slide=False, signature_hash_reached=False,
        writer=hex(B + 0x872EF9C),
        standalone_mark_processed_var=hex(B + 0x872E9A0),
        generic_hash_writer=hex(B + 0x872EC04),
        generic_slide_writer=hex(B + 0x872EF80),
        startup_function_slot=hex(B + 0xAC6FE60),
        startup_chain=[hex(B + n) for n in
                       (0x872D778, 0x872F144, 0x872F300, 0x872EE28)],
        entry=hex(ENTRY), next_pc=hex(NEXT),
        next_function=hex(ASSIGN_ZONE_VAR), words=words,
        public_source='https://github.com/apple-oss-distributions/xnu/blob/'
                      'xnu-10063.141.1/osfmk/kern/kalloc.c#L902-L1002')


def build(kernel, payload, artifact_root, output):
    """Build only the 14 original startup words; perform no allocation run."""
    import program_variant_build as core
    receipt = inspect_target(kernel, artifact_root)
    # Reuse the existing target-word lifter without persisting a second
    # discovery report.  Its builder requires a JSON input path.
    with tempfile.TemporaryDirectory(prefix='ane-type-view-') as directory:
        discovery = Path(directory) / 'words.json'
        discovery.write_text(json.dumps(receipt))
        core.build(payload, artifact_root,
                   artifact_root / 'reconstruction/firmware-runtime/apfs-vnode-pagein-r77',
                   discovery, output, windows=WINDOWS)


def resume(bus, arch, frame, abi, maps):
    """Continue an actual startup cursor; caller supplies its mapped code/RAM.

    The required cursor has X21=view, W24=KTV_VAR(2), W20=slide(false),
    W27=CHANGED|CHANGED2; SP+0x20 points to SP+0x30.  Those values are set
    by the enclosing target view_copy instructions, not by this function.
    """
    from initializer_got_runtime import run_maps
    if (int(frame.pc) != ENTRY or int(frame.x[21]) != VIEW or
            int(frame.x[24]) != 2 or int(frame.x[20]) != 0 or
            int(frame.x[27]) != 0x60):
        raise ValueError('existing target view_copy(VAR, slide=false) cursor required')
    # No bus.read() fallback: all source bytes must already be live RAM.
    for address in range(FLAGS, FLAGS + 4):
        if address not in bus.bytes:
            raise ValueError('startup view declaration has no live RAM provenance')
    if int.from_bytes(bytes(bus.bytes[a] for a in range(FLAGS, FLAGS + 4)), 'little') != 0x6C:
        raise ValueError('expected the unprocessed target data-only declaration')
    return run_maps(bus, arch, frame, abi, maps, boundary=NEXT)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    args = parser.parse_args()
    result = inspect_target(args.kernel, args.artifact_root)
    print(json.dumps({k: v for k, v in result.items() if k != 'words'}))
