"""State-independent seed/crypto inputs for another caller's own live Bus.

This module imports no VM checkpoints, RAM, architecture objects or PAC tokens.
It produces an explicit LAB input object and exports original target words.
Actual Args publication, entropy consumption, hashing and DRBG remain guest code.
"""
import json,pathlib,re

KERNEL=0xfffffe0000000000
COPY_ENTRY=KERNEL+0x814f6f8
COPY_END=KERNEL+0x814f718
COUNTER_PC=KERNEL+0x8138544


def lab_entropy_args(entropy):
    """Explicit0x188B LAB ABI; reserved/other fields are caller-specified zero.

    This object is independent entropy input, not a75e14 constructor result.
    An all-zero entropy input remains zero; target null-count policy decides it.
    """
    if not isinstance(entropy,bytes)or len(entropy)!=64:raise ValueError('64B entropy required')
    source=bytearray(0x188)
    source[0x6c:0xb4]=b'randseed'+entropy
    source[0xb8:0xc0]=(72).to_bytes(8,'little')
    return bytes(source)


def core_words(run_root):
    """Crypto/early_random/copy words only, excluding retained VM/APFS bodies."""
    receipt=json.loads((pathlib.Path(run_root)/'source-receipt.json').read_text())
    selected={}
    for fn in receipt['functions']:
        for row in fn['words']:
            pc=int(row[0],16);off=pc-KERNEL
            if(fn['name'].startswith('seed_crypto_')or
               0x81383c4<=off<0x81386e8 or 0x814f6f8<=off<0x814f718 or
               0x7fc021c<=off<0x7fc0284 or 0x7fc0a50<=off<0x7fc0c00):
                selected[pc]=bytes.fromhex(row[1])
    return selected


def core_cases(run_root):
    wanted=core_words(run_root)
    return [line for line in(pathlib.Path(run_root)/'lifted.inc').read_text().splitlines()
        if (match:=re.match(r'case (0x[0-9a-f]+)ULL:',line))and int(match[1],16)in wanted]


def crypto_fixup_fields(kernel=KERNEL):
    """Loader relocations required in an inherited anonymous image page.

    Resolve using the recipient image's own decoded immutable fixups and PAC
    service.79c4000 is __chkstk's full-field-address BLRAA modifier (diversity0).
    Digest callbacks79d8420/28 use the standard addr-diversified type modifiers.
    The existing digest-init IV rebase79d8418 is also needed if still raw.
    """
    return tuple(kernel+off for off in(0x79d8418,0x79d8420,0x79d8428,0x79c4000))
