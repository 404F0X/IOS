"""Real SPTMArgs metadata export, staged after required loader queries.

The complete75e14 constructor words are admitted. The new executable case
starts at76024 with its three live address registers explicitly declared;
it consumes the existing88770 RAM and stops at the real CNTVCTSS instruction.
The dense16-byte rows stay SPTM-owned; XNU receives their read-only ABI pointer.
"""
from .boot_layout import BootLayoutArch,B,resume
from .shared_export_words import WORDS,FUNCTION_ENTRIES

ENTRY=B+0x76024
BOUNDARY=B+0x760f0
ARGS=B+0xa5018

# (Args offset, width, original store, source global or constant, description)
FIELDS=(
    (0xc0,1,0x7602c,0x58220,'sk_bootstrapped'),
    (0x68,4,0x76038,0x59328,'boot scalar'),
    (0xc8,8,0x76044,0x9c020,'CPU count pointer'),
    (0xc4,4,0x76048,None,'zero'),
    (0xd0,4,0x76050,None,'libsptm metadata ABI version3'),
    (0xd8,8,0x76064,0xa5a58,'region count pointer'),
    (0xe0,8,0x76064,0xa5a60,'24-byte region rows pointer'),
    (0xe8,8,0x76074,0x5bb40,'dense physical start'),
    (0xf0,8,0x76074,0x5bb48,'dense physical end, exclusive'),
    (0xf8,8,0x76084,0x59228,'mapped virtual start'),
    (0x100,8,0x76084,0xa5e20,'mapped virtual end, exclusive'),
    (0x108,8,0x76098,0x5bb30,'stage1 root physical address'),
    (0x110,8,0x76098,0x594e0,'SPTM-owned dense16-byte frame rows pointer'),
    (0x128,4,0x760ac,0x594c8,'sparse frame row count'),
    (0x130,8,0x760c0,0x594d0,'sparse16-byte frame rows pointer'),
    (0x138,8,0x760c0,0x59130,'IO range rows pointer'),
    (0x140,4,0x760cc,0x59138,'IO range row count'),
    (0x118,8,0x760d8,0x5c758,'exported constant object pointer'),
    (0x120,8,0x760d8,None,'zero'),
    (0x148,8,0x760e4,0x9c014,'exported lock object pointer'),
    (0x150,8,0x760e4,0x59280,'exported ten-entry table pointer'),
    (0x158,4,0x760ec,None,'ten-entry table count'),
)


class SharedExportArch(BootLayoutArch):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.code_words=dict(self.code_words);self.code_words.update(WORDS)
        self.function_entries=tuple(sorted(set(self.function_entries)|set(FUNCTION_ENTRIES)))

