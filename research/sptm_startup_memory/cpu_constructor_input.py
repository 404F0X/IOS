"""Existing89d5c CPU producer on the current boot-layout allocation domain."""
from .boot_layout import BootLayoutArch,B
from .shared_export_words import WORDS as CONSTRUCTOR_WORDS,FUNCTION_ENTRIES
from research.sptm_cpu_entry.entry import CPUEntryArch,CPU_ARRAY,CPU_STRIDE
from research.sptm_cpu_entry.words import WORDS as CPU_WORDS


class CPUConstructorInputArch(BootLayoutArch):
    def __init__(self,*args,register_projection=None,**kwargs):
        super().__init__(*args,**kwargs)
        self.code_words=dict(self.code_words)
        self.code_words.update(CPU_WORDS);self.code_words.update(CONSTRUCTOR_WORDS)
        self.function_entries=tuple(sorted(set(self.function_entries)|set(FUNCTION_ENTRIES)|{0x89d5c}))
        self.register_projection=register_projection
        self.pending_half=[]

    target_mrs=CPUEntryArch.target_mrs
    _project=CPUEntryArch._project
    atomic_set_half=CPUEntryArch.atomic_set_half


ENTRY=B+0x896b8       # actual MOV W0,0; BL89d5c
CPU_REGISTER_READ=B+0x89e4c
CONSTRUCTOR=B+0x75e14
