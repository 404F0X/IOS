"""Actual enclosing73638 caller, resource-copy helper and88770 call sites."""
from .boot_layout import BootLayoutArch
from .boot_caller_words import WORDS,FUNCTION_ENTRIES


class BootCallerArch(BootLayoutArch):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.code_words=dict(self.code_words);self.code_words.update(WORDS)
        self.function_entries=tuple(sorted(set(self.function_entries)|set(FUNCTION_ENTRIES)))
