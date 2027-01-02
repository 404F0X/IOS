"""Exact additional architectural sites for the target selector and restore."""
from dataclasses import dataclass
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ane_exception.architecture import EL1State


@dataclass
class SwitchState(EL1State):
    cntpct_el0: int | None = None
    contextidr_el1: int = 0

    def operation(self, pc, word, a, b):
        before = self.daif
        if (pc, word) in ((0x9466C, 0xD53B4228), (0xA4E40, 0xD53B4228),
                           (0xA4E24, 0xD53B4228)):
            result = self.daif
        elif (pc, word) == (0x94670, 0xD50342DF):
            self.daif |= 0x80
            result = 0
        elif (pc, word) == (0x94708, 0xD50342FF):
            self.daif &= ~0x80
            result = 0
        elif (pc, word) == (0x94818, 0xD50344FF):
            self.daif &= ~0x100
            result = 0
        elif (pc, word) in ((0xA4E44, 0xD50341DF), (0xA4E84, 0xD50341DF)):
            self.daif |= 0x40
            result = 0
        elif (pc, word) == (0xA4E30, 0xD50341FF):
            self.daif &= ~0x40
            result = 0
        elif (pc, word) == (0x94644, 0xD53BE028):
            if self.cntpct_el0 is None:
                raise KeyError('explicit CNTPCT_EL0 sample is required')
            result = self.cntpct_el0
        elif (pc, word) == (0x948AC, 0xD51BD075):
            self.tpidrro_el0 = a
            result = 0
        elif (pc, word) == (0x948BC, 0xD518D028):
            self.contextidr_el1 = a
            result = 0
        elif (pc, word) == (0x92C90, 0xD53BD061):
            result = self.tpidrro_el0
        else:
            writes = {(0x92CA4, 0xD5181042): 'cpacr_el1',
                      (0x92CF0, 0xD51B4403): 'fpcr',
                      (0x92CF4, 0xD51B4422): 'fpsr',
                      (0x92D00, 0xD5184025): 'elr_el1',
                      (0x92D04, 0xD5184003): 'spsr_el1',
                      (0x92D14, 0xD5184102): 'sp_el0'}
            field = writes.get((pc, word))
            if field is None:
                return super().operation(pc, word, a, b)
            setattr(self, field, a)
            result = 0
        self.operations.append(dict(pc=hex(pc), word=hex(word), a=hex(a), b=hex(b),
                                    result=hex(result), daif_before=hex(before),
                                    daif_after=hex(self.daif)))
        return result
