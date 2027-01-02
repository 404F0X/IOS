"""SPTM bootstrap allocator on the existing live startup Frame and ordered RAM."""
from research.sptm import startup
from .words import WORDS
from .unmap import UnmapMixin

B = startup.B


class AllocationArch(UnmapMixin, startup.StartupArch):
    # 6b9e0 bzero shares its tail with 6ba50 memset. Only bzero is admitted as
    # an entry here; its PAC frame remains the owner of the shared return.
    function_entries = (0x602cc, 0x6b9e0, 0x6be10, 0x75cc8, 0x76300,
                        0x86c4c, 0x87100, 0x87334, 0x877a8, 0x87b68,
                        0x884c8, 0x89ed8, 0x8b044, 0x8c08c)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.code_words = dict(self.code_words)
        self.code_words.update(WORDS)


def resume(route, token, *, return_pc=None, limit=150000):
    """Resume the supplied PC without assigning arguments, pointers or results."""
    return startup.execute(route, token, route.s['pc']-B,
                           return_pc=return_pc, limit=limit)
