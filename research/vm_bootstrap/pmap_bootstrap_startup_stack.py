"""Bind stack_init itself and its actual compiler storage/string declarations."""
from __future__ import annotations

from pmap_bootstrap_cpu_selection_check import B, boot, save, section

ENTRY, RETURN = B + 0x8052C14, B + 0x8730CF4
SIZE, ADDRESS_MASK, KERNEL_MASK = B + 0x7A8CB00, B + 0x79D2F80, B + 0x79D2F88
NAME = B + 0x70502E9
# A pre-existing live byte in these ranges wins over a static declaration.
# Fill absent backing only; stack_init performs its own actual publications.
MUTABLE_STORAGE = ((SIZE, 8), (ADDRESS_MASK, 16))


def bind(k, out):
    """Return (words, decoded, cold). The caller supplies the shared parser.

    For mutable globals, merge cold with setdefault, retaining existing live
    bytes and typed origins. For the immutable name, require existing bytes
    to agree with the KC. BootArgs and callback stack bytes come from the live
    caller and are never supplied by this binding.
    """
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, source = boot.dt.vr.source(k, [ENTRY])
    assert len(words) == 69 and max(words) == B + 0x8052D24
    name = b"kernel_stack_pages\0"
    cold, declarations = {}, []
    for address, size, role in (
        (SIZE, 8, "mutable kernel_stack_size compiler declaration"),
        (ADDRESS_MASK, 16, "mutable stack_addr_mask and kernel_stack_mask compiler declarations"),
        (NAME, len(name), "immutable kernel_stack_pages bootarg name"),
    ):
        data, proof = section(k, address, size)
        if address == NAME:
            assert data == name
        cold.update(enumerate(data, address))
        declarations.append(dict(address=address, data=data.hex(), source=proof, role=role))
    save(out / "stack-source.json", dict(
        build="21G93", entry=ENTRY, runtime_return="inherited caller X30, normally K+8730CF4",
        public="osfmk/kern/stack.c:77..79,96..131", functions=source["functions"],
        declarations=declarations, mutable_storage=MUTABLE_STORAGE,
        mutable_overlap_policy="retain existing live bytes and typed origins; fill missing backing from the static declaration only",
        immutable_overlap_policy="existing name bytes must equal the actual KC bytes",
        inherited_dependencies=dict(parser=B + 0x870136C, BootArgs_pointer=B + 0x7AD5568),
        external_boundary=dict(panic=B + 0x872D078, setup="real overflow/alignment setup retained"),
        normal_outputs=dict(kernel_stack_size="0x4000", stack_addr_mask="0x3fff", kernel_stack_mask="0xffffffffffffc000", X0=0, NZCV=4),
        words=[[pc, value.hex(), *decoded[pc]] for pc, value in sorted(words.items())]))
    return words, decoded, cold
