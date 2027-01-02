"""Offline decoding with pinned, unmodified m1n1 TCR/PTE class definitions.

No target CPU register is supplied or written by this module.  source_root is
the caller-selected extracted m1n1 checkout, not its proxyclient directory.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys
import types

PIN = "1c6e5d8914628250709350418546f6bdc426f8cd"
HASHES = {
    "proxyclient/m1n1/utils.py": "ad0a09d8c0e86dd930f7550d3ad5e930129296c98ffc2f58df2506a421154ad6",
    "proxyclient/m1n1/sysreg.py": "549fb4657ca03e62595cc69d8c55e1f63d07b28035d3be88e64a4339b5d6f97a",
    "proxyclient/m1n1/hw/uat.py": "4a4d0300cd3a4ed4fb3de250866993b0d1e00ec3249f93077a871e69c94f0838",
}


class CommunityMMURegisters:
    """Actual upstream Register64 + TCR/PTE, without hardware imports.

    decoder = CommunityMMURegisters(source_root)
    decoder.decode_tcr(value); decoder.decode_pte(value)
    """

    def __init__(self, source_root):
        root = Path(source_root)
        sources = {}
        for relative, expected in HASHES.items():
            data = (root / relative).read_bytes()
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError(f"pinned source mismatch: {relative}")
            sources[relative] = data

        # sysreg.py performs JSON resource loading; uat.py imports live AGX
        # infrastructure.  Select only their original class ASTs, as the
        # existing community_codec adapter does for SEPMessage.
        name = "_mmu_community_original_utils_" + PIN
        utils = types.ModuleType(name)
        utils.__file__ = str(root / "proxyclient/m1n1/utils.py")
        sys.modules[name] = utils
        exec(compile(sources["proxyclient/m1n1/utils.py"], utils.__file__, "exec"), utils.__dict__)
        self.classes, self.source = {}, {}
        for class_name, relative in (("TCR", "proxyclient/m1n1/sysreg.py"),
                                     ("PTE", "proxyclient/m1n1/hw/uat.py")):
            path = root / relative
            tree = ast.parse(sources[relative], filename=str(path))
            definitions = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == class_name]
            if len(definitions) != 1:
                raise ValueError(f"one original {class_name} definition required")
            definition = definitions[0]
            namespace = {"__name__": "_mmu_original_" + class_name, "Register64": utils.Register64}
            exec(compile(ast.Module(body=[definition], type_ignores=[]), str(path), "exec"), namespace)
            self.classes[class_name] = namespace[class_name]
            self.source[class_name] = dict(project="AsahiLinux/m1n1", commit=PIN, file=relative,
                lines=[definition.lineno, definition.end_lineno], sha256=HASHES[relative],
                url=f"https://github.com/AsahiLinux/m1n1/blob/{PIN}/{relative}#L{definition.lineno}",
                execution="untouched original class AST and full original utils.py")

    @staticmethod
    def _unsigned(value):
        if type(value) is not int or not 0 <= value < 1 << 64:
            raise ValueError("value must be an unsigned 64-bit integer")

    def _decode(self, name, value):
        self._unsigned(value)
        cls = self.classes[name]
        register = cls(value)
        # Retain unnamed bits: callers can decode a raw descriptor without
        # silently turning it into a newly constructed, zero-reserved value.
        known = 0
        for field in cls._fields_list:
            item = getattr(cls, field)
            msb, lsb = (item, item) if isinstance(item, int) else item[:2]
            known |= ((1 << (msb - lsb + 1)) - 1) << lsb
        return register, dict(value=int(register), fields=dict(register.fields),
                              unnamed_bits=value & ~known, source=self.source[name])

    def decode_tcr(self, value):
        """Decode caller-supplied TCR_EL1 bits; no CPU bank is created."""
        register, result = self._decode("TCR", value)
        result["ttbr0_input_address_bits"] = 64 - register.T0SZ
        result["scope"] = "ARM64 TCR_EL1 fields; no target CPU feature or live value inferred"
        return result

    def decode_pte(self, value):
        """Decode a 16KiB UAT descriptor; its level is caller information."""
        register, result = self._decode("PTE", value)
        result.update(address_base=register.offset(), valid=register.valid(),
            granule_bytes=0x4000,
            type_scope="TYPE=1 is a table/page according to translation level; level not supplied",
            permission_scope="OS/access_fw/access_gpu meanings are AGX/gfx-ASC UAT-specific; not ANE permission policy")
        return result


def check_decoder(decoder):
    """Only new adapter inputs; independent assertions do not implement APIs."""
    rows = []
    for parange in range(7):
        value = 0x40008000 | 0x800118 | ((parange & 7) << 32)
        row = decoder.decode_tcr(value)
        fields = row["fields"]
        assert row["value"] == value and fields["IPS"] == parange
        assert fields["TG0"] == 2 and fields["T0SZ"] == 24 and fields["EPD1"] == 1
        assert row["ttbr0_input_address_bits"] == 40
        rows.append(dict(kind="target-formula-TCR", parange_input=parange, **row))

    samples = [0, 0x403, 0x483, 0x12340000 | 0x403, 0x12344000 | 0x483,
               ((1 << 48) - 0x4000) | 0x403, (1 << 63) | 0x403]
    for value in samples:
        row = decoder.decode_pte(value)
        fields = row["fields"]
        assert row["value"] == value and row["address_base"] == value & 0x0000FFFFFFFFC000
        assert fields["VALID"] == value & 1 and fields["TYPE"] == (value >> 1) & 1
        assert fields["AF"] == (value >> 10) & 1 and fields["AP"] == (value >> 6) & 3
        rows.append(dict(kind="explicit-descriptor-bits", **row))
    rejected = 0
    for method in (decoder.decode_tcr, decoder.decode_pte):
        for value in (-1, 1 << 64, True, 1.0, "0x403"):
            try:
                method(value)
            except ValueError:
                rejected += 1
            else:
                raise AssertionError("invalid API input accepted")
    return dict(status="PASS", tcr_formula_inputs=7, descriptor_inputs=len(samples),
                rejected_invalid_inputs=rejected, hardware_objects_created=0,
                cpu_register_writes=0, source_hashes=HASHES, results=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--tcr", action="append", default=[], type=lambda s: int(s, 0))
    parser.add_argument("--pte", action="append", default=[], type=lambda s: int(s, 0))
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    decoder = CommunityMMURegisters(args.source_root)
    result = check_decoder(decoder) if args.check else dict(
        tcr=[decoder.decode_tcr(v) for v in args.tcr],
        pte=[decoder.decode_pte(v) for v in args.pte])
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / ("checks.json" if args.check else "decoded.json")).write_text(
            json.dumps(result, indent=2) + "\n", encoding="utf-8")
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
