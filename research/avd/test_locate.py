"""Focused locator guards; fixtures preserve actual observed target encodings."""
import struct
import unittest

import capstone

from locate import (adjacent_refs, checked, classify, macho,
                    pointer_length_record, thumb_reset, vector_table)


VECTORS = [0x10008000, 0x131, 0x185, 0x189, 0x18d, 0x18d, 0x18d,
           0, 0, 0, 0, 0x18d, 0x18d, 0, 0x18d, 0x18d]
# Target file 0x14d370 + reset 0x130. These bytes are data fixtures, not executed.
RESET = bytes.fromhex("d0b502af46f2047046f20471c1f20000c1f200010a1a"
                      "47f27451c0f20001033121f0030107f0e0f8")
A64_SETUP = bytes.fromhex("a942ff9029c10d91091000f9018003ad0841401108f10111"
                          "089000b9a842ff9000b141fd001400fdfd7b41a9f44fc2a8ff0f5fd6")


class LocatorTests(unittest.TestCase):
    def test_vector_structure_rejects_even_handler_and_reserved_entry(self):
        raw = bytearray(struct.pack("<16I", *VECTORS))
        self.assertEqual(vector_table(raw, 0), VECTORS)
        struct.pack_into("<I", raw, 4, 0x130)
        self.assertIsNone(vector_table(raw, 0))
        struct.pack_into("<I", raw, 4, 0x131)
        struct.pack_into("<I", raw, 7 * 4, 1)
        self.assertIsNone(vector_table(raw, 0))

    def test_string_and_size_alone_never_promote(self):
        self.assertIsNone(vector_table(b"Cortex-M3 FirmwareSize".ljust(64, b"\0"), 0))
        rec = {"declared_size": 0x7574}
        self.assertEqual(classify(VECTORS, rec, {"valid": True}, 0x10000, 0x10000),
                         "unconfirmed_vector_candidate")
        self.assertEqual(classify(VECTORS, None, {}, 0x10000, 0x10000),
                         "unconfirmed_vector_candidate")

    def test_thumb_self_size_independently_matches_descriptor(self):
        blob = bytearray(0x7578)
        blob[0x130:0x130 + len(RESET)] = RESET
        md = capstone.Cs(capstone.CS_ARCH_ARM,
                         capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
        md.detail = True
        good = thumb_reset(blob, 0, 0x7574, VECTORS, md)
        self.assertTrue(good["valid"])
        self.assertTrue(good["matching_size_constant"])
        self.assertFalse(thumb_reset(blob, 0, 0x7578, VECTORS, md)["matching_size_constant"])
        self.assertEqual(classify(VECTORS, {"declared_size": 0x7574}, good, 0x7578, 0x7578),
                         "statically_bounded_cortex_m_firmware")
        self.assertEqual(classify(VECTORS, {"declared_size": 0x7574}, good, 0x7573, 0x7578),
                         "unconfirmed_vector_candidate")

    def test_pointer_metadata_and_base_clobber(self):
        blob = bytearray(0x200)
        blob[:len(A64_SETUP)] = A64_SETUP
        struct.pack_into("<II", blob, 0x100, 0x7574, 0xe30b802e)
        image = {"sections": [{"va": 0xfffffe0007151360, "file_offset": 0x100,
                               "size": 8, "zero_fill": False}]}
        ref = {"file_offset": 0, "pc": 0xfffffe00088fd808, "destination_register": 9}
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = True
        rec, trace = pointer_length_record(blob, image, ref, md)
        self.assertEqual(rec["declared_size"], 0x7574)
        self.assertEqual(rec["metadata_field_offset"], 0x28)
        self.assertEqual(trace[-1]["mnemonic"], "retab")
        blob[12:16] = bytes.fromhex("e00301aa")  # mov x0,x1 invalidates object identity
        self.assertIsNone(pointer_length_record(blob, image, ref, md)[0])

    def test_nonadjacent_address_pair_is_not_guessed(self):
        image = {"sections": [{"executable": True, "zero_fill": False,
            "file_offset": 0, "size": 12, "va": 0xfffffe00088fd808}]}
        code = A64_SETUP[:4] + bytes.fromhex("1f2003d5") + A64_SETUP[4:8]
        self.assertEqual(adjacent_refs(code, image), [])

    def test_bad_ranges_and_truncated_load_commands(self):
        for off, length in [(-1, 1), (0, -1), (3, 2)]:
            with self.assertRaises(ValueError):
                checked(b"1234", off, length)
        raw = struct.pack("<8I", 0xfeedfacf, 0x100000c, 2, 12, 1, 72, 0, 0)
        with self.assertRaises(ValueError):
            macho(raw)


if __name__ == "__main__":
    unittest.main()
