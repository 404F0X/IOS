"""Only the new selector cases. The previous six locator checks are untouched."""
import unittest

from selector import select_h16, select_revision


class SelectorTests(unittest.TestCase):
    def test_revision_routes_and_default(self):
        # Expected blobs from the actual factory blocks and constructor links.
        cases = {0xC: 0x155620, 0xD: 0x155620, 0xE: 0x14D370, 0x10: 0x14D370,
            0x15: 0x15C320, 0x1A: 0x199800, 0x1C: 0x1B2430, 0x134: 0x173360,
            0x144: 0x185A60, 0x198: 0x1BB2A0, 0x1A0: 0x1A3A40,
            0x1A1: 0x1A3A40, 0x1A8: 0x1638B0}
        for revision, blob in cases.items():
            with self.subTest(revision=hex(revision)):
                self.assertEqual(select_revision(revision)["firmware_file_offset"], blob)
        for revision in (0, 0xF, 0x12C, 0x12D, 0x148, 0x190, 0x194, 0xFFFFFFFF):
            with self.subTest(revision=hex(revision)):
                result = select_revision(revision)
                self.assertEqual(result["status"], "no_new_firmware_constructor")
                self.assertNotIn("firmware_file_offset", result)

    def test_target_dt_alone_requires_runtime_inputs(self):
        result = select_h16(bytes.fromhex("04000000"), b"H16\0")
        self.assertEqual(result["status"], "needs_runtime_input")
        self.assertEqual(result["possible_final_revisions"], [0x198, 0x1A0, 0x1A1])
        self.assertNotIn("firmware_file_offset", result)

    def test_h16_mmio_and_x25_refinement(self):
        for raw, address, revision in [(8, None, 0x198), (0xABCDE008, None, 0x198),
                (0x10, 0x3A0000000, 0x1A0), (0x10, 0x280000000, 0x1A1),
                (0xCAFE0010, 0x1A0000000, 0x198)]:
            with self.subTest(raw=raw, address=address):
                result = select_h16(b"\4", b"H16\0", mmio_word=raw, map_getter_x25=address)
                self.assertEqual(result["final_revision"], revision)
                self.assertFalse(result["mmio_reads_executed"])
        self.assertEqual(select_h16(b"\4", b"H16", mmio_word=0x10)["required"], ["map_getter_x25"])

    def test_known_nonspecial_x25_does_not_invent_mmio(self):
        result = select_h16(b"\4", b"H16", map_getter_x25=0x1A0000000)
        self.assertEqual(result["final_revision"], 0x198)
        self.assertIsNone(result["mmio_word"])
        self.assertEqual(result["actual_init_still_requires_mmio_reads"], [0x1100000, 0x1100004])

    def test_unsupported_or_missing_inputs_do_not_default(self):
        self.assertEqual(select_h16(b"\3", b"H16")["status"], "producer_outside_h16_scope")
        for avd, soc in [(b"", b"H16"), (b"\4", b"H1")]:
            with self.assertRaises(ValueError):
                select_h16(avd, soc)
        for value in (None, -1, 1 << 32):
            with self.assertRaises(ValueError):
                select_revision(value)
        with self.assertRaises(ValueError):
            select_h16(b"\4", b"H16", mmio_word=1 << 32)


if __name__ == "__main__":
    unittest.main()
