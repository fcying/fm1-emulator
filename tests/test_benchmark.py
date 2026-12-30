# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic single-CPU packet trace and result window checks."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from support import INSPECTION, ROOT, Guest, guest_state, run_guest


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        directory = ROOT / ".cache/tests"
        directory.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=directory)
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.trace = self.directory / "trace"

    def test_trace_omits_markers_and_exports_little_endian_words(self):
        guest = Guest()
        guest.write(INSPECTION, 0x12345678)
        guest.write(INSPECTION + 16380, 0x89abcdef)
        markers = []
        expected = []
        for stage in ("extract", "match", "release"):
            markers.append(f"{guest.pc:x}")
            guest.add(3, 1)
            expected.extend([f"@ 0.{stage}", f"{guest.pc:x} 1 1"])
            guest.add(4, 1)
        markers.append(f"{guest.pc:x}")
        guest.add(3, 1)
        result = self.directory / "result.bin"
        with patch.dict("os.environ", PI32_BENCH_MARKERS=":".join(markers),
                        PI32_BENCH_TRACE=str(self.trace), PI32_BENCH_RESULT=str(result)):
            state = guest_state(self.directory, guest)
        self.assertEqual(state["instructions"], guest.instructions)
        self.assertEqual(self.trace.read_text().splitlines(), expected)
        data = result.read_bytes()
        self.assertEqual(data[:4], bytes.fromhex("78563412"))
        self.assertEqual(data[16380:], bytes.fromhex("efcdab89"))

    def product_settings(self, markers):
        image = self.directory / "input"
        image.write_bytes(b"OK\n\0")
        self.log = self.directory / "log"
        return patch.dict("os.environ", PI32_PRODUCT_INPUT=str(image), PI32_PRODUCT_LOG=str(self.log),
                          PI32_BENCH_MARKERS=markers, PI32_BENCH_TRACE=str(self.trace))

    def test_product_log_and_flash_exclusion(self):
        guest = Guest()
        guest.literal(0, 0x05000000)  # input ROM
        guest.literal(1, 0x04a00000)  # log window
        guest.literal(2, 0x04b00000)  # packet counter
        guest.literal(5, 0)
        guest.load(3, 2)
        begin = guest.pc
        guest.load(4, 0)
        skip = guest.pc
        guest.add(5, 1)
        guest.add(5, 1)
        resume = guest.pc
        guest.store(4, 1)
        end = guest.pc
        guest.load(6, 2)
        markers = (f"Begin:{begin:x},!read:{begin:x},+read:{skip:x},"
                   f"-read:{resume:x},End:{end:x}")
        with self.product_settings(markers):
            state = guest_state(self.directory, guest)
        self.assertEqual(self.log.read_bytes(), b"OK\n")
        self.assertEqual(state["registers"][5], 2)
        self.assertEqual(state["registers"][6] - state["registers"][3], 5)
        self.assertEqual(self.trace.read_text().splitlines(), [
            "@Begin 0", "@!read 0", f"{resume:x} 1 0", f"{begin:x} 1 0", "@End 2"])

    def test_mismatched_flash_markers_fault(self):
        guest = Guest()
        begin = guest.pc
        guest.add(3, 1)
        guest.add(3, 1)
        with self.product_settings(f"Begin:{begin:x},+read:{begin:x},-write:{begin + 2:x}"):
            result = run_guest(self.directory, guest)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unpaired product Flash markers", result.stderr)
