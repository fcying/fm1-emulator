# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic single-CPU packet trace and result window checks."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from support import INSPECTION, ROOT, Guest, guest_state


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
