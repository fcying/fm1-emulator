# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic single-CPU guests for the opt-in host service mailbox."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from support import ENTRY, INSPECTION, Guest, guest_state, run_guest

OPEN, CLOSE, WRITE, READ, SEEK, GET_CMDLINE, EXIT = 1, 2, 5, 6, 10, 0x15, 0x20
SRAM_END = 0x01c80000
XIP_END = 0x020fc000
WORK = 0x04000000
COUNTER = 0x04b00000
MAILBOX = COUNTER + 4
PATH = WORK + 0x1000
BUFFER = INSPECTION + 0x100
ERROR = 0xffffffff


def word(data):
    return int.from_bytes(data, "little")


class HostGuest(Guest):
    """r2 points to the request, r3 to observations, r4 holds an OPEN result."""

    def __init__(self, request=WORK):
        super().__init__()
        self.request = request
        self.literal(2, request)
        self.literal(3, INSPECTION)
        self.slots = 0

    def put(self, address, data):
        for offset in range(0, len(data), 4):
            self.write(address + offset, word(data[offset:offset + 4]))

    def record(self, address):
        assert self.slots < 12
        self.literal(1, address)
        self.load(0, 1)
        self.store(0, 3, self.slots * 4)
        self.slots += 1

    def call(self, op, a=0, b=0, c=0, *, record=True):
        for i, value in enumerate((op, a, b, c)):
            if value is None:  # use the guest's saved handle
                self.store(4, 2, i * 4)
            else:
                self.literal(0, value)
                self.store(0, 2, i * 4)
        self.write(MAILBOX, self.request)
        if record:
            self.record(self.request)

    def open(self, path):
        name = os.fsencode(path)
        self.put(PATH, name + b"!")  # length, not a terminating NUL
        self.call(OPEN, PATH, len(name))
        self.load(4, 2)


class SemihostTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="fm1-semihost-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.file = self.directory / "input file"
        self.file.write_bytes(b"\x00\xffabcde")
        settings = patch.dict(os.environ, PI32_SEMIHOSTING="1")
        settings.start()
        self.addCleanup(settings.stop)
        for key in list(os.environ):
            if key == "PI32_CMDLINE" or key.startswith(("PI32_BENCH_", "PI32_PRODUCT_")):
                del os.environ[key]

    def results(self, guest):
        state = guest_state(self.directory, guest)
        self.assertEqual(state["pc"], guest.pc)
        return state["inspection"][:guest.slots]

    def test_default_command_line_and_counter_without_tracing(self):
        guest = HostGuest(COUNTER - 16)  # last complete request in work RAM
        guest.write(BUFFER, 0xcccccccc)
        guest.write(BUFFER + 4, 0xcccccccc)
        guest.literal(5, COUNTER)
        guest.load(6, 5)
        start = guest.instructions
        guest.call(GET_CMDLINE, BUFFER + 1, 6)
        guest.load(7, 5)
        delta = guest.instructions - start
        for addr in (BUFFER, BUFFER + 4, guest.request + 4, guest.request + 8,
                     guest.request + 12):
            guest.record(addr)
        state = guest_state(self.directory, guest)
        self.assertEqual(state["pc"], guest.pc)
        self.assertEqual(state["registers"][7] - state["registers"][6], delta)
        self.assertEqual(state["inspection"][:6], [
            5, word(b"\xccgue"), word(b"st\0\xcc"), BUFFER + 1, 6, 0])

    def test_command_line_checks_entire_capacity_before_copy(self):
        os.environ["PI32_CMDLINE"] = "a b"
        guest = HostGuest(SRAM_END - 16)
        guest.write(COUNTER - 4, 0x12345678)
        for capacity in (0, 3, 5, 0xffffffff):
            guest.call(GET_CMDLINE, COUNTER - 4, capacity)
        guest.call(GET_CMDLINE, COUNTER - 4, 4, 1)
        guest.call(GET_CMDLINE, ENTRY, 4)
        guest.call(GET_CMDLINE, MAILBOX, 4)
        guest.record(COUNTER - 4)
        guest.call(GET_CMDLINE, COUNTER - 4, 4)
        guest.record(COUNTER - 4)
        self.assertEqual(self.results(guest), [ERROR] * 7 + [0x12345678, 3, word(b"a b\0")])

    def test_read_seek_short_read_and_eof(self):
        guest = HostGuest()
        guest.open(self.file)
        guest.call(READ, None, BUFFER, 4)
        guest.record(BUFFER)
        guest.call(SEEK, None, -2, 1)
        guest.call(READ, None, BUFFER, 3)
        guest.record(BUFFER)
        guest.call(SEEK, None, -2, 2)
        guest.call(READ, None, BUFFER, 4)
        guest.call(READ, None, BUFFER, 4)
        guest.record(BUFFER)
        guest.call(SEEK, None, 1, 0)
        guest.call(CLOSE, None)
        handle, *results = self.results(guest)
        self.assertGreaterEqual(handle, 3)
        self.assertLess(handle, 1 << 31)
        self.assertEqual(results, [4, word(b"\x00\xffab"), 2, 3, word(b"abcb"),
                                   5, 2, 0, word(b"decb"), 1, 0])

    def test_bad_seeks_do_not_change_position(self):
        guest = HostGuest()
        guest.open(self.file)
        guest.call(SEEK, None, 2, 0)
        for offset, whence in ((-1, 0), (-3, 1), (-8, 2), (0, 3),
                               (0x7fffffff, 1), (0x7fffffff, 2)):
            guest.call(SEEK, None, offset, whence)
        guest.call(SEEK, None, 0, 1)
        guest.call(READ, None, WORK + 4, 4)
        guest.record(WORK + 4)
        self.assertEqual(self.results(guest)[1:], [2] + [ERROR] * 6 + [2, 4, word(b"abcd")])

    def test_private_handles_and_unknown_operation(self):
        guest = HostGuest()
        guest.open(self.file)
        guest.call(WRITE, None, BUFFER, 1)
        guest.call(CLOSE, None)
        guest.call(CLOSE, None)
        guest.call(READ, None, BUFFER, 1)
        guest.call(SEEK, None, 0, 0)
        guest.call(READ, 1, BUFFER, 1)
        guest.call(WRITE, 0, BUFFER, 1)
        guest.call(CLOSE, 2)
        guest.call(READ, 0xffffffff, BUFFER, 1)
        guest.call(0xdeadbeef)
        self.assertEqual(self.results(guest)[1:], [ERROR, 0] + [ERROR] * 8)
        self.assertEqual(self.file.read_bytes(), b"\x00\xffabcde")

    def test_exhaustion_and_slot_reuse(self):
        guest = HostGuest()
        guest.open(self.file)
        size = len(os.fsencode(self.file))
        for _ in range(31):
            guest.call(OPEN, PATH, size, record=False)
        guest.call(OPEN, PATH, size)
        guest.call(CLOSE, None)
        guest.open(self.file)
        guest.call(READ, None, BUFFER, 1)
        first, full, closed, reopened, count = self.results(guest)
        self.assertEqual((full, closed, count), (ERROR, 0, 1))
        self.assertEqual(reopened, first)

    def test_invalid_paths(self):
        guest = HostGuest()
        name = os.fsencode(self.file)
        guest.put(PATH, name + b"\0suffix")
        for length in (0, len(name) + 7, 4096, 0xffffffff):
            guest.call(OPEN, PATH, length)
        guest.call(OPEN, PATH, len(name), 1)
        guest.call(OPEN, MAILBOX, 4)
        guest.call(OPEN, SRAM_END - 1, 2)
        guest.open(self.directory)
        guest.open(self.directory / "missing")
        self.assertEqual(self.results(guest), [ERROR] * 9)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires named pipes")
    def test_fifo_without_writer_is_rejected(self):
        fifo = self.directory / "fifo"
        os.mkfifo(fifo)
        guest = HostGuest()
        guest.open(fifo)
        self.assertEqual(self.results(guest), [ERROR])

    def test_invalid_read_destinations_do_not_consume_input(self):
        guest = HostGuest()
        guest.open(self.file)
        for dest, count in ((MAILBOX, 4), (COUNTER, 4), (COUNTER - 2, 4),
                            (SRAM_END - 1, 2), (ENTRY, 4), (0xfffffffe, 4),
                            (WORK, 0x100001), (BUFFER, 0xffffffff)):
            guest.call(READ, None, dest, count)
        guest.call(READ, None, BUFFER, 0)
        guest.call(READ, None, BUFFER, 4)
        guest.record(BUFFER)
        self.assertEqual(self.results(guest)[1:], [ERROR] * 8 + [0, 4, word(b"\0\xffab")])

    def test_invalid_write_sources(self):
        guest = HostGuest()
        for source, count in ((MAILBOX, 1), (COUNTER - 1, 2), (SRAM_END - 1, 2),
                              (ENTRY - 1, 1), (XIP_END - 1, 2), (0xffffffff, 2),
                              (WORK, 0x100001)):
            guest.call(WRITE, 1, source, count)
        guest.call(WRITE, 1, BUFFER, 0)
        self.assertEqual(self.results(guest), [ERROR] * 7 + [0])

    def test_console_streams_and_xip_source(self):
        guest = HostGuest()
        text = guest.pc + 2  # the next instruction's literal in XIP
        guest.literal(7, word(b"out!"))
        guest.put(BUFFER, b"err!")
        guest.call(WRITE, 1, text, 4)
        guest.call(WRITE, 2, BUFFER, 4)
        result = run_guest(self.directory, guest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("out!"))
        self.assertIn("err!", result.stderr)
        self.assertEqual(json.loads(result.stdout[4:])["inspection"][:2], [4, 4])

    def test_bad_request_has_no_writable_result_word(self):
        for address in (WORK + 1, ENTRY, SRAM_END - 12, COUNTER - 12, MAILBOX, 0xfffffffc):
            with self.subTest(address=hex(address)):
                guest = Guest()
                guest.write(MAILBOX, address)
                result = run_guest(self.directory, guest)
                self.assertGreater(result.returncode, 0)
                self.assertIn("invalid semihost request address", result.stderr)

    def test_exit_uses_low_byte_and_does_not_reach_stop_pc(self):
        guest = HostGuest()
        guest.call(EXIT, 0xffffff25)
        result = run_guest(self.directory, guest)
        self.assertEqual(result.returncode, 0x25, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_mailbox_requires_opt_in(self):
        del os.environ["PI32_SEMIHOSTING"]
        guest = HostGuest(BUFFER)
        guest.call(EXIT, 77)
        result = run_guest(self.directory, guest)
        # An unmapped store may fault, but must not invoke host services.
        self.assertGreaterEqual(result.returncode, 0)
        self.assertNotEqual(result.returncode, 77)
