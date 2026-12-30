# SPDX-License-Identifier: GPL-2.0-or-later
"""Launch a trusted pi32v2 bare-metal image with opt-in console and read-only file I/O."""
import argparse
import os
import shlex
from pathlib import Path
import subprocess
import sys
import tempfile


def make_image(tools, elf, image):
    """The vendor objcopy accepts only one section per invocation."""
    symbols = subprocess.check_output([tools / 'nm', elf], text=True)
    addresses = {}
    for line in symbols.splitlines():
        fields = line.split()
        if len(fields) == 3:
            addresses[fields[2]] = int(fields[0], 16)
    if addresses['_start'] != 0x02000120:
        raise ValueError('expected the fm1-poc guest linker script')
    subprocess.run([tools / 'objcopy', '-O', 'binary', '-j', '.text', elf, image], check=True)
    if image.stat().st_size != addresses['__data_load'] - addresses['_start']:
        raise ValueError('text size does not match data load address')
    length = addresses['__data_end'] - addresses['__data_start']
    if length:
        with tempfile.TemporaryDirectory(dir=image.parent) as temp:
            data = Path(temp) / 'data.bin'
            subprocess.run([tools / 'objcopy', '-O', 'binary', '-j', '.data', elf, data], check=True)
            if data.stat().st_size != length:
                raise ValueError('incomplete data section')
            with image.open('ab') as dst:
                dst.write(data.read_bytes())
    return addresses


def run(emulator, image, argv, *, limit, output=None, timeout=None, markers=None, trace=None):
    """Run with the caller's working directory. Only explicitly requested hooks are active."""
    if not argv:
        raise ValueError('expected a guest program name')
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(('PI32_', 'FM1_POC_'))}
    env.update(PI32_SEMIHOSTING='1', PI32_CMDLINE=shlex.join(argv),
               FM1_POC_MAX_INSTRUCTIONS=str(limit))
    if markers:
        if not trace:
            raise ValueError('missing trace destination')
        env.update(PI32_BENCH_TRACE=str(trace),
                   PI32_BENCH_MARKERS=','.join(f'{k}:{pc:x}' for k, pc in markers.items()))
    return subprocess.run([emulator, '--qemu', '-M', 'fm1-poc', '-accel', 'tcg,thread=single',
                           '-icount', 'shift=3,align=off,sleep=off', '-display', 'none',
                           '-serial', 'none', '-monitor', 'none', '-nodefaults', '-no-user-config',
                           '-kernel', image, '-append', 'diag'], env=env, timeout=timeout,
                          stdout=output, stderr=subprocess.STDOUT if output else None).returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--emulator', type=Path, required=True)
    parser.add_argument('--tools', type=Path, help='vendor bin directory for ELF input')
    parser.add_argument('--limit', type=int, default=1000000000)
    parser.add_argument('program', type=Path)
    parser.add_argument('args', nargs=argparse.REMAINDER)
    options = parser.parse_args()
    program = options.program
    argv = [program.name, *options.args]
    if not options.tools:
        return run(options.emulator, program, argv, limit=options.limit)
    with tempfile.TemporaryDirectory() as temp:
        image = Path(temp) / 'guest.bin'
        make_image(options.tools, program, image)
        return run(options.emulator, image, argv, limit=options.limit)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f'pi32v2 guest: {exc}')
