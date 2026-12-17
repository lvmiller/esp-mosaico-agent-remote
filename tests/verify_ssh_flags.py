"""Check the numeric getnameinfo ABI with both components' actual S31 build flags."""
import json
from pathlib import Path
import shlex
import struct
import subprocess
import sys
import tempfile


def numeric_flags(commands, component, source):
    unit, = (c for c in commands if component in Path(c['file']).parts and Path(c['file']).name == source)
    # Include the actual translation unit so private port headers and forced
    # includes take effect in the same order as for the firmware.
    args = shlex.split(unit['command'])
    probe = b'''__attribute__((used, section(".numeric_flags")))
                const unsigned int numeric_flags[] = {NI_NUMERICHOST, NI_NUMERICSERV};'''
    with tempfile.TemporaryDirectory() as temp:
        obj = Path(temp) / 'flags.o'
        raw = Path(temp) / 'flags.bin'
        subprocess.run(args[:args.index('-o')] + ['-include', unit['file'], '-x', 'c', '-c', '-', '-o', obj],
                       cwd=unit['directory'], input=probe, check=True)
        subprocess.run(['riscv32-esp-elf-objcopy', '-O', 'binary', '--only-section=.numeric_flags', obj, raw],
                       check=True)
        return struct.unpack('<II', raw.read_bytes())


def verify(build):
    commands = json.loads((build / 'compile_commands.json').read_text())
    caller = numeric_flags(commands, 'david-cermak__libssh', 'connect.c')
    provider = numeric_flags(commands, 'espressif__sock_utils', 'getnameinfo.c')
    if caller != provider:
        raise SystemExit(f'getnameinfo flag mismatch (host, service): libssh={caller}, sock_utils={provider}')
    print(f'{build.name}: libssh and sock_utils agree on numeric host/service flags {caller}')


if __name__ == '__main__':
    verify(Path(sys.argv[1]))
