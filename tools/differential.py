"""Compares this shard with the independent Python package `hpack`.

    crystal build --release tools/differential.cr -o bin/differential
    pip install -r tools/requirements.txt
    python tools/differential.py bin/differential [--connections N] [--seed N]

Checks, each failing on any difference or if nothing was compared:
1. Python decodes what the Crystal encoder produces.
2. Crystal decodes what the Python encoder produces.
3. Both accept or reject the same damaged blocks, with the same fields.
"""

import argparse
import importlib.metadata
import pathlib
import random
import subprocess
import sys

from hpack import Decoder, Encoder, HPACKError
from hpack.struct import HeaderTuple, NeverIndexedHeaderTuple

INITIAL_TABLE_SIZE = 4096
TABLE_SIZES = [0, 40, 100, 300, 4096]


def check_version():
    requirements = pathlib.Path(__file__).with_name("requirements.txt").read_text()
    wanted = next(l for l in requirements.splitlines() if l.startswith("hpack==")).split("==")[1]
    found = importlib.metadata.version("hpack")
    if found != wanted:
        sys.exit(f"Python hpack {wanted} is required, found {found}")


def python_decoder():
    return Decoder(max_header_list_size=1 << 40)


def format_fields(fields):
    return ",".join(f"{bytes(f[0]).hex()}:{bytes(f[1]).hex()}:{int(not f.indexable)}" for f in fields) or "-"


def python_reads_crystal(binary, connections, seed):
    output = subprocess.run([binary, "generate", str(connections), str(seed)], check=True, capture_output=True, text=True).stdout
    blocks = 0
    for line in output.splitlines():
        event, *arguments = line.split(" ")
        if event == "N":
            decoder = python_decoder()
        elif event == "L":
            decoder.max_allowed_table_size = int(arguments[0])
        else:
            block, expected = arguments
            fields = format_fields(decoder.decode(bytes.fromhex(block.rstrip(".")), raw=True))
            if fields != expected:
                sys.exit(f"Python decodes {block} to {fields}, but Crystal encoded {expected}")
            blocks += 1
    return blocks


class Generator:
    def __init__(self, seed):
        self.random = random.Random(seed)
        self.names = [b":path", b"cookie", b"accept", b"x-a", b"x-b", b"x-c", b"etag"]
        self.values = [self.string(80) for _ in range(12)]

    def string(self, limit):
        r = self.random
        return bytes(r.randrange(256) if r.random() < 0.3 else r.randrange(97, 123) for _ in range(r.randrange(limit)))

    def field(self):
        r = self.random
        name = r.choice(self.names) if r.random() < 0.8 else self.string(20)
        value = r.choice(self.values) if r.random() < 0.6 else self.string(200)
        return (NeverIndexedHeaderTuple if r.random() < 0.1 else HeaderTuple)(name, value)

    def damage(self, block):
        r = self.random
        if r.random() < 0.4:
            block = r.randbytes(r.randrange(1, 40))
        block = bytearray(block)
        for _ in range(r.randrange(1, 4)):
            block[r.randrange(len(block))] = r.choice([255, 128, 127, r.randrange(256)])
        return bytes(block[: r.randrange(1, len(block) + 1)] if r.random() < 0.3 else block)


def leading_size_updates(block):
    """Counts the table size updates at the start of a block."""
    count = position = 0
    while position < len(block) and block[position] & 0xE0 == 0x20:
        count += 1
        if block[position] & 0x1F == 0x1F:
            position += 1
            while position < len(block) and block[position] & 0x80:
                position += 1
        position += 1
    return count


def only_crystal_rejects(block, limit_changes, message):
    """Whether *message* is about a rule of RFC 7541 Section 4.2 that Python ignores."""
    if message.startswith("!More than 2 table size updates"):
        return leading_size_updates(block) > 2
    # The lowest of several limits must be announced, not only the last one.
    return limit_changes > 1 and message.startswith(("!Missing table size update", "!Table size update to"))


def crystal_reads_python(binary, connections, seed, damaged):
    generator = Generator(seed)
    r = generator.random
    events, connections_results = [], []
    for _ in range(connections):
        events.append("N")
        results = []
        encoder, decoder = Encoder(), python_decoder()
        size = INITIAL_TABLE_SIZE
        for _ in range(12):
            limit_changes = 0
            if r.random() < 0.2:
                # Python announces every change instead of the smallest and the last, so
                # only increasing sequences of at most two are valid (RFC 7541 Section 4.2).
                # It also forgets the announcement if a size is set twice in a row.
                choices = TABLE_SIZES + [r.randrange(301, 4096), r.randrange(4097, 70000)]
                for new_size in sorted(r.sample(choices, r.randrange(1, 3))):
                    if new_size != size:
                        size = encoder.header_table_size = new_size
                        decoder.max_allowed_table_size = size
                        events.append(f"L {size}")
                        limit_changes += 1
            block = encoder.encode([generator.field() for _ in range(r.randrange(1, 10))], huffman=r.random() < 0.6)
            if damaged and r.random() < 0.6:
                block = generator.damage(block)
            try:
                result = format_fields(decoder.decode(block, raw=True))
            except HPACKError as error:
                result = f"!{type(error).__name__}"
            events.append(f"B {block.hex()}. -")
            results.append((block, limit_changes, result))
            if result.startswith("!"):
                break
        connections_results.append(results)

    run = subprocess.run([binary, "decode"], input="\n".join(events) + "\n", check=True, capture_output=True, text=True)
    answers = run.stdout.splitlines()
    total = sum(map(len, connections_results))
    if len(answers) != total:
        sys.exit(f"Crystal answered {len(answers)} of {total} blocks")

    accepted = rejected = stricter = 0
    answers = iter(answers)
    for results in connections_results:
        compare = True
        for block, limit_changes, expected in results:
            found = next(answers)
            if not compare:
                continue  # Crystal refuses the rest of this connection.
            if found == expected:
                accepted += 1
            elif found.startswith("!") and expected.startswith("!"):
                rejected += 1
            elif damaged and only_crystal_rejects(block, limit_changes, found):
                stricter += 1
                compare = False
            else:
                sys.exit(f"Block {block.hex()}\n  Python:  {expected}\n  Crystal: {found}")
    if not damaged and rejected:
        sys.exit(f"{rejected} valid blocks were rejected")
    return accepted, rejected, stricter


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--connections", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=1)
    options = parser.parse_args()
    check_version()

    binary, connections, seed = options.binary, options.connections, options.seed
    blocks = python_reads_crystal(binary, connections, seed)
    print(f"Python reads Crystal: {blocks} blocks")
    accepted, *_ = crystal_reads_python(binary, connections, seed, damaged=False)
    print(f"Crystal reads Python: {accepted} blocks")
    both, rejected, stricter = crystal_reads_python(binary, connections, seed, damaged=True)
    print(f"Damaged blocks: {both} accepted by both, {rejected} rejected by both, {stricter} rejected only by Crystal (table size update rules)")
    if not (blocks and accepted and both and rejected):
        sys.exit("A check compared nothing")


if __name__ == "__main__":
    main()
