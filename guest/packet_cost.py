# SPDX-License-Identifier: GPL-2.0-or-later
"""Estimate SRAM cycles from executed packet heads in a vendor R3 disassembly."""
import re


MODEL = {
    'sources': [
        'https://raw.githubusercontent.com/tidelands/pi32v2-isa/main/hw/fm1-2026-11-15-excprobe/README.md',
        'https://raw.githubusercontent.com/tidelands/pi32v2-isa/main/hw/smk37-2026-12-10-fp-pairs/README.md',
    ],
    'assumptions': [
        'RAM timing estimates; no cache, bus, interrupt or extra dependency stalls. MHz scales time only.',
        'Conditional transfers: sequential = untaken; remaining = taken. A missing final successor may count as taken; a target equal to fall-through looks untaken.',
        'Unconditional transfers always cost 7.5. Predication and rep setup cost 1; only traced body packets count, without branch penalties for skips or hardware backedges.',
        'A#B costs max(A,B), extrapolating the measured FP/load pairs. Load then ALU already costs 2+1.',
        'Doubleword stores and memory updates cost 4. Stack lists extrapolate the single-register push/pop: 1+2 per register transferred, plus 7.5 for a PC restore.',
        'FP conversions, compares, min/max and other simple FP ops use FP add timing. Integer MAC uses multiply timing; other ordinary operations use ALU timing.',
    ],
}

# Hundredths of a cycle: add large histograms exactly before converting to JSON.
COST = {
    'alu': 100, 'constant48': 146, 'multiply': 200, 'divide': 1000,
    'fp_add_sub': 200, 'fp_mul': 200, 'fp_div': 400, 'fp_mac': 400, 'fp_other': 200,
    'load': 200, 'store': 200, 'load_double': 400, 'store_double': 400, 'mem_update': 400,
    'branch_taken': 750, 'branch_untaken': 100, 'goto': 750, 'call': 750, 'return': 750,
    'predicate': 100, 'rep': 100,
}

ROW = re.compile(r'^\s*([\da-f]+):\s*((?:[\da-f]{2}\s+)+)(\S.*)$', re.I)


def stack_op(registers, push):
    count = 0
    for item in registers.split(','):
        span = re.fullmatch(r'\s*r(\d+)\s*-\s*r(\d+)\s*', item)
        count += 1 + abs(int(span[1]) - int(span[2])) if span else 1
    kind = 'push' if push else 'pop_return' if re.search(r'\bpc\b', registers) else 'pop'
    return f'{kind}_{count}', 100 + 200 * count + (750 if kind == 'pop_return' else 0)


def classify(op, size):
    """Return timing class and cost. Conditional branches are priced at trace time."""
    if re.match(r'if[fsu]?\b', op):
        if re.search(r'\b(?:goto|call|rts)\b', op):
            return 'branch', 0
        kind = 'predicate'
    elif re.match(r'(?:rep|loop|do)\b', op):
        kind = 'rep'
    elif re.match(r'call\b', op):
        kind = 'call'
    elif re.match(r'(?:goto\b|pc\s*=)', op):
        kind = 'goto'
    elif re.match(r'rt[siexn]\b', op):
        kind = 'return'
    elif '[' in op:
        registers = re.search(r'\{([^}]+)\}', op)
        if registers:
            return stack_op(registers[1], not op.startswith('{'))
        # Address auto-update can include '=' inside the brackets, e.g. b[r1++=1].
        if re.match(r'[bhwd]?\s*\[', op):
            if not re.match(r'\s*=', op.partition(']')[2]):
                kind = 'mem_update'
            else:
                kind = 'store_double' if op.startswith('d') else 'store'
        else:
            kind = 'load_double' if re.search(r'\bd\s*\[', op) else 'load'
    elif '(f)' in op:
        if '/' in op:
            kind = 'fp_div'
        elif '*' in op:
            kind = 'fp_mac' if re.search(r'[+-]=', op) else 'fp_mul'
        else:
            kind = 'fp_add_sub' if '+' in op or '-' in op else 'fp_other'
    elif re.search(r'\b(?:[iu]tof|fto[iu]|fmin|fmax|fabs|fcmp|fsqrt)\b', op):
        kind = 'fp_other'
    elif '/' in op:
        kind = 'divide'
    elif '*' in op:
        kind = 'multiply'
    elif size == 6 and re.fullmatch(r'(?:r\d+|sp)\s*=\s*[-+]?(?:\d+|0x[\da-f]+)', op):
        kind = 'constant48'
    else:
        kind = 'alu'
    return kind, COST[kind]


def listing(lines):
    """Index only complete, decoded packet heads. Data can also appear in .text."""
    packets = {}
    prices = COST.copy()
    pending = None
    for line in lines:
        match = ROW.match(line)
        if not match:
            continue  # symbol labels, section headers, closing braces
        pc = int(match[1], 16)
        size = len(match[2].split())
        text = match[3].strip().lower()
        head = pending
        pending = None
        if size not in (2, 4, 6) or text.startswith('<'):
            continue
        # Strip symbolic addresses *before* testing operators: source paths contain '/'.
        text = re.sub(r'\s+<[^<>]*>\s*(?=#?$)', '', text)
        parallel = text.endswith('#')
        op, price = classify(text.rstrip(' #\t'), size)
        if head and head[0] == pc:
            if parallel or size != 2 or 'branch' in (head[2], op):
                continue  # not a valid second slot
            _, pc, first, first_price = head
            op, price = first + '#' + op, max(first_price, price)
        elif parallel:
            pending = pc + size, pc, op, price
            continue
        if pc in packets:
            raise ValueError(f'duplicate listing PC {pc:#x}')
        packets[pc] = op
        prices[op] = price
    return packets, prices


def estimate(lines):
    """Return a cost function for PC, execution count and observed fall-through count."""
    packets, prices = listing(lines)

    def cycles(pc, count, sequential):
        kind = packets[pc]
        if kind == 'branch':
            taken = count - sequential
            return (prices['branch_taken'] * taken + prices['branch_untaken'] * sequential) / 100
        return prices[kind] * count / 100

    return cycles
