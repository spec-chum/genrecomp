"""Nominal MC68000 timing rules for straight-line, non-faulting execution.

Return the total CPU clocks and number of operand bus beats emitted by the
translator, or None for unknown opcodes. Totals exclude device waits. For a
small MOVE subset we also know where the contiguous operand beats start.
"""

# MC68000 User's Manual, instruction execution times. EA values include the
# extension-word fetches as well as operand accesses. A MOVE destination in
# -(An) has no separate internal predecrement cost, unlike a source in -(An).
EA_CYCLES = (0, 0, 4, 4, 6, 8, 10)
MODE7_CYCLES = (8, 12, 8, 10, 4)  # abs.W, abs.L, d16(PC), d8(PC,Xn), immediate
LEA_CYCLES = {(2, 0): 4, (5, 0): 8, (6, 0): 12,
              (7, 0): 8, (7, 1): 12, (7, 2): 8, (7, 3): 12}


def move_timing(opcode):
    size_code = opcode >> 12
    if size_code not in (1, 2, 3):
        return None
    width = 2 if size_code == 2 else 1  # 16-bit beats per memory operand
    src_mode, src_reg = (opcode >> 3) & 7, opcode & 7
    dst_mode, dst_reg = (opcode >> 6) & 7, (opcode >> 9) & 7
    if dst_mode == 1:  # MOVEA; not part of the current timing model
        return None
    if (size_code == 1 and src_mode == 1) or (src_mode == 7 and src_reg > 4) or (dst_mode == 7 and dst_reg > 1):
        return None
    source = EA_CYCLES[src_mode] if src_mode < 7 else MODE7_CYCLES[src_reg]
    destination = EA_CYCLES[dst_mode] if dst_mode < 7 else MODE7_CYCLES[dst_reg]
    if dst_mode == 4:
        destination = 4
    src_memory = src_mode >= 2 and (src_mode != 7 or src_reg != 4)
    dst_memory = dst_mode >= 2
    if width == 2:
        source += 4 if src_mode >= 2 else 0  # also includes the second immediate word
        destination += 4 if dst_memory else 0
    return 4 + source + destination, width * (src_memory + dst_memory)


def pre_operand_cycles(opcode):
    """Time before the first operand beat for vetted MOVE absolute-long forms.

    These shapes have contiguous operand beats and a trailing prefetch in the
    SingleStepTests transaction logs. This charges the leading fetch time, not
    actual instruction reads. Return zero elsewhere (no placement assumed).
    """
    if move_timing(opcode) is None:
        return 0
    source = opcode & 0x3F
    destination = (opcode >> 6) & 7, (opcode >> 9) & 7
    if source == 0x39 and destination[0] == 0:  # abs.L -> Dn
        return 8
    if destination == (7, 1):  # -> abs.L
        if source < 8:  # Dn
            return 8
        if source == 0x3C:  # immediate, one extension word extra for long
            return 16 if opcode >> 12 == 2 else 12
    return 0


def fixed_timing(opcode):
    """Model MOVE (not MOVEA/special), LEA, and the probe's register logic."""
    move = move_timing(opcode)
    if move is not None:
        return move
    if opcode & 0xF1C0 == 0x41C0:  # LEA <ea>,An
        mode, register = (opcode >> 3) & 7, opcode & 7
        cycles = LEA_CYCLES.get((mode, register if mode == 7 else 0))
        return (cycles, 0) if cycles is not None else None
    if opcode & 0xFFF8 in (0x0200, 0x0240):  # ANDI.B/.W #imm,Dn
        return 8, 0
    if opcode & 0xF1F8 == 0xB140:  # EOR.W Dn,Dn
        return 4, 0
    return None
