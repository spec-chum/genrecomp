#!/usr/bin/env python3
"""
genrecomp 68K recompiler: turns a Genesis ROM into C source for genrecomp.

One C function per discovered entry point, every instruction a statement on
g_m68k and the bus, calls through func_table_call and jumps out through
func_table_tail. Design and the traps it avoids: docs/recompiler.md.

Usage:
    python generate.py <rom> -o src/recomp [--config recomp.json]

The output is derived from the ROM. It belongs in the title's gitignored
build tree, never in a repository: each user generates it from their own ROM.
"""

import struct
import sys
import os
import re
from collections import defaultdict
from capstone.m68k import *

# Import the analyzer
sys.path.insert(0, os.path.dirname(__file__))
from analyze import GenesisROM, M68KAnalyzer, decode_control_operand, decode_control_target
from timing import fixed_timing, pre_operand_cycles


# ============================================================
# M68K → C instruction translator
# ============================================================

class GenerationError(ValueError):
    """Generation cannot produce executable code for the discovered input."""


class TranslationError(GenerationError):
    def __init__(self, addr, mnemonic, op_str, raw_bytes, reason):
        raw = raw_bytes.hex(' ').upper()
        super().__init__(f'${addr:06X}: {mnemonic} {op_str} [{raw}]: {reason}')


class M68KTranslator:
    """Translates individual M68K instructions to C statements using genrecomp macros."""

    # Map capstone condition codes to M68K_CC_* macros
    CC_MAP = {
        'hi': 'M68K_CC_HI', 'ls': 'M68K_CC_LS',
        'cc': 'M68K_CC_CC', 'cs': 'M68K_CC_CS',
        'ne': 'M68K_CC_NE', 'eq': 'M68K_CC_EQ',
        'vc': 'M68K_CC_VC', 'vs': 'M68K_CC_VS',
        'pl': 'M68K_CC_PL', 'mi': 'M68K_CC_MI',
        'ge': 'M68K_CC_GE', 'lt': 'M68K_CC_LT',
        'gt': 'M68K_CC_GT', 'le': 'M68K_CC_LE',
    }

    SIZE_SUFFIX = {'.b': 8, '.w': 16, '.l': 32}

    # Documented 68000 totals for the --instrument-call-timing forms (two 16-bit stack beats each).
    JSR_ABS_L_CYCLES = 20
    BSR_CYCLES = 18      # BSR.B and BSR.W (taken)
    RTS_CYCLES = 16

    def __init__(self, rom, labels, instrument_timing=False, instrument_call_timing=False,
                 trace_timing=False, require_timing=False):
        self.rom = rom
        self.labels = labels  # addr -> label name
        self.func_start = 0
        self.func_end = 0
        self.local_instructions: set[int] | None = None  # Set for a concrete emitted body.
        self.pc_switches: dict[int, list[int]] = {}
        # Emit checked word/long accessors (address_error.h) for the supported forms below.
        # False reproduces the unchecked bus_* emission for those forms.
        self.checked_access = True
        # Opt-in timing pilot: bracket the instruction forms in _timing_form, _gen_bra, _gen_bcc
        # and _gen_dbcc with bus_insn_begin/end (see docs/recomp-runtime.md). Everything else
        # keeps the legacy bus-driven clock and delivery behaviour.
        self.instrument_timing = instrument_timing or require_timing
        # Separate opt-in (--instrument-call-timing): timed JSR (xxx).L, BSR.B/.W and RTS using the
        # func_table_*_timed helpers, which close each interval at the stack-operation boundary.
        # Independent of instrument_timing so the pilot fixture can still measure its pre-RTS loop.
        self.instrument_call_timing = instrument_call_timing or require_timing
        # --require-timing: both flags above, and an instruction emitted without any timed interval
        # fails translation.
        self.require_timing = require_timing
        # Opt-in (--trace-timing): call genrecomp_timing_trace_instruction (<genrecomp/timing_trace.h>)
        # for every translated instruction, after its inline bus_insn_begin if it has one and before
        # its code. Independent of both timing flags above.
        self.trace_timing = trace_timing

    # ----------------------------------------------------------------
    # Address-error (vector 3) support matrix.
    #
    # Word/long memory accesses use checked accessors with per-access metadata; byte accesses
    # and odd instruction fetches keep raw accesses. `checked_access = False` restores raw bus_*
    # emission everywhere.
    #   * ASL/ASR/LSL/LSR/ROL/ROR/ROXL/ROXR.W <ea> (memory RMW, $E0C0-$E7FF): 7 alterable EAs.
    #   * DIVS.W, DIVU.W, MULS.W, MULU.W <ea>,Dn: all 9 memory EAs (PC-relative uses FC 2/6).
    #   * ALU / logic / RMW / compare / CHK / MOVE SR: ADD/ADDI/ADDQ/ADDA/ADDX, SUB/SUBI/SUBQ/
    #     SUBA/SUBX, CMP/CMPI/CMPA/CMPM, AND/ANDI/OR/ORI/EOR/EORI, NEG/NEGX/NOT/CLR/TST, CHK.W,
    #     MOVE <ea>,SR/CCR and MOVE SR,<ea> (.W and .L memory operands).
    #   * MOVE.W/L (all memory source and destination EAs), MOVEA.W/L (all 9 memory EAs), and
    #     MOVEM.W/L (store and load, failing before any partial write or register load).
    #   * LINK An,#d16, UNLK An, PEA <ea> (long stack push/pop).
    #   * JSR, BSR (long push), RTS, RTR (pop) on an odd A7.
    # Stacked-PC offsets are verified against SingleStepTests (MAME microcoded 68000: ASL.w,
    # DIVS, DIVU, MULU, MULS, LSL.w, ADD.w/ADDI.w, ADD.l/ADDI.l, NEG.w, CLR.w, TST.w, CHK,
    # ADDX.w, MOVEfromSR, MOVEtoSR, MOVE.w, MOVE.l, MOVEA.w, MOVEA.l, MOVEM.w, MOVEM.l, UNLINK)
    # and WinUAE cycle-exact 68000 (cputester). LINK/PEA/JSR/BSR/RTS/RTR odd A7 has no
    # SingleStepTests vectors: it follows current WinUAE generator and MAME microcode sources.
    # Known disputes are documented in docs/recompiler.md.
    # ----------------------------------------------------------------
    ADDRESS_ERROR_PC_OFFSET = {
        # (mode, register-if-mode-7): stacked PC minus instruction address (16-bit operands)
        (2, 0): 2, (3, 0): 2, (4, 0): 4, (5, 0): 2, (6, 0): 2,
        (7, 0): 4, (7, 1): 6,
        (7, 2): 2, (7, 3): 2,   # PC-relative (program-space FC 2/6)
    }
    ADDRESS_ERROR_PC_OFFSET_LONG = {
        # (mode, register-if-mode-7): stacked PC minus instruction address (32-bit operands; -(An) is +2)
        (2, 0): 2, (3, 0): 2, (4, 0): 2, (5, 0): 2, (6, 0): 2,
        (7, 0): 4, (7, 1): 6,
        (7, 2): 2, (7, 3): 2,
    }
    ADDRESS_ERROR_MOVEM_PC_OFFSET = {
        (2, 0): 6, (3, 0): 6, (4, 0): 6, (5, 0): 8, (6, 0): 8,
        (7, 0): 8, (7, 1): 10, (7, 2): 8, (7, 3): 8,
    }
    ADDRESS_ERROR_PROGRAM_EA = ((7, 2), (7, 3))
    ADDRESS_ERROR_UNLK_PC_OFFSET = 4
    ADDRESS_ERROR_LINK_PC_OFFSET = 6
    ADDRESS_ERROR_BSR_RTS_PC_OFFSET = 2      # BSR.B/.W and RTS; JSR stacks its return address
    # Memory shift/rotate: (type bits 10-9, direction bit 8) -> macro family.
    SHIFT_MEMORY_OPS = (('ASR', 'ASL'), ('LSR', 'LSL'), ('ROXR', 'ROXL'), ('ROR', 'ROL'))

    @staticmethod
    def _opcode_ea(raw_bytes):
        """(opcode, mode, register-if-mode-7 else 0) of the first word, or None."""
        if not raw_bytes or len(raw_bytes) < 2:
            return None
        opcode = int.from_bytes(raw_bytes[:2], 'big')
        mode, register = (opcode >> 3) & 7, opcode & 7
        return opcode, mode, (register if mode == 7 else 0)

    @staticmethod
    def _address_error_meta(addr, opcode, offset):
        """Per-access metadata: raw logical stacked PC (physical + bias) and opcode."""
        return f'm68k_insn_meta_phys(0x{(addr + offset) & 0xFFFFFFFF:06X}u, 0x{opcode:04X}u);'

    def _call_stack_guard(self, addr, raw_bytes, pc_offset):
        """Odd-A7 check placed before JSR/BSR, outside any timed interval.

        The 68000 faults on the first push write with A7 already A7-4, which is also the
        fault address. Nothing is written."""
        if not self.checked_access or addr is None or len(raw_bytes) < 2:
            return ''
        meta = self._address_error_meta(addr, int.from_bytes(raw_bytes[:2], 'big'), pc_offset)
        return f'if (g_m68k.a[7] & 1u) {{ {meta} g_m68k.a[7] -= 4u; m68k_address_error(g_m68k.a[7], false, false); }} '

    def _return_stack_guard(self, addr, raw_bytes):
        """Odd-A7 check placed before RTS: a data read fault at A7, with A7 unchanged."""
        if not self.checked_access or addr is None or len(raw_bytes) < 2:
            return ''
        meta = self._address_error_meta(addr, int.from_bytes(raw_bytes[:2], 'big'),
                                        self.ADDRESS_ERROR_BSR_RTS_PC_OFFSET)
        return f'if (g_m68k.a[7] & 1u) {{ {meta} m68k_address_error(g_m68k.a[7], true, false); }} '

    def translate_instruction(self, addr, mnemonic, op_str, raw_bytes, func_start, func_end=0):
        """Translate one M68K instruction to C code. Returns list of C lines."""
        self.func_start = func_start
        self.func_end = func_end
        lines = []

        # Add label if this address is a branch target
        # (unreferenced ones are dropped after the function is assembled)
        if addr in self.labels:
            lines.append(f"{self.labels[addr]}:")

        # Parse size suffix
        size = 16  # default word
        base_mnem = mnemonic
        for suffix, sz in self.SIZE_SUFFIX.items():
            if mnemonic.endswith(suffix):
                size = sz
                base_mnem = mnemonic[:-2]
                break

        # Dispatch to handler
        try:
            c_code = self._translate(addr, base_mnem, mnemonic, op_str, size, raw_bytes)
            if not c_code:
                raise ValueError('unsupported instruction or operand form')
        except (ValueError, IndexError) as error:
            raise TranslationError(addr, mnemonic, op_str, raw_bytes, str(error)) from error
        # DBRA is bracketed inside _gen_dbcc (its two end boundaries differ);
        # every other timed form gets a single straight-line bracket here.
        if not base_mnem.startswith('db'):
            form = self._timing_form(mnemonic, op_str, raw_bytes) if self.instrument_timing else None
            if form is not None:
                total, beats = form
                next_pc = (addr + len(raw_bytes)) & 0xFFFFFFFF
                # Time known to precede the first operand beat is charged there, not at the end.
                leading = pre_operand_cycles(int.from_bytes(raw_bytes[:2], 'big'))
                advance = f'bus_insn_advance({leading}u); ' if leading else ''
                c_code = (f'{self._insn_begin(addr)}{advance}{c_code} '
                          f'bus_insn_end({self._logical_pc(next_pc)}, {total - 4 * beats - leading}u);')
        if (not re.search(r'\b(?:bus_insn_begin|func_table_(?:jsr|rts)|m68k_rte_checked|m68k_insn_defer_begin)\(', c_code)
                and re.search(r'\b(?:bus_(?:read|write)|m68k_(?:read|write)|m68k_sync_exception\()', c_code)):
            c_code = f'm68k_insn_defer_begin(); {c_code} m68k_insn_defer_end();'
        if (self.require_timing and not re.search(r'\bbus_insn_begin\(|\bfunc_table_(?:jsr|rts)_timed', c_code)
                and not self._is_abort_only_timed_op(addr, raw_bytes)):
            raise TranslationError(addr, mnemonic, op_str, raw_bytes, 'no nominal timing rule (--require-timing)')
        # A separate statement after the label, so gotos pass through it. Forms with an inline
        # interval already carry the call (_insn_begin). The func_table_*_timed helpers open their
        # interval at run time, so for those the call necessarily precedes bus_insn_begin.
        # The privilege guard also carries its own marker, inside the retry loop.
        if (self.trace_timing and 'bus_insn_begin(' not in c_code
                and 'genrecomp_timing_trace_instruction(' not in c_code):
            lines.append(f'    {self._trace_call(addr)}')
        lines.append(f"    {c_code}")

        return lines

    def _is_abort_only_timed_op(self, addr, raw_bytes):
        """BRA.B/.W, BSR.B/.W, DBRA or JSR (xxx).L with a static odd target: the whole emission
        is the address-error abort of an otherwise timed instruction, so it needs no rule."""
        opcode = int.from_bytes(raw_bytes[:2], 'big')
        timed_op = ((opcode >> 8 in (0x60, 0x61) and self._short_branch_width(raw_bytes) is not None)
                    or opcode & 0xFFF8 == 0x51C8
                    or (opcode == 0x4EB9 and len(raw_bytes) == 6))
        target = decode_control_target(raw_bytes, addr) if timed_op else None
        return target is not None and bool(target & 1)

    def _trace_call(self, addr):
        pc = self._logical_pc(f'0x{addr:06X}u')
        return f'genrecomp_timing_trace_instruction({pc});'

    def _insn_begin(self, addr):
        """Open an inline timed interval. The trace call follows it: interrupts delivered on entry
        belong to the previous boundary, and no bus beat of this instruction has happened yet."""
        begin = f'bus_insn_begin({self._logical_pc(addr)}); '
        return f'{begin}{self._trace_call(addr)} ' if self.trace_timing else begin

    def _timing_form(self, mnemonic, op_str, raw_bytes):
        """Pilot timing table: (total_cpu_cycles, bus_data_beats) for the straight-line
        forms below, else None (unbracketed).
        ``beats`` is the number of bus accesses (byte or 16-bit) the emitted code already
        performs, each of which the production bus charges at 4 CPU cycles; bus_insn_advance
        (timing.pre_operand_cycles, before the first beat) and bus_insn_end then charge only
        the remainder, so nothing is double-counted.
          MOVE (not MOVEA / SR / CCR / USP), LEA,
          ANDI.B/.W #imm,Dn, EOR.W Dn,Dn          timing.fixed_timing(first opcode word)
          MOVEQ #i8,Dn            4 cycles, 0 beats
          ADDQ.W #i8,Dn          4 cycles, 0 beats
          CLR.W (An)+           12 cycles, 1 beat (the emitted write; see the note below)
          CMPA.L #imm,An        14 cycles, 0 beats (operand comes from the instruction stream)
          ADD.W (An)+,Dn         8 cycles, 1 beat (the word read; the (An)+ increment is unchanged)
        CLR on a memory EA is read-then-write on a real 68000 (the 12 cycles are prefetch, a dummy
        read and the write). The emitter performs only the write, so the dummy read's 4 cycles are
        charged as extra time, not as a bus access: totals are right, the access ORDER is not (a read
        of a side-effecting region would be missed). That is a separate fidelity gap, deliberately
        not hidden or fixed here.
        BRA.B/.W, Bcc.B/.W and DBRA have path-dependent boundaries and are bracketed in
        their generators. ADDQ other than word-to-data-register, every other DBcc variant,
        MOVEA and RTS are deliberately left uninstrumented here."""
        fixed = fixed_timing(int.from_bytes(raw_bytes[:2], 'big'))
        if fixed is not None:
            return fixed
        ops = self._split_operands(op_str) if op_str else []
        base = mnemonic.split('.')[0]
        if base == 'moveq' and len(ops) == 2 and self._reg(ops[1]):
            return 4, 0
        # Leave other ADDQ sizes and destinations uninstrumented.
        if mnemonic == 'addq.w' and len(ops) == 2 \
                and re.fullmatch(r'd[0-7]', ops[1].strip().lower()):
            return 4, 0
        if mnemonic == 'clr.w' and len(ops) == 1 and re.fullmatch(r'\(a[0-7]\)\+', ops[0].strip().lower()):
            return 12, 1
        if mnemonic == 'cmpa.l' and len(ops) == 2 and ops[0].strip().startswith('#') \
                and re.fullmatch(r'a[0-7]', ops[1].strip().lower()):
            return 14, 0
        # Only the word form with a postincrement source and a data-register destination.
        # Other ADD sizes and EAs keep legacy emission.
        if mnemonic == 'add.w' and len(ops) == 2 \
                and re.fullmatch(r'\(a[0-7]\)\+', ops[0].strip().lower()) \
                and re.fullmatch(r'd[0-7]', ops[1].strip().lower()):
            return 8, 1
        return None

    def _translate(self, addr, base, mnemonic, op_str, size, raw_bytes):
        """Core translation dispatch."""
        self._ret = (addr + len(raw_bytes)) & 0xFFFFFFFF  # Full-width BSR/JSR return word.
        ops = self._split_operands(op_str) if op_str else []

        # ---- MOVE family ----
        # Special-register moves have their own width, flag and privilege rules.
        if base == 'move' and any(o.strip().lower() == 'usp' for o in ops):
            return self._gen_move_usp(ops, addr)
        if base == 'move' and any(o.strip().lower() in ('sr', 'ccr') for o in ops):
            return self._gen_move_sr(ops, addr, raw_bytes)
        if base == 'move':
            return self._gen_move(ops, size, addr, raw_bytes)
        if base == 'movea':
            return self._gen_movea(ops, size, addr, raw_bytes)
        if base == 'moveq':
            return self._gen_moveq(ops)
        if mnemonic == 'movem.l' or mnemonic == 'movem.w':
            return self._gen_movem(ops, mnemonic, size, addr, raw_bytes)
        if base == 'clr':
            return self._gen_clr(ops, size, addr, raw_bytes)
        if base == 'lea':
            return self._gen_lea(ops)
        if base == 'pea':
            return self._gen_pea(ops, addr, raw_bytes)
        if base == 'exg' or mnemonic == 'exg':
            return self._gen_exg(ops)
        if base == 'ext':
            return self._gen_ext(ops, size)
        if mnemonic == 'swap':
            return self._gen_swap(ops)
        if base == 'link':
            return self._gen_link(ops, addr, raw_bytes)
        if mnemonic == 'unlk':
            return self._gen_unlk(ops, addr, raw_bytes)

        # ---- Arithmetic ----
        if base == 'add':
            return self._gen_arith('ADD', ops, size, addr, raw_bytes)
        if base == 'adda':
            return self._gen_adda(ops, size, addr, raw_bytes)
        if base == 'addi':
            return self._gen_arith('ADD', ops, size, addr, raw_bytes, imm_bytes=2 if size == 16 else (4 if size == 32 else 0))
        if base == 'addq':
            return self._gen_addq(ops, size, addr, raw_bytes)
        if base == 'addx':
            return self._gen_arith('ADDX', ops, size, addr, raw_bytes)
        if base == 'sub':
            return self._gen_arith('SUB', ops, size, addr, raw_bytes)
        if base == 'suba':
            return self._gen_suba(ops, size, addr, raw_bytes)
        if base == 'subi':
            return self._gen_arith('SUB', ops, size, addr, raw_bytes, imm_bytes=2 if size == 16 else (4 if size == 32 else 0))
        if base == 'subq':
            return self._gen_subq(ops, size, addr, raw_bytes)
        if base == 'subx':
            return self._gen_arith('SUBX', ops, size, addr, raw_bytes)
        if base == 'cmp':
            return self._gen_cmp(ops, size, addr, raw_bytes)
        if base == 'cmpa':
            return self._gen_cmpa(ops, size, addr, raw_bytes)
        if base == 'cmpi':
            return self._gen_cmp(ops, size, addr, raw_bytes, imm_bytes=2 if size == 16 else (4 if size == 32 else 0))
        if base == 'neg':
            return self._gen_neg('NEG', ops, size, addr, raw_bytes)
        if base == 'negx':
            return self._gen_neg('NEGX', ops, size, addr, raw_bytes)
        if base == 'mulu':
            return self._gen_mul('MULU', ops, addr, raw_bytes)
        if base == 'muls':
            return self._gen_mul('MULS', ops, addr, raw_bytes)
        if base == 'divu':
            return self._gen_div('DIVU', ops, addr, raw_bytes)
        if base == 'divs':
            return self._gen_div('DIVS', ops, addr, raw_bytes)

        # ---- Logic ----
        # Check for ANDI/ORI/EORI to SR/CCR first
        if base in ('andi', 'ori', 'eori') and len(ops) == 2:
            dst_lower = ops[1].strip().lower()
            if dst_lower in ('sr', 'ccr'):
                imm = self._imm(ops[0])
                if imm is None:
                    return None
                operator = {'andi': '&', 'ori': '|', 'eori': '^'}[base]
                statement = f'm68k_set_{dst_lower}(m68k_get_{dst_lower}() {operator} {imm});'
                return self._privilege_guard(addr, statement) if dst_lower == 'sr' else statement
        if base in ('and', 'andi'):
            return self._gen_logic('AND', ops, size, addr, raw_bytes, imm_bytes=(2 if size == 16 else (4 if size == 32 else 0)) if base == 'andi' else 0)
        if base in ('or', 'ori'):
            return self._gen_logic('OR', ops, size, addr, raw_bytes, imm_bytes=(2 if size == 16 else (4 if size == 32 else 0)) if base == 'ori' else 0)
        if base in ('eor', 'eori'):
            return self._gen_logic('EOR', ops, size, addr, raw_bytes, imm_bytes=(2 if size == 16 else (4 if size == 32 else 0)) if base == 'eori' else 0)
        if base == 'not':
            return self._gen_unary_logic('NOT', ops, size, addr, raw_bytes)
        if base == 'tst':
            return self._gen_tst(ops, size, addr, raw_bytes)
        if base in ('abcd', 'sbcd'):
            return self._gen_bcd(base.upper(), ops)
        if base == 'nbcd':
            return self._gen_nbcd(ops)
        if base == 'cmpm':
            return self._gen_cmpm(ops, size, addr, raw_bytes)
        if base == 'movep':
            return self._gen_movep(ops, size)
        if base == 'chk':
            return self._gen_chk(ops, addr, raw_bytes)
        if base == 'tas':
            return self._gen_tas(ops, raw_bytes)

        # ---- Bit operations ----
        if base == 'btst':
            return self._gen_btst(ops, addr, raw_bytes)
        if base == 'bset':
            return self._gen_bset(ops)
        if base == 'bclr':
            return self._gen_bclr(ops)
        if base == 'bchg':
            return self._gen_bchg(ops)

        # ---- Shifts ----
        if base in ('lsl', 'lsr', 'asl', 'asr', 'rol', 'ror', 'roxl', 'roxr'):
            # Memory shifts/rotates are always one-bit word RMW operations ($E0C0-$E7FF).
            # Decode their effective address from the 68000 instruction rather than depending
            # on Capstone's interpretation of reserved brief-extension bits.
            if len(raw_bytes) >= 2 and (int.from_bytes(raw_bytes[:2], 'big') & 0xF8C0) == 0xE0C0:
                return self._gen_shift_memory(raw_bytes, addr)
        if base == 'lsl':
            return self._gen_shift('LSL', ops, size)
        if base == 'lsr':
            return self._gen_shift('LSR', ops, size)
        if base == 'asl':
            return self._gen_shift('ASL', ops, size)
        if base == 'asr':
            return self._gen_shift('ASR', ops, size)
        if base == 'rol':
            return self._gen_shift('ROL', ops, size)
        if base == 'ror':
            return self._gen_shift('ROR', ops, size)
        if base == 'roxl':
            return self._gen_shift('ROXL', ops, size)
        if base == 'roxr':
            word = int.from_bytes(raw_bytes, 'big')
            if len(raw_bytes) == 2 and word & 0xF1F8 == 0xE030:
                # Capstone 5.0.6 renders ROXR.B Dy,Dx as ROXR.L #8,Dx.
                return self._gen_shift('ROXR', [f'd{(word >> 9) & 7}', f'd{word & 7}'], 8)
            return self._gen_shift('ROXR', ops, size)

        # ---- Branch ----
        if base == 'bra':
            return self._gen_bra(ops, addr, raw_bytes)
        if base == 'bsr':
            return self._gen_bsr(ops, addr, raw_bytes)
        if base == 'jmp':
            return self._gen_jmp(ops, addr, raw_bytes)
        if base == 'jsr':
            return self._gen_jsr(ops, addr, raw_bytes)
        if mnemonic == 'rts':
            guard = self._return_stack_guard(addr, raw_bytes)
            if self.instrument_call_timing:
                # 16 cycles total; the 2 stack-pop beats (8) are charged by the bus.
                return (f'{{ {guard}func_table_rts_timed_checked({self._logical_pc(f"0x{addr:06X}u")}, '
                        f'{self.RTS_CYCLES - 8}u); return; }}')
            return f'{{ {guard}func_table_rts_checked({self._logical_pc(addr + 2)}, 0x4E75u); return; }}'
        if mnemonic == 'rte':
            # One seam for every RTE; m68k_rte() decides by activation (func_table.h). A vector-3
            # handler owner resumes its faulting dispatch frame. Consuming a return anchor returns
            # (or unwinds) to that activation's C caller; a subroutine's expected return does too.
            # Any other RTE pops SR/PC and tails there. Unresolved or unsafe cases are fatal.
            return self._privilege_guard(addr, f'{{ m68k_insn_defer_begin(); m68k_rte_checked({self._logical_pc(addr + 2)}); return; }}') + ' /* RTE */'
        if mnemonic == 'rtr':
            finish = (f'm68k_set_ccr((uint8_t)_sr); '
                      f'func_table_rts_checked({self._logical_pc(addr + 2)}, 0x4E77u); return;')
            if self.checked_access:
                meta = self._address_error_meta(addr, 0x4E77, 2)
                return f'{{ m68k_insn_defer_begin(); {meta} uint16_t _sr = m68k_read16_postinc(7); {finish} }}'
            return f'{{ m68k_insn_defer_begin(); uint16_t _sr = bus_read16(g_m68k.a[7]); g_m68k.a[7] += 2; {finish} }}'

        # Conditional branches
        for cc_suffix, cc_macro in self.CC_MAP.items():
            if base == f'b{cc_suffix}':
                return self._gen_bcc(cc_macro, ops, addr, raw_bytes)
            if base == f's{cc_suffix}':
                return self._gen_scc(cc_macro, ops)
            if base == f'db{cc_suffix}':
                return self._gen_dbcc(cc_macro, ops, addr, raw_bytes)

        if mnemonic == 'dbra':
            return self._gen_dbcc('0', ops, addr, raw_bytes)  # DBRA = DBF
        if mnemonic == 'dbt':
            return self._gen_dbcc('M68K_CC_T', ops, addr, raw_bytes)
        if base == 'st' or mnemonic == 'st':
            return self._gen_st(ops)
        if base == 'sf' or mnemonic == 'sf':
            return self._gen_sf(ops)

        # ---- Stack ----
        if mnemonic == 'nop':
            return '/* nop */'

        # ---- TRAP ----
        if base == 'trap':
            if len(raw_bytes) != 2 or (int.from_bytes(raw_bytes, 'big') & 0xFFF0) != 0x4E40:
                raise ValueError('invalid TRAP encoding')
            trap_num = raw_bytes[1] & 15
            next_pc = self._logical_pc(f'0x{(addr + 2) & 0xFFFFFFFF:08X}u')
            return f'if (m68k_sync_exception({32 + trap_num}, {next_pc}, {next_pc})) {{ return; }}'
        if base == 'illegal' and raw_bytes == b'\x4a\xfc':
            pc = self._logical_pc(f'0x{addr:08X}u')
            next_pc = self._logical_pc(f'0x{(addr + 2) & 0xFFFFFFFF:08X}u')
            return f'if (m68k_sync_exception(4, {pc}, {next_pc})) {{ return; }}'

        return None  # unhandled

    # ================================================================
    # Operand helpers
    # ================================================================

    @staticmethod
    def _split_operands(op_str):
        """Split operand string by comma, respecting parentheses nesting."""
        parts = []
        depth = 0
        current = []
        for ch in op_str:
            if ch == '(' or ch == '[':
                depth += 1
                current.append(ch)
            elif ch == ')' or ch == ']':
                depth -= 1
                current.append(ch)
            elif ch == ',' and depth == 0:
                parts.append(''.join(current).strip())
                current = []
            else:
                current.append(ch)
        if current:
            parts.append(''.join(current).strip())
        return parts

    @staticmethod
    def _parse_reglist(reglist_str):
        """Parse M68K register list string into list of register names.
        E.g. 'd0-d3/a2-a4' -> ['d0','d1','d2','d3','a2','a3','a4']
        """
        regs = []
        # Split by '/'
        for part in reglist_str.replace(' ', '').lower().split('/'):
            m = re.match(r'^([da])(\d)-([da])(\d)$', part)
            if m:
                kind = m.group(1)
                start = int(m.group(2))
                end = int(m.group(4))
                for i in range(start, end + 1):
                    regs.append(f'{kind}{i}')
            else:
                m2 = re.match(r'^([da])(\d)$', part)
                if m2:
                    regs.append(f'{m2.group(1)}{m2.group(2)}')
                elif part == 'sp':
                    regs.append('a7')
        return regs

    def _reg(self, op):
        """Convert register name to C expression."""
        op = op.strip().lower()
        if re.match(r'^d[0-7]$', op):
            return f'g_m68k.d[{op[1]}]'
        if re.match(r'^a[0-7]$', op):
            return f'g_m68k.a[{op[1]}]'
        if op == 'sp':
            return 'g_m68k.a[7]'
        if op == 'sr':
            return 'm68k_get_sr()'
        if op == 'ccr':
            return 'm68k_get_ccr()'
        if op == 'usp':
            return 'g_m68k.usp'
        return None

    def _imm(self, op):
        """Extract immediate value."""
        op = op.strip()
        if op.startswith('#$'):
            return f'0x{op[2:]}'
        if op.startswith('#0x'):
            return op[1:]
        if op.startswith('#-$'):
            return f'(-0x{op[3:]})'
        if op.startswith('#-'):
            return op[1:]
        if op.startswith('#'):
            return op[1:]
        return None

    def _ea_read(self, op, size):
        """Generate C expression to READ from an effective address."""
        op = op.strip()

        # Register direct
        r = self._reg(op)
        if r:
            return r

        # Immediate
        imm = self._imm(op)
        if imm:
            return imm

        # (An) - register indirect
        m = re.match(r'^\(a([0-7])\)$', op, re.I)
        if m:
            return f'bus_read{size}(g_m68k.a[{m.group(1)}])'

        # (An)+ - postincrement (use helper to avoid GCC statement expressions)
        m = re.match(r'^\(a([0-7])\)\+$', op, re.I)
        if m:
            n = m.group(1)
            return f'_postinc{size}({n})'

        # -(An) - predecrement
        m = re.match(r'^-\(a([0-7])\)$', op, re.I)
        if m:
            n = m.group(1)
            return f'_predec{size}({n})'

        # d(An) - displacement
        m = re.match(r'^(-?\$?[\dA-Fa-f]+)\(a([0-7])\)$', op, re.I)
        if m:
            disp = self._parse_disp(m.group(1))
            return f'bus_read{size}(g_m68k.a[{m.group(2)}] + {disp})'

        # d(An,Xn.s) or d(An,Xn.s * scale) - indexed with data or address register
        m = re.match(r'^(-?\$?[\dA-Fa-f]*)\(a([0-7]),\s*([da])([0-7])(?:\.(w|l))?(?:\s*\*\s*(\d+))?\)$', op, re.I)
        if m:
            disp = self._parse_disp(m.group(1)) if m.group(1) else '0'
            idx_kind = m.group(3).lower()
            idx_num = m.group(4)
            idx_size = (m.group(5) or 'w').lower()
            scale = m.group(6)
            if idx_kind == 'd':
                idx = f'g_m68k.d[{idx_num}]'
            else:
                idx = f'g_m68k.a[{idx_num}]'
            if idx_size == 'w':
                idx = f'(int16_t)(uint16_t){idx}'
            if scale and scale != '1':
                idx = f'(uint32_t)({idx}) * {scale}u'
            return f'bus_read{size}(g_m68k.a[{m.group(2)}] + {disp} + {idx})'

        # d(PC) - PC relative
        m = re.match(r'^(-?\$?[\dA-Fa-f]+)\(pc\)$', op, re.I)
        if m:
            disp = self._parse_disp(m.group(1))
            return f'bus_read{size}({self._logical_pc(disp)})'  # capstone resolved the physical address

        # d(PC, Xn.s) - PC relative indexed
        m = re.match(r'^(-?\$?[\dA-Fa-f]*)\(pc,\s*([da])([0-7])(?:\.(w|l))?(?:\s*\*\s*(\d+))?\)$', op, re.I)
        if m:
            disp = self._parse_disp(m.group(1)) if m.group(1) else '0'
            idx_kind = m.group(2).lower()
            idx_num = m.group(3)
            idx_size = (m.group(4) or 'w').lower()
            scale = m.group(5)
            if idx_kind == 'd':
                idx = f'g_m68k.d[{idx_num}]'
            else:
                idx = f'g_m68k.a[{idx_num}]'
            if idx_size == 'w':
                idx = f'(int16_t)(uint16_t){idx}'
            if scale and scale != '1':
                idx = f'(uint32_t)({idx}) * {scale}u'
            return f'bus_read{size}({self._logical_pc(disp)} + (uint32_t)({idx}))'

        # ($XXXX).w or ($XXXX).l - absolute
        m = re.match(r'^\(\$([0-9A-Fa-f]+)\)\.(w|l)$', op, re.I)
        if m:
            addr_val = self._absolute_address(m)
            return f'bus_read{size}(0x{addr_val:08X}u)'

        # $XXXX.l or $XXXX - absolute (no parens)
        m = re.match(r'^\$([0-9A-Fa-f]+)(?:\.(w|l))?$', op, re.I)
        if m:
            addr_val = self._absolute_address(m)
            return f'bus_read{size}(0x{addr_val:08X}u)'

        raise ValueError(f'unsupported read operand: {op}')

    def _ea_write(self, op, size, value_expr):
        """Generate C statement to WRITE to an effective address."""
        op = op.strip()

        # Register direct
        r = self._reg(op)
        if r:
            if size == 8:
                return f'{r} = ({r} & 0xFFFFFF00u) | ((uint8_t)({value_expr}));'
            elif size == 16:
                return f'{r} = ({r} & 0xFFFF0000u) | ((uint16_t)({value_expr}));'
            else:
                return f'{r} = {value_expr};'

        # (An)
        m = re.match(r'^\(a([0-7])\)$', op, re.I)
        if m:
            return f'bus_write{size}(g_m68k.a[{m.group(1)}], {value_expr});'

        # (An)+
        m = re.match(r'^\(a([0-7])\)\+$', op, re.I)
        if m:
            n = m.group(1)
            inc = 2 if (size == 8 and n == '7') else size // 8   # A7 stays word-aligned
            return f'bus_write{size}(g_m68k.a[{n}], {value_expr}); g_m68k.a[{n}] += {inc};'

        # -(An)
        m = re.match(r'^-\(a([0-7])\)$', op, re.I)
        if m:
            n = m.group(1)
            dec = 2 if (size == 8 and n == '7') else size // 8   # A7 stays word-aligned
            return f'g_m68k.a[{n}] -= {dec}; bus_write{size}(g_m68k.a[{n}], {value_expr});'

        # d(An)
        m = re.match(r'^(-?\$?[\dA-Fa-f]+)\(a([0-7])\)$', op, re.I)
        if m:
            disp = self._parse_disp(m.group(1))
            return f'bus_write{size}(g_m68k.a[{m.group(2)}] + {disp}, {value_expr});'

        # d(An,Xn.s) or d(An,Xn.s * scale) - indexed with data or address register
        m = re.match(r'^(-?\$?[\dA-Fa-f]*)\(a([0-7]),\s*([da])([0-7])(?:\.(w|l))?(?:\s*\*\s*(\d+))?\)$', op, re.I)
        if m:
            disp = self._parse_disp(m.group(1)) if m.group(1) else '0'
            idx_kind = m.group(3).lower()
            idx_num = m.group(4)
            idx_size = (m.group(5) or 'w').lower()
            scale = m.group(6)
            if idx_kind == 'd':
                idx = f'g_m68k.d[{idx_num}]'
            else:
                idx = f'g_m68k.a[{idx_num}]'
            if idx_size == 'w':
                idx = f'(int16_t)(uint16_t){idx}'
            if scale and scale != '1':
                idx = f'(uint32_t)({idx}) * {scale}u'
            return f'bus_write{size}(g_m68k.a[{m.group(2)}] + {disp} + {idx}, {value_expr});'

        # Absolute
        m = re.match(r'^\(\$([0-9A-Fa-f]+)\)\.(w|l)$', op, re.I)
        if m:
            addr_val = self._absolute_address(m)
            return f'bus_write{size}(0x{addr_val:08X}u, {value_expr});'

        m = re.match(r'^\$([0-9A-Fa-f]+)(?:\.(w|l))?$', op, re.I)
        if m:
            addr_val = self._absolute_address(m)
            return f'bus_write{size}(0x{addr_val:08X}u, {value_expr});'

        raise ValueError(f'unsupported write operand: {op}')

    @staticmethod
    def _absolute_address(match):
        value = int(match.group(1), 16)
        if (match.group(2) or '').lower() == 'w':
            value &= 0xFFFF
            if value & 0x8000:
                value |= 0xFFFF0000
        return value

    def _parse_disp(self, s):
        """Parse displacement value."""
        s = s.strip()
        if not s or s == '0':
            return '0'
        neg = s.startswith('-')
        if neg:
            s = s[1:]
        if s.startswith('$'):
            val = f'0x{s[1:]}'
        elif s.startswith('0x'):
            val = s
        else:
            val = s
        return f'(-{val})' if neg else val

    def _ea_addr(self, op):
        """Generate C expression for the effective address itself (for LEA/PEA/memory RMW)."""
        op = op.strip()

        # (An)+  — for _ea_addr in RMW context, just use current An
        m = re.match(r'^\(a([0-7])\)\+$', op, re.I)
        if m:
            return f'g_m68k.a[{m.group(1)}]'

        # -(An) — for _ea_addr in RMW context, pre-decrement is caller's job
        m = re.match(r'^-\(a([0-7])\)$', op, re.I)
        if m:
            return f'g_m68k.a[{m.group(1)}]'

        m = re.match(r'^\(a([0-7])\)$', op, re.I)
        if m:
            return f'g_m68k.a[{m.group(1)}]'

        m = re.match(r'^(-?\$?[\dA-Fa-f]+)\(a([0-7])\)$', op, re.I)
        if m:
            disp = self._parse_disp(m.group(1))
            return f'(g_m68k.a[{m.group(2)}] + {disp})'

        m = re.match(r'^(-?\$?[\dA-Fa-f]*)\(a([0-7]),\s*([da])([0-7])(?:\.(w|l))?(?:\s*\*\s*(\d+))?\)$', op, re.I)
        if m:
            disp = self._parse_disp(m.group(1)) if m.group(1) else '0'
            idx_kind = m.group(3).lower()
            idx_num = m.group(4)
            idx_size = (m.group(5) or 'w').lower()
            scale = m.group(6)
            if idx_kind == 'd':
                idx = f'g_m68k.d[{idx_num}]'
            else:
                idx = f'g_m68k.a[{idx_num}]'
            if idx_size == 'w':
                idx = f'(int16_t)(uint16_t){idx}'
            if scale and scale != '1':
                idx = f'(uint32_t)({idx}) * {scale}u'
            return f'(g_m68k.a[{m.group(2)}] + {disp} + {idx})'

        m = re.match(r'^(-?\$?[\dA-Fa-f]+)\(pc\)$', op, re.I)
        if m:
            return self._logical_pc(self._parse_disp(m.group(1)))

        # d(PC, Xn.s) - PC relative indexed
        m = re.match(r'^(-?\$?[\dA-Fa-f]*)\(pc,\s*([da])([0-7])(?:\.(w|l))?(?:\s*\*\s*(\d+))?\)$', op, re.I)
        if m:
            disp = self._parse_disp(m.group(1)) if m.group(1) else '0'
            idx_kind = m.group(2).lower()
            idx_num = m.group(3)
            idx_size = (m.group(4) or 'w').lower()
            scale = m.group(5)
            if idx_kind == 'd':
                idx = f'g_m68k.d[{idx_num}]'
            else:
                idx = f'g_m68k.a[{idx_num}]'
            if idx_size == 'w':
                idx = f'(int16_t)(uint16_t){idx}'
            if scale and scale != '1':
                idx = f'(uint32_t)({idx}) * {scale}u'
            return f'({self._logical_pc(disp)} + (uint32_t)({idx}))'

        m = re.match(r'^\(\$([0-9A-Fa-f]+)\)\.(w|l)$', op, re.I)
        if m:
            return f'0x{self._absolute_address(m):08X}u'

        m = re.match(r'^\$([0-9A-Fa-f]+)(?:\.(w|l))?$', op, re.I)
        if m:
            return f'0x{self._absolute_address(m):08X}u'

        raise ValueError(f'unsupported effective address: {op}')

    # ================================================================
    # Instruction generators
    # ================================================================

    def _gen_move_checked(self, ops, size, addr, raw_bytes):
        """MOVE.W/L with checked word/long source and destination memory accessors."""
        if (not self.checked_access or addr is None or size not in (16, 32) or len(ops) != 2
                or not raw_bytes or len(raw_bytes) < 2):
            return None
        opcode = int.from_bytes(raw_bytes[:2], 'big')
        if (opcode & 0xF000) != (0x3000 if size == 16 else 0x2000):
            return None
        src_mode, src_reg = (opcode >> 3) & 7, opcode & 7
        dst_mode, dst_reg = (opcode >> 6) & 7, (opcode >> 9) & 7
        src_checked = self._checked_ea_read(ops[0], size, addr, raw_bytes)
        dst_is_mem = dst_mode in (2, 3, 4, 5, 6, 7)
        if not src_checked and not dst_is_mem:
            return None
        src_meta, src_expr = (src_checked[0] + ' ', src_checked[1]) if src_checked else ('', self._ea_read(ops[0], size))
        if not dst_is_mem:
            dn = f'g_m68k.d[{dst_reg}]'
            store = f'{dn} = ({dn} & 0xFFFF0000u) | _mv;' if size == 16 else f'{dn} = _mv;'
            return f'{{ {src_meta}uint{size}_t _mv = (uint{size}_t)({src_expr}); {store} M68K_TST{size}(_mv); }}'
        # Destination is a memory EA. Both WinUAE (real 68000 cputester) and SingleStepTests
        # (MAME microcoded 68000) stack PC+4 for Dn,(An) writes and leave CCR untouched on a
        # faulting MOVE.L Dn/An/#imm,(An)/(An)+ write (whereas GPGX stacks PC+2 and sets CCR).
        dst_pc_off = 4 if len(raw_bytes) == 2 else len(raw_bytes)
        dst_meta = self._address_error_meta(addr, opcode, dst_pc_off)
        ccr_after = (size == 32 and src_mode in (0, 1, 7) and (src_mode != 7 or src_reg == 4)
                     and dst_mode in (2, 3))
        if dst_mode == 2:
            write_stmt = f'm68k_write{size}(g_m68k.a[{dst_reg}], _mv);'
        elif dst_mode == 3:
            write_stmt = f'm68k_write{size}_postinc({dst_reg}, _mv);'
        elif dst_mode == 4:
            if size == 16:
                write_stmt = f'm68k_write16_predec({dst_reg}, _mv);'
            else:
                # 68000 MOVE.L <ea>,-(An) writes the low word (An-2) first, then the high word
                # (An-4): an odd An faults at An-2 with An unchanged (verified in SST MOVE.l 108/108 and
                # WinUAE op_2100; ordered bus beats checked against SST aligned vectors).
                write_stmt = (f'if (g_m68k.a[{dst_reg}] & 1u) {{ m68k_address_error(g_m68k.a[{dst_reg}] - 2u, false, false); }} '
                              f'g_m68k.a[{dst_reg}] -= 4u; bus_write16(g_m68k.a[{dst_reg}] + 2u, (uint16_t)_mv); '
                              f'bus_write16(g_m68k.a[{dst_reg}], (uint16_t)(_mv >> 16));')
        else:
            write_stmt = f'm68k_write{size}({self._ea_addr(ops[1])}, _mv);'
        if ccr_after:
            return f'{{ {src_meta}uint{size}_t _mv = (uint{size}_t)({src_expr}); {dst_meta} {write_stmt} M68K_TST{size}(_mv); }}'
        return f'{{ {src_meta}uint{size}_t _mv = (uint{size}_t)({src_expr}); M68K_TST{size}(_mv); {dst_meta} {write_stmt} }}'

    def _gen_move(self, ops, size, addr=None, raw_bytes=None):
        if len(ops) != 2:
            return None
        checked = self._gen_move_checked(ops, size, addr, raw_bytes)
        if checked:
            return checked
        src = self._ea_read(ops[0], size)
        # MOVE updates N, Z, clears V, C
        r = self._reg(ops[1])
        if r:
            stmt = self._ea_write(ops[1], size, src)
            mask = {8: '0xFF', 16: '0xFFFF', 32: '0xFFFFFFFFu'}[size]
            return f'{stmt} M68K_TST{size}({r} & {mask});'
        # Memory destination: use temp for flag testing
        return f'{{ uint{size}_t _mv = (uint{size}_t)({src}); {self._ea_write(ops[1], size, "_mv")} M68K_TST{size}(_mv); }}'

    def _gen_movea(self, ops, size, addr=None, raw_bytes=b''):
        if len(ops) != 2:
            return None
        r = self._reg(ops[1])
        if r:
            checked = self._checked_ea_read(ops[0], size, addr, raw_bytes)
            if checked:
                meta, src = checked
                if size == 16:
                    return f'{{ {meta} uint32_t _movea_v = (uint32_t)(int32_t)(int16_t)(uint16_t)({src}); {r} = _movea_v; }}'
                return f'{{ {meta} uint32_t _movea_v = {src}; {r} = _movea_v; }}'
            src = self._ea_read(ops[0], size)
            if size == 16:
                return f'{r} = (uint32_t)(int32_t)(int16_t)(uint16_t)({src});'
            return f'{r} = {src};'
        return None

    def _gen_moveq(self, ops):
        if len(ops) != 2:
            return None
        imm = self._imm(ops[0])
        r = self._reg(ops[1])
        if imm and r:
            return f'{r} = (uint32_t)(int32_t)(int8_t)({imm}); M68K_TST32({r});'
        return None

    def _gen_movem(self, ops, mnemonic, size, addr=0, raw_bytes=b''):
        byte_size = size // 8  # 2 for .w, 4 for .l
        # The zero register list is recognised from the raw mask word, never from operand text. It is
        # zero register transfers: no register is written and no An is updated. A 68000 load still reads
        # a word at the EA, so a checked load keeps the odd-EA check below (opcode bit 10 = load). That
        # extra read is not emitted on an even EA, as for any other MOVEM load.
        zero_mask = self._movem_mask(raw_bytes) == 0
        if zero_mask and not (self.checked_access and addr is not None and raw_bytes[0] & 0x04):
            return '{ /* MOVEM with a zero register mask: zero register transfers */ }'
        read_fn = f'bus_read{size}'
        write_fn = f'bus_write{size}'
        movem_meta = ''
        movem_prog = 'false'
        if self.checked_access and addr is not None and raw_bytes and len(raw_bytes) >= 2:
            fields = self._opcode_ea(raw_bytes)
            if fields is not None:
                opcode, mode, register = fields
                key = (mode, register)
                if key in self.ADDRESS_ERROR_MOVEM_PC_OFFSET:
                    movem_meta = self._address_error_meta(addr, opcode, self.ADDRESS_ERROR_MOVEM_PC_OFFSET[key]) + ' '
                    if key in self.ADDRESS_ERROR_PROGRAM_EA:
                        movem_prog = 'true'

        # Determine direction: register-to-memory or memory-to-register
        # movem <reglist>, <ea>  -- store regs to memory
        # movem <ea>, <reglist>  -- load regs from memory

        # Check if first operand is a register list (contains d or a with ranges/slashes)
        def _is_reglist(s):
            s = s.strip().lower()
            return bool(re.match(r'^[da]\d', s)) and ('/' in s or '-' in s or re.match(r'^[da]\d$', s))

        if _is_reglist(ops[0]):
            # Store: movem <reglist>, <ea>
            reglist = self._parse_reglist(ops[0])
            ea = ops[1].strip()

            # -(An) predecrement: push in reverse order
            m = re.match(r'^-\(a([0-7])\)$', ea, re.I)
            if m:
                n = m.group(1)
                stmts = [f'{{ uint32_t _an = g_m68k.a[{n}];']
                if movem_meta:
                    stmts.append(f'if (_an & 1u) {{ {movem_meta}m68k_address_error(_an - {byte_size}u, false, false); }}')
                # Reverse order: A7..A0 then D7..D0, but only regs in list
                all_regs_reverse = [f'a{i}' for i in range(7, -1, -1)] + [f'd{i}' for i in range(7, -1, -1)]
                for r in all_regs_reverse:
                    if r in reglist:
                        # 68000: An in its own list is stored as its initial value
                        reg_c = '_an' if r == f'a{n}' else self._reg(r)
                        stmts.append(f'g_m68k.a[{n}] -= {byte_size}; {write_fn}(g_m68k.a[{n}], {reg_c});')
                stmts.append('}')
                return ' '.join(stmts)

            # (An) no update: store with temp addr
            m = re.match(r'^\(a([0-7])\)$', ea, re.I)
            if m:
                n = m.group(1)
                stmts = [f'{{ uint32_t _addr = g_m68k.a[{n}];']
                if movem_meta:
                    stmts.append(f'if (_addr & 1u) {{ {movem_meta}m68k_address_error(_addr, false, false); }}')
                for r in reglist:
                    reg_c = self._reg(r)
                    stmts.append(f'{write_fn}(_addr, {reg_c}); _addr += {byte_size};')
                stmts.append('}')
                return ' '.join(stmts)

            # d(An): store with displacement
            m = re.match(r'^(-?\$?[\dA-Fa-f]+)\(a([0-7])\)$', ea, re.I)
            if m:
                disp = self._parse_disp(m.group(1))
                n = m.group(2)
                stmts = [f'{{ uint32_t _addr = g_m68k.a[{n}] + {disp};']
                if movem_meta:
                    stmts.append(f'if (_addr & 1u) {{ {movem_meta}m68k_address_error(_addr, false, false); }}')
                for r in reglist:
                    reg_c = self._reg(r)
                    stmts.append(f'{write_fn}(_addr, {reg_c}); _addr += {byte_size};')
                stmts.append('}')
                return ' '.join(stmts)

            # Absolute (xxx).W / (xxx).L and unscaled brief-indexed d8(An,Xn) stores. The effective address is
            # computed once, into _addr, before the first store, so a base or index register in the list cannot
            # move it. Scaled indexes ("*N") do not match and stay unsupported.
            if re.match(r'^(?:\$[0-9A-Fa-f]+(?:\.(?:w|l))?|\(\$[0-9A-Fa-f]+\)\.(?:w|l))$', ea, re.I) or \
                    re.match(r'^-?\$?[0-9A-Fa-f]*\(a[0-7],\s*[da][0-7](?:\.(?:w|l))?\)$', ea, re.I):
                stmts = [f'{{ uint32_t _addr = {self._ea_addr(ea)};']
                if movem_meta:
                    stmts.append(f'if (_addr & 1u) {{ {movem_meta}m68k_address_error(_addr, false, false); }}')
                for r in reglist:
                    stmts.append(f'{write_fn}(_addr, {self._reg(r)}); _addr += {byte_size};')
                stmts.append('}')
                return ' '.join(stmts)
            raise ValueError(f'unsupported MOVEM store address: {ea}')

        else:
            # Load: movem <ea>, <reglist>
            reglist = [] if zero_mask else self._parse_reglist(ops[1])
            ea = ops[0].strip()

            # (An)+ postincrement
            m = re.match(r'^\(a([0-7])\)\+$', ea, re.I)
            if m:
                n = m.group(1)
                stmts = []
                if movem_meta:
                    stmts.append(f'if (g_m68k.a[{n}] & 1u) {{ {movem_meta}m68k_address_error(g_m68k.a[{n}], true, false); }}')
                for r in reglist:
                    reg_c = self._reg(r)
                    if r == f'a{n}':
                        stmts.append(f'(void){read_fn}(g_m68k.a[{n}]); g_m68k.a[{n}] += {byte_size}; /* {r} itself: memory value discarded */')
                    elif size == 16:
                        stmts.append(f'{reg_c} = (uint32_t)(int32_t)(int16_t){read_fn}(g_m68k.a[{n}]); g_m68k.a[{n}] += {byte_size};')
                    else:
                        stmts.append(f'{reg_c} = {read_fn}(g_m68k.a[{n}]); g_m68k.a[{n}] += {byte_size};')
                return ' '.join(stmts)

            # (An) no update
            m = re.match(r'^\(a([0-7])\)$', ea, re.I)
            if m:
                n = m.group(1)
                stmts = [f'{{ uint32_t _addr = g_m68k.a[{n}];']
                if movem_meta:
                    stmts.append(f'if (_addr & 1u) {{ {movem_meta}m68k_address_error(_addr, true, false); }}')
                for r in reglist:
                    reg_c = self._reg(r)
                    if size == 16:
                        stmts.append(f'{reg_c} = (uint32_t)(int32_t)(int16_t){read_fn}(_addr); _addr += {byte_size};')
                    else:
                        stmts.append(f'{reg_c} = {read_fn}(_addr); _addr += {byte_size};')
                stmts.append('}')
                return ' '.join(stmts)

            # d(An) displacement
            m = re.match(r'^(-?\$?[\dA-Fa-f]+)\(a([0-7])\)$', ea, re.I)
            if m:
                disp = self._parse_disp(m.group(1))
                n = m.group(2)
                stmts = [f'{{ uint32_t _addr = g_m68k.a[{n}] + {disp};']
                if movem_meta:
                    stmts.append(f'if (_addr & 1u) {{ {movem_meta}m68k_address_error(_addr, true, false); }}')
                for r in reglist:
                    reg_c = self._reg(r)
                    if size == 16:
                        stmts.append(f'{reg_c} = (uint32_t)(int32_t)(int16_t){read_fn}(_addr); _addr += {byte_size};')
                    else:
                        stmts.append(f'{reg_c} = {read_fn}(_addr); _addr += {byte_size};')
                stmts.append('}')
                return ' '.join(stmts)

            # Absolute (xxx).W/.L and 68000 brief-indexed d8(An,Xn.s). The effective address is computed once,
            # into _addr, before any destination register is written (the index may be in the register list).
            # Only the unscaled 68000 forms: a "*N" scale is 68020 syntax and is left unsupported.
            absolute = re.match(r'^(?:\$[0-9A-Fa-f]+(?:\.(?:w|l))?|\(\$[0-9A-Fa-f]+\)\.(?:w|l))$', ea, re.I)
            indexed = re.match(r'^-?\$?[0-9A-Fa-f]*\(a[0-7],\s*[da][0-7](?:\.(?:w|l))?\)$', ea, re.I)
            pc_form = re.match(r"^-?\$?[0-9A-Fa-f]+\(pc\)$|^-?\$?[0-9A-Fa-f]*\(pc,\s*[da][0-7](?:\.(?:w|l))?\)$", ea, re.I)
            if absolute or indexed or pc_form:
                stmts = [f'{{ uint32_t _addr = {self._movem_ea(ea, pc_form, addr, raw_bytes)};']
                if movem_meta:
                    stmts.append(f'if (_addr & 1u) {{ {movem_meta}m68k_address_error(_addr, true, {movem_prog}); }}')
                for r in reglist:
                    reg_c = self._reg(r)
                    if size == 16:
                        stmts.append(f'{reg_c} = (uint32_t)(int32_t)(int16_t){read_fn}(_addr); _addr += {byte_size};')
                    else:
                        stmts.append(f'{reg_c} = {read_fn}(_addr); _addr += {byte_size};')
                stmts.append('}')
                return ' '.join(stmts)

            raise ValueError(f'unsupported MOVEM load address: {ea}')

    @staticmethod
    def _movem_raw_words(raw_bytes, count):
        """Return the first count 16-bit words after the MOVEM opcode, checking the raw length first."""
        need = 2 + 2 * count
        if raw_bytes is None or len(raw_bytes) < need:
            have = 0 if raw_bytes is None else len(raw_bytes)
            raise ValueError(f'MOVEM needs {need} raw bytes for its extension words, got {have}')
        return [int.from_bytes(raw_bytes[2 + 2 * i:4 + 2 * i], 'big') for i in range(count)]

    def _movem_mask(self, raw_bytes):
        """Register list mask: the first extension word (raw bytes 2-3)."""
        return self._movem_raw_words(raw_bytes, 1)[0]

    def _movem_ea(self, ea, pc_form, addr, raw_bytes):
        """MOVEM load effective address. Absolute and brief-indexed forms use the translated text.

        PC-relative forms start from the raw logical instruction PC (func_table_logical_pc of the
        translated instruction address), add 4 for the EA extension word that follows the opcode and the
        register mask, then add the signed displacement or index in 32-bit arithmetic. The 24-bit mask is
        left to the bus. Capstone's printed target is not used: for MOVEM its PC base is instruction + 2.
        """
        if not pc_form:
            return self._ea_addr(ea)
        ext = self._movem_raw_words(raw_bytes, 2)[1]
        return self._pc_ea_after_first_extension(addr, ext, '(pc,' in ea.lower().replace(' ', ''), 'MOVEM')

    def _pc_ea_after_first_extension(self, addr, ext, indexed, instruction):
        base = self._logical_pc(f'0x{addr:X}')
        if indexed:  # 68000 brief extension word: bits 10-8 are ignored
            disp8 = ext & 0xFF
            reg = (ext >> 12) & 7
            index = f'g_m68k.a[{reg}]' if (ext >> 15) & 1 else f'g_m68k.d[{reg}]'
            if not (ext >> 11) & 1:
                index = f'(int32_t)(int16_t)(uint16_t){index}'
            return f'({base} + 4u + (uint32_t)(int32_t)(int8_t)0x{disp8:02X} + (uint32_t){index})'
        return f'({base} + 4u + (uint32_t)(int32_t)(int16_t)0x{ext:04X})'

    def _checked_ea_read(self, operand, size, addr, raw_bytes, imm_bytes=0):
        """(metadata statement, checked read expression) for a word/long low-6-bit memory EA."""
        fields = self._opcode_ea(raw_bytes)
        if not self.checked_access or addr is None or size not in (16, 32) or fields is None:
            return None
        opcode, mode, register = fields
        key = (mode, register)
        offsets = self.ADDRESS_ERROR_PC_OFFSET if size == 16 else self.ADDRESS_ERROR_PC_OFFSET_LONG
        if key not in offsets:
            return None
        meta = self._address_error_meta(addr, opcode, offsets[key] + imm_bytes)
        n = opcode & 7
        if mode == 2:
            return meta, f'm68k_read{size}(g_m68k.a[{n}])'
        if mode == 3:
            return meta, f'm68k_read{size}_postinc({n})'
        if mode == 4:
            return meta, f'm68k_read{size}_predec({n})'
        source = self._ea_read(operand, size)
        prefix = f'bus_read{size}('
        if not source.startswith(prefix):
            return None
        accessor = f'm68k_read{size}_program(' if key in self.ADDRESS_ERROR_PROGRAM_EA else f'm68k_read{size}('
        return meta, accessor + source[len(prefix):]

    def _checked_rmw_read(self, size, addr, raw_bytes, imm_bytes=0):
        """(meta, read_expr) for a word/long memory RMW whose EA is in opcode bits 5:0.

        An (An)+ destination is incremented after the read, so a faulting read leaves An unchanged."""
        fields = self._opcode_ea(raw_bytes)
        if not self.checked_access or addr is None or size not in (16, 32) or fields is None:
            return '', f'bus_read{size}(_ea)'
        opcode, mode, register = fields
        key = (mode, register)
        offsets = self.ADDRESS_ERROR_PC_OFFSET if size == 16 else self.ADDRESS_ERROR_PC_OFFSET_LONG
        if key not in offsets:
            return '', f'bus_read{size}(_ea)'
        meta = self._address_error_meta(addr, opcode, offsets[key] + imm_bytes) + ' '
        return meta, f'm68k_read{size}(_ea)'

    def _checked_dummy_read_guard(self, size, addr, raw_bytes):
        """Guard for CLR.W/L and MOVE SR,<ea>: 68000 faults as a read on odd EA without extra aligned bus cycles.

        The guard runs before any (An)+ increment, so a faulting access leaves An unchanged."""
        fields = self._opcode_ea(raw_bytes)
        if not self.checked_access or addr is None or size not in (16, 32) or fields is None:
            return ''
        opcode, mode, register = fields
        key = (mode, register)
        offsets = self.ADDRESS_ERROR_PC_OFFSET if size == 16 else self.ADDRESS_ERROR_PC_OFFSET_LONG
        if key not in offsets:
            return ''
        meta = self._address_error_meta(addr, opcode, offsets[key])
        return f'if (_ea & 1u) {{ {meta} m68k_address_error(_ea, true, false); }} '

    def _gen_clr(self, ops, size, addr=None, raw_bytes=b''):
        if len(ops) != 1:
            return None
        guard = self._checked_dummy_read_guard(size, addr, raw_bytes)
        if guard and not self._reg(ops[0]):
            before, ea_addr, after_read = self._rmw_memory_address(ops[0], size)
            return (f'{{ {before}uint32_t _ea = {ea_addr}; {guard}bus_write{size}(_ea, 0);{after_read} '
                    f'g_m68k.flag_N = false; g_m68k.flag_Z = true; g_m68k.flag_V = false; g_m68k.flag_C = false; }}')
        stmt = self._ea_write(ops[0], size, '0')
        return f'{stmt} g_m68k.flag_N = false; g_m68k.flag_Z = true; g_m68k.flag_V = false; g_m68k.flag_C = false;'

    def _gen_lea(self, ops):
        if len(ops) != 2:
            return None
        addr_expr = self._ea_addr(ops[0])
        r = self._reg(ops[1])
        if r:
            return f'{r} = {addr_expr};'
        return None

    def _gen_pea(self, ops, addr=None, raw_bytes=b''):
        addr_expr = self._ea_addr(ops[0])
        # A7 may be the EA's base or index: evaluate it before pushing.
        # Stacked PC on odd-A7 write fault: instruction length for abs.w/abs.l, length + 2 otherwise.
        fields = self._opcode_ea(raw_bytes)
        if self.checked_access and addr is not None and fields is not None:
            opcode, mode, register = fields
            pc_offset = len(raw_bytes) + (0 if (mode, register) in ((7, 0), (7, 1)) else 2)
            meta = self._address_error_meta(addr, opcode, pc_offset)
            return f'{{ uint32_t _pea_address = {addr_expr}; {meta} m68k_write32_predec(7, _pea_address); }}'
        return f'{{ uint32_t _pea_address = {addr_expr}; g_m68k.a[7] -= 4; bus_write32(g_m68k.a[7], _pea_address); }}'

    def _gen_exg(self, ops):
        r1 = self._reg(ops[0])
        r2 = self._reg(ops[1])
        if r1 and r2:
            return f'{{ uint32_t _t = {r1}; {r1} = {r2}; {r2} = _t; }}'
        return None

    def _gen_ext(self, ops, size):
        r = self._reg(ops[0])
        if r:
            if size == 16:
                return f'M68K_EXT16({r});'
            return f'M68K_EXT32({r});'
        return None

    def _gen_swap(self, ops):
        r = self._reg(ops[0])
        if r:
            return f'M68K_SWAP({r});'
        return None

    # -(An) / (An)+ operand -> register number, else None
    @staticmethod
    def _predec(op):
        m = re.fullmatch(r'-\(a([0-7])\)', op.strip().lower())
        return int(m.group(1)) if m else None

    @staticmethod
    def _postinc(op):
        m = re.fullmatch(r'\(a([0-7])\)\+', op.strip().lower())
        return int(m.group(1)) if m else None

    def _rmw_postinc_dn(self, op, ops, size, src, addr=None, raw_bytes=b''):
        """OR.W Dn,(Am)+ and ADD.L Dn,(Am)+ only: C for a read-modify-write with an auto-incremented destination.

        The effective address is captured once and An is advanced by the operand size when it is computed, before
        the read, exactly as Genesis Plus GX's m68k_op_or_16_re_pi / m68k_op_add_32_re_pi do (`ea = EA_AY_PI_16()`).
        The read and the write both use the captured address. Every other operand form, size or ALU operation keeps
        the generic memory-destination path unchanged (see _gen_arith/_gen_logic); _ea_addr() is deliberately not
        given this side effect because it also serves address-only callers (LEA, PEA, JMP, ...).
        With checked access an odd EA faults before the increment, leaving An unchanged.
        Returns None when the operands are not exactly that form."""
        if (op, size) not in (('OR', 16), ('ADD', 32)) or len(ops) != 2:
            return None
        if not re.fullmatch(r'd[0-7]', ops[0].strip().lower()):
            return None
        register = self._postinc(ops[1])
        if register is None:
            return None
        step = size // 8
        guard = self._checked_dummy_read_guard(size, addr, raw_bytes)
        return (f'{{ uint32_t _ea = g_m68k.a[{register}]; {guard}g_m68k.a[{register}] += {step}; '
                f'uint{size}_t _tmp = bus_read{size}(_ea); '
                f'M68K_{op}{size}(_tmp, {src}); bus_write{size}(_ea, _tmp); }}')

    def _gen_bcd(self, op, ops):
        """ABCD/SBCD Dy,Dx or -(Ay),-(Ax)."""
        if len(ops) != 2:
            return None
        src, dst = self._reg(ops[0]), self._reg(ops[1])
        if src and dst:
            return f'M68K_{op}({dst}, {src});'
        y, x = self._predec(ops[0]), self._predec(ops[1])
        if y is None or x is None:
            return None
        # Keep source/destination temporaries distinct from the ALU macro's
        # own locals. Byte predecrement on A7 still moves a word.
        source_step, destination_step = (2 if y == 7 else 1), (2 if x == 7 else 1)
        return (f'{{ g_m68k.a[{y}] -= {source_step}; uint8_t _bcd_source = bus_read8(g_m68k.a[{y}]); '
                f'g_m68k.a[{x}] -= {destination_step}; uint8_t _bcd_destination = bus_read8(g_m68k.a[{x}]); '
                f'M68K_{op}(_bcd_destination, _bcd_source); bus_write8(g_m68k.a[{x}], _bcd_destination); }}')

    def _gen_nbcd(self, ops):
        r = self._reg(ops[0])
        if r:
            return f'M68K_NBCD({r});'
        # Same read-modify-write sequencing as NEG/NOT: -(An) decrements before the EA is captured,
        # (An)+ increments after the read and the write uses the saved EA. Byte steps on A7 are 2.
        before, ea_addr, after_read = self._rmw_memory_address(ops[0], 8)
        return (f'{{ {before}uint32_t _ea = {ea_addr}; uint8_t _t = bus_read8(_ea);'
                f'{after_read} M68K_NBCD(_t); bus_write8(_ea, _t); }}')

    def _gen_cmpm(self, ops, size, addr=None, raw_bytes=b''):
        """CMPM (Ay)+,(Ax)+: compare (Ax) - (Ay), both post-incremented."""
        y, x = self._postinc(ops[0]), self._postinc(ops[1])
        if y is None or x is None:
            return None
        if self.checked_access and addr is not None and size in (16, 32) and len(raw_bytes) >= 2:
            opcode = int.from_bytes(raw_bytes[:2], 'big')
            meta = self._address_error_meta(addr, opcode, 2)
            return (f'{{ {meta} uint{size}_t _compare_source = m68k_read{size}_postinc({y}); '
                    f'uint{size}_t _compare_destination = m68k_read{size}_postinc({x}); '
                    f'M68K_CMP{size}(_compare_destination, _compare_source); }}')
        source_step = 2 if size == 8 and y == 7 else size // 8
        destination_step = 2 if size == 8 and x == 7 else size // 8
        # Source is read/updated before the destination, including An aliases.
        # Avoid names used by the CMP macro's own local variables.
        return (f'{{ uint{size}_t _compare_source = bus_read{size}(g_m68k.a[{y}]); g_m68k.a[{y}] += {source_step}; '
                f'uint{size}_t _compare_destination = bus_read{size}(g_m68k.a[{x}]); g_m68k.a[{x}] += {destination_step}; '
                f'M68K_CMP{size}(_compare_destination, _compare_source); }}')

    def _gen_movep(self, ops, size):
        """MOVEP: register <-> alternate bytes at d16(An), high byte first.
        Used for 8-bit peripherals on one half of the bus (the Z80 side)."""
        n = size // 8
        src_r, dst_r = self._reg(ops[0]), self._reg(ops[1])
        if src_r and not dst_r:          # Dn -> d16(An)
            ea = self._ea_addr(ops[1])
            return '{ uint32_t _ea = ' + ea + '; ' + ' '.join(
                f'bus_write8(_ea + {2 * i}, (uint8_t)({src_r} >> {8 * (n - 1 - i)}));' for i in range(n)) + ' }'
        if dst_r and not src_r:          # d16(An) -> Dn
            ea = self._ea_addr(ops[0])
            # One statement per bus read so the bytes are fetched in ascending address order;
            # operands of a single `|` expression may be evaluated in any order.
            reads = ' '.join(f'uint32_t _b{i} = bus_read8(_ea + {2 * i});' for i in range(n))
            val = ' | '.join(f'(_b{i} << {8 * (n - 1 - i)})' for i in range(n))
            if size == 16:
                return f'{{ uint32_t _ea = {ea}; {reads} {dst_r} = ({dst_r} & 0xFFFF0000u) | {val}; }}'
            return f'{{ uint32_t _ea = {ea}; {reads} {dst_r} = {val}; }}'
        return None

    def _gen_chk(self, ops, addr, raw_bytes):
        """CHK.W <ea>,Dn: vector 6 if Dn.w < 0 (N set) or Dn.w > bound.w (N cleared), signed.

        The bound is read exactly once (so (An)+ / -(An) update once, and Dn may alias the
        bound), before the compare. The stacked PC is the next instruction and the stacked SR
        carries the new N. Z, V and C are undefined on a 68000 and are left untouched; N is
        left untouched when no trap is taken. A negative bound always traps; N reflects whether
        Dn.w is negative."""
        d = self._reg(ops[1])
        if not d or len(raw_bytes) < 2:
            return None
        checked = self._checked_ea_read(ops[0], 16, addr, raw_bytes)
        meta, bound = checked if checked else ('', self._ea_read(ops[0], 16))
        next_pc = self._logical_pc(f'0x{(addr + len(raw_bytes)) & 0xFFFFFFFF:08X}u')
        return (f'{{ {meta} int16_t _b = (int16_t)({bound}); int16_t _v = (int16_t){d}; '
                f'if (_v < 0 || _v > _b) {{ g_m68k.flag_N = _v < 0; '
                f'if (m68k_sync_exception(6, {next_pc}, {next_pc})) {{ return; }} }} }}')

    def _gen_link(self, ops, addr=None, raw_bytes=b''):
        r = self._reg(ops[0])
        imm = self._imm(ops[1])
        if r and imm:
            # An is captured before SP moves, so LINK A7 pushes the original A7.
            if self.checked_access and addr is not None and len(raw_bytes) >= 2:
                opcode = int.from_bytes(raw_bytes[:2], 'big')
                meta = self._address_error_meta(addr, opcode, self.ADDRESS_ERROR_LINK_PC_OFFSET)
                return (f'{{ uint32_t _link_value = {r}; uint32_t _link_sp = g_m68k.a[7] - 4u; '
                        f'if (_link_sp & 1u) {{ {meta} {r} = _link_sp; m68k_address_error(_link_sp, false, false); }} '
                        f'g_m68k.a[7] = _link_sp; bus_write32(_link_sp, _link_value); {r} = _link_sp; '
                        f'g_m68k.a[7] += (int16_t)({imm}); }}')
            return (f'{{ uint32_t _link_value = {r}; g_m68k.a[7] -= 4; bus_write32(g_m68k.a[7], _link_value); '
                    f'{r} = g_m68k.a[7]; g_m68k.a[7] += (int16_t)({imm}); }}')
        return None

    def _gen_unlk(self, ops, addr=None, raw_bytes=b''):
        r = self._reg(ops[0])
        if r:
            # An -> SP, pop (SP)+, then An = popped value. For UNLK A7 the final write
            # overwrites SP, so the popped longword is not advanced by 4.
            if self.checked_access and addr is not None and len(raw_bytes) >= 2:
                opcode = int.from_bytes(raw_bytes[:2], 'big')
                meta = self._address_error_meta(addr, opcode, self.ADDRESS_ERROR_UNLK_PC_OFFSET)
                return (f'{{ uint32_t _sp = {r}; {meta} uint32_t _unlk = m68k_read32(_sp); '
                        f'g_m68k.a[7] = _sp + 4u; {r} = _unlk; }}')
            return (f'{{ g_m68k.a[7] = {r}; uint32_t _unlk = bus_read32(g_m68k.a[7]); '
                    f'g_m68k.a[7] += 4; {r} = _unlk; }}')
        return None

    def _gen_arith(self, op, ops, size, addr=None, raw_bytes=b'', imm_bytes=0):
        if len(ops) != 2:
            return None
        if op in ('ADDX', 'SUBX'):
            y, x = self._predec(ops[0]), self._predec(ops[1])
            if y is not None and x is not None:
                source_step = 2 if size == 8 and y == 7 else size // 8
                destination_step = 2 if size == 8 and x == 7 else size // 8
                # Complete the source access before decrementing the destination.
                # Aliased An operands decrement twice; write only the second EA.
                if self.checked_access and addr is not None and size in (16, 32) and len(raw_bytes) >= 2:
                    opcode = int.from_bytes(raw_bytes[:2], 'big')
                    meta = self._address_error_meta(addr, opcode, 4 if size == 16 else 2)
                    return (f'{{ {meta} g_m68k.a[{y}] -= {source_step}; uint{size}_t _extend_source = m68k_read{size}(g_m68k.a[{y}]); '
                            f'g_m68k.a[{x}] -= {destination_step}; uint32_t _ea = g_m68k.a[{x}]; '
                            f'uint{size}_t _extend_destination = m68k_read{size}(_ea); '
                            f'M68K_{op}{size}(_extend_destination, _extend_source); bus_write{size}(_ea, _extend_destination); }}')
                return (f'{{ g_m68k.a[{y}] -= {source_step}; uint{size}_t _extend_source = bus_read{size}(g_m68k.a[{y}]); '
                        f'g_m68k.a[{x}] -= {destination_step}; uint32_t _ea = g_m68k.a[{x}]; '
                        f'uint{size}_t _extend_destination = bus_read{size}(_ea); '
                        f'M68K_{op}{size}(_extend_destination, _extend_source); bus_write{size}(_ea, _extend_destination); }}')
        dst_r = self._reg(ops[1])
        if dst_r:
            checked = self._checked_ea_read(ops[0], size, addr, raw_bytes, imm_bytes)
            if checked:
                meta, src = checked
                return f'{{ {meta} uint{size}_t _alu_src = (uint{size}_t)({src}); M68K_{op}{size}({dst_r}, _alu_src); }}'
            src = self._ea_read(ops[0], size)
            return f'M68K_{op}{size}({dst_r}, {src});'
        src = self._ea_read(ops[0], size)
        return self._gen_binary_memory_rmw(op, ops, size, src, addr, raw_bytes, imm_bytes)

    def _gen_binary_memory_rmw(self, op, ops, size, src, addr=None, raw_bytes=b'', imm_bytes=0):
        # Preserve the established bus-boundary sequencing of the two earlier Fire Shark fixes.
        special = self._rmw_postinc_dn(op, ops, size, src, addr, raw_bytes)
        if special:
            return special
        before, ea_addr, after_read = self._rmw_memory_address(ops[1], size)
        meta, read_expr = self._checked_rmw_read(size, addr, raw_bytes, imm_bytes)
        return (f'{{ {before}uint32_t _ea = {ea_addr}; {meta}uint{size}_t _tmp = {read_expr};'
                f'{after_read} M68K_{op}{size}(_tmp, {src}); bus_write{size}(_ea, _tmp); }}')

    def _gen_adda(self, ops, size, addr=None, raw_bytes=b''):
        r = self._reg(ops[1])
        if r:
            checked = self._checked_ea_read(ops[0], size, addr, raw_bytes)
            meta, src = (checked[0] + ' ', checked[1]) if checked else ('', self._ea_read(ops[0], size))
            # Read the source (and apply any (An)+ / -(An) update) in its own statement
            # before {r} is read, so an aliased An is sequenced as on the 68000.
            if size == 16:
                return f'{{ {meta}uint32_t _adda_source = (uint32_t)(int32_t)(int16_t)(uint16_t)({src}); {r} += _adda_source; }}'
            return f'{{ {meta}uint32_t _adda_source = {src}; {r} += _adda_source; }}'
        return None

    def _gen_suba(self, ops, size, addr=None, raw_bytes=b''):
        r = self._reg(ops[1])
        if r:
            checked = self._checked_ea_read(ops[0], size, addr, raw_bytes)
            meta, src = (checked[0] + ' ', checked[1]) if checked else ('', self._ea_read(ops[0], size))
            # Read the source (and apply any (An)+ / -(An) update) in its own statement
            # before {r} is read, so an aliased An is sequenced as on the 68000.
            if size == 16:
                return f'{{ {meta}uint32_t _suba_source = (uint32_t)(int32_t)(int16_t)(uint16_t)({src}); {r} -= _suba_source; }}'
            return f'{{ {meta}uint32_t _suba_source = {src}; {r} -= _suba_source; }}'
        return None

    def _gen_addq(self, ops, size, addr=None, raw_bytes=b''):
        imm = self._imm(ops[0])
        if not imm:
            return None
        dst_r = self._reg(ops[1])
        if dst_r:
            if ops[1].strip().lower().startswith('a'):
                return f'{dst_r} += {imm};'
            return f'M68K_ADD{size}({dst_r}, {imm});'
        # Predecrement before capturing the EA; postincrement after reading.
        # Both accesses must use the same saved RMW address.
        before, ea_addr, after_read = self._rmw_memory_address(ops[1], size)
        meta, read_expr = self._checked_rmw_read(size, addr, raw_bytes)
        return (f'{{ {before}uint32_t _ea = {ea_addr}; {meta}uint{size}_t _tmp = {read_expr};'
                f'{after_read} M68K_ADD{size}(_tmp, {imm}); bus_write{size}(_ea, _tmp); }}')

    def _gen_subq(self, ops, size, addr=None, raw_bytes=b''):
        imm = self._imm(ops[0])
        if not imm:
            return None
        dst_r = self._reg(ops[1])
        if dst_r:
            if ops[1].strip().lower().startswith('a'):
                return f'{dst_r} -= {imm};'
            return f'M68K_SUB{size}({dst_r}, {imm});'
        # Predecrement before capturing the EA; postincrement after reading.
        # Both accesses must use the same saved RMW address.
        before, ea_addr, after_read = self._rmw_memory_address(ops[1], size)
        meta, read_expr = self._checked_rmw_read(size, addr, raw_bytes)
        return (f'{{ {before}uint32_t _ea = {ea_addr}; {meta}uint{size}_t _tmp = {read_expr};'
                f'{after_read} M68K_SUB{size}(_tmp, {imm}); bus_write{size}(_ea, _tmp); }}')

    def _gen_cmp(self, ops, size, addr=None, raw_bytes=b'', imm_bytes=0):
        if self._imm(ops[0]) is not None:
            # CMPI #imm,<ea>: memory EA is ops[1].
            checked = self._checked_ea_read(ops[1], size, addr, raw_bytes, imm_bytes)
            if checked:
                meta, dst = checked
                return f'{{ {meta} uint{size}_t _cmp_dst = (uint{size}_t)({dst}); M68K_CMP{size}(_cmp_dst, {self._imm(ops[0])}); }}'
        else:
            checked = self._checked_ea_read(ops[0], size, addr, raw_bytes, imm_bytes)
            if checked:
                meta, src = checked
                dst = self._ea_read(ops[1], size)
                return f'{{ {meta} uint{size}_t _cmp_src = (uint{size}_t)({src}); M68K_CMP{size}({dst}, _cmp_src); }}'
        src = self._ea_read(ops[0], size)
        dst = self._ea_read(ops[1], size)
        return f'M68K_CMP{size}({dst}, {src});'

    def _gen_cmpa(self, ops, size, addr=None, raw_bytes=b''):
        r = self._reg(ops[1])
        if r:
            checked = self._checked_ea_read(ops[0], size, addr, raw_bytes)
            if checked:
                meta, src = checked
                if size == 16:
                    return f'{{ {meta} uint32_t _cmpa_src = (uint32_t)(int32_t)(int16_t)(uint16_t)({src}); M68K_CMP32({r}, _cmpa_src); }}'
                return f'{{ {meta} uint32_t _cmpa_src = {src}; M68K_CMP32({r}, _cmpa_src); }}'
            src = self._ea_read(ops[0], size)
            if size == 16:
                return f'M68K_CMP32({r}, (uint32_t)(int32_t)(int16_t)(uint16_t)({src}));'
            return f'M68K_CMP32({r}, {src});'
        return None

    def _rmw_memory_address(self, operand, size):
        """Return (before, address_expr, after_read) for a memory read-modify-write operand.

        Predecrement updates An before the address is captured. Postincrement captures the
        old address, reads, then increments once; the write uses the saved address (the same
        order as _gen_addq/_gen_subq). Byte operations through A7 step by two.
        """
        before = after_read = ''
        register = self._predec(operand)
        if register is not None:
            step = 2 if size == 8 and register == 7 else size // 8
            before = f'g_m68k.a[{register}] -= {step}; '
        else:
            register = self._postinc(operand)
            if register is not None:
                step = 2 if size == 8 and register == 7 else size // 8
                after_read = f' g_m68k.a[{register}] += {step};'
        return before, self._ea_addr(operand), after_read

    def _gen_neg(self, op, ops, size, addr=None, raw_bytes=b''):
        r = self._reg(ops[0])
        if r:
            return f'M68K_{op}{size}({r});'
        # Memory destination
        before, ea_addr, after_read = self._rmw_memory_address(ops[0], size)
        meta, read_expr = self._checked_rmw_read(size, addr, raw_bytes)
        return (f'{{ {before}uint32_t _ea = {ea_addr}; {meta}uint{size}_t _tmp = {read_expr};'
                f'{after_read} M68K_{op}{size}(_tmp); bus_write{size}(_ea, _tmp); }}')

    def _gen_mul(self, op, ops, addr=None, raw_bytes=b''):
        r = self._reg(ops[1])
        if not r:
            return None
        checked = self._checked_word_source(ops, addr, raw_bytes, 0xF0C0, 0xC0C0)
        if checked:
            meta, src = checked
            return f'{{ {meta} uint16_t _mul_src = (uint16_t)({src}); M68K_{op}({r}, _mul_src); }}'
        src = self._ea_read(ops[0], 16)
        return f'M68K_{op}({r}, {src});'

    def _checked_word_source(self, ops, addr, raw_bytes, opcode_mask, opcode_match):
        """(metadata statement, checked source expression) for word <ea>,Dn ops (DIVU/DIVS/MULU/MULS)."""
        fields = self._opcode_ea(raw_bytes)
        if not self.checked_access or addr is None or fields is None:
            return None
        opcode, mode, register = fields
        key = (mode, register)
        if (opcode & opcode_mask) != opcode_match or key not in self.ADDRESS_ERROR_PC_OFFSET:
            return None
        meta = self._address_error_meta(addr, opcode, self.ADDRESS_ERROR_PC_OFFSET[key])
        n = opcode & 7
        if mode == 2:
            return meta, f'm68k_read16(g_m68k.a[{n}])'
        if mode == 3:
            return meta, f'm68k_read16_postinc({n})'
        if mode == 4:
            return meta, f'm68k_read16_predec({n})'
        source = self._ea_read(ops[0], 16)
        if not source.startswith('bus_read16('):
            return None
        accessor = 'm68k_read16_program(' if key in self.ADDRESS_ERROR_PROGRAM_EA else 'm68k_read16('
        return meta, accessor + source[len('bus_read16('):]

    def _gen_div(self, op, ops, addr, raw_bytes):
        r = self._reg(ops[1])
        if not r:
            return None
        checked = self._checked_word_source(ops, addr, raw_bytes, 0xF0C0, 0x80C0)
        meta, src = checked if checked else ('', self._ea_read(ops[0], 16))
        next_pc = self._logical_pc(f'0x{(addr + len(raw_bytes)) & 0xFFFFFFFF:08X}u')
        # Fetch the source exactly once, including any An update or checked-access fault.
        return (f'{{ {meta} uint16_t _divisor = (uint16_t)({src}); '
                f'if (!_divisor) {{ g_m68k.flag_C = false; '
                f'if (m68k_sync_exception(5, {next_pc}, {next_pc})) {{ return; }} }} '
                f'else {{ M68K_{op}({r}, _divisor); }} }}')

    def _gen_logic(self, op, ops, size, addr=None, raw_bytes=b'', imm_bytes=0):
        dst_r = self._reg(ops[1])
        if dst_r:
            checked = self._checked_ea_read(ops[0], size, addr, raw_bytes, imm_bytes)
            if checked:
                meta, src = checked
                return f'{{ {meta} uint{size}_t _alu_src = (uint{size}_t)({src}); M68K_{op}{size}({dst_r}, _alu_src); }}'
            src = self._ea_read(ops[0], size)
            return f'M68K_{op}{size}({dst_r}, {src});'
        src = self._ea_read(ops[0], size)
        return self._gen_binary_memory_rmw(op, ops, size, src, addr, raw_bytes, imm_bytes)

    def _gen_unary_logic(self, op, ops, size, addr=None, raw_bytes=b''):
        r = self._reg(ops[0])
        if r:
            return f'M68K_{op}{size}({r});'
        # Memory destination
        before, ea_addr, after_read = self._rmw_memory_address(ops[0], size)
        meta, read_expr = self._checked_rmw_read(size, addr, raw_bytes)
        return (f'{{ {before}uint32_t _ea = {ea_addr}; {meta}uint{size}_t _tmp = {read_expr};'
                f'{after_read} M68K_{op}{size}(_tmp); bus_write{size}(_ea, _tmp); }}')

    def _gen_tst(self, ops, size, addr=None, raw_bytes=b''):
        checked = self._checked_ea_read(ops[0], size, addr, raw_bytes)
        if checked:
            meta, val = checked
            return f'{{ {meta} uint{size}_t _tst_v = (uint{size}_t)({val}); M68K_TST{size}(_tst_v); }}'
        val = self._ea_read(ops[0], size)
        return f'M68K_TST{size}({val});'

    def _gen_tas(self, ops, raw_bytes):
        """TAS <ea> as a Mega Drive runs it (pinned GPGX, TAS writeback off).

        N/Z come from the original byte, V/C are cleared and X is kept. Dn gets bit 7 set. A
        memory operand is read once and never written: the console does not complete the write
        half of the 68000's read-modify-write cycle, so a generic 68000 reference differs here."""
        if len(ops) != 1 or len(raw_bytes) < 2:
            return None
        opcode = int.from_bytes(raw_bytes[:2], 'big')
        mode, register = (opcode >> 3) & 7, opcode & 7
        # Data alterable only: no An, PC-relative or immediate ($4AFC is ILLEGAL).
        if (opcode & 0xFFC0) != 0x4AC0 or mode == 1 or (mode == 7 and register > 1):
            raise ValueError('invalid TAS encoding')
        if mode == 0:
            r = f'g_m68k.d[{register}]'
            return f'{{ M68K_TST8({r}); {r} |= 0x80u; }}'
        before, ea_addr, after_read = self._rmw_memory_address(ops[0], 8)
        return f'{{ {before}uint8_t _tas = bus_read8({ea_addr});{after_read} M68K_TST8(_tas); }}'

    def _gen_btst(self, ops, addr, raw_bytes):
        word = int.from_bytes(raw_bytes[:2], 'big')
        if word in (0x083A, 0x083B):
            if len(raw_bytes) != 6:
                raise ValueError('BTST immediate PC-relative form needs 6 raw bytes')
            # As with MOVEM, the PC-relative EA word follows a separate extension.
            # Capstone prints the target relative to the first extension, two bytes early.
            bit = raw_bytes[3] & 7
            ext = int.from_bytes(raw_bytes[4:6], 'big')
            ea = self._pc_ea_after_first_extension(addr, ext, word == 0x083B, 'BTST')
            return f'M68K_BTST8(bus_read8({ea}), {bit});'
        bit = self._ea_read(ops[0], 32)
        r = self._reg(ops[1])
        if r:
            # Register: BTST operates on full 32 bits
            return f'M68K_BTST32({r}, {bit});'
        # Memory: BTST always operates on a byte regardless of Capstone suffix
        val = self._ea_read(ops[1], 8)
        return f'M68K_BTST8({val}, {bit});'

    def _gen_bset(self, ops):
        bit = self._ea_read(ops[0], 32)
        r = self._reg(ops[1])
        if r:
            return f'M68K_BSET32({r}, {bit});'
        # Memory: byte-size BSET
        before, ea_addr, after_read = self._rmw_memory_address(ops[1], 8)
        return (f'{{ {before}uint32_t _ea = {ea_addr}; uint8_t _b = 1u << (({bit}) & 7); uint8_t _v = bus_read8(_ea);'
                f'{after_read} g_m68k.flag_Z = !(_v & _b); bus_write8(_ea, _v | _b); }}')

    def _gen_bclr(self, ops):
        bit = self._ea_read(ops[0], 32)
        r = self._reg(ops[1])
        if r:
            return f'M68K_BCLR32({r}, {bit});'
        # Memory: byte-size BCLR
        before, ea_addr, after_read = self._rmw_memory_address(ops[1], 8)
        return (f'{{ {before}uint32_t _ea = {ea_addr}; uint8_t _b = 1u << (({bit}) & 7); uint8_t _v = bus_read8(_ea);'
                f'{after_read} g_m68k.flag_Z = !(_v & _b); bus_write8(_ea, _v & ~_b); }}')

    def _gen_bchg(self, ops):
        bit = self._ea_read(ops[0], 32)
        r = self._reg(ops[1])
        if r:
            return f'M68K_BCHG32({r}, {bit});'
        # Memory: byte-size BCHG
        before, ea_addr, after_read = self._rmw_memory_address(ops[1], 8)
        return (f'{{ {before}uint32_t _ea = {ea_addr}; uint8_t _b = 1u << (({bit}) & 7); uint8_t _v = bus_read8(_ea);'
                f'{after_read} g_m68k.flag_Z = !(_v & _b); bus_write8(_ea, _v ^ _b); }}')

    def _gen_shift_memory(self, raw_bytes, addr=None):
        """One-bit word memory shift/rotate RMW, including 68000 address-register side effects."""
        opcode = int.from_bytes(raw_bytes[:2], 'big')
        op = self.SHIFT_MEMORY_OPS[(opcode >> 9) & 3][(opcode >> 8) & 1]
        mode, register = (opcode >> 3) & 7, opcode & 7
        before = after_read = ''
        if mode == 2:  # (An)
            ea = f'g_m68k.a[{register}]'
        elif mode == 3:  # (An)+: save the original address for the write
            ea = f'g_m68k.a[{register}]'
            after_read = f' g_m68k.a[{register}] += 2;'
        elif mode == 4:  # -(An)
            before = f'g_m68k.a[{register}] -= 2; '
            ea = f'g_m68k.a[{register}]'
        elif mode == 5 and len(raw_bytes) >= 4:  # d16(An)
            displacement = int.from_bytes(raw_bytes[2:4], 'big', signed=True)
            ea = f'g_m68k.a[{register}] + ({displacement})'
        elif mode == 6 and len(raw_bytes) >= 4:  # d8(An,Xn), brief extension
            extension = int.from_bytes(raw_bytes[2:4], 'big')
            kind = 'a' if extension & 0x8000 else 'd'
            index = (extension >> 12) & 7
            index_expr = f'g_m68k.{kind}[{index}]'
            if (extension & 0x0800) == 0:
                index_expr = f'(int16_t)(uint16_t){index_expr}'
            displacement = int.from_bytes(raw_bytes[3:4], 'big', signed=True)
            ea = f'g_m68k.a[{register}] + ({displacement}) + {index_expr}'
        elif mode == 7 and register == 0 and len(raw_bytes) >= 4:  # absolute short is sign-extended
            address = int.from_bytes(raw_bytes[2:4], 'big', signed=True) & 0xFFFFFFFF
            ea = f'0x{address:08X}u'
        elif mode == 7 and register == 1 and len(raw_bytes) >= 6:  # absolute long
            address = int.from_bytes(raw_bytes[2:6], 'big')
            ea = f'0x{address:08X}u'
        else:
            return None
        meta, read = '', 'bus_read16(_ea)'
        if self.checked_access and addr is not None:
            # Every mode accepted above is in the verified shift/rotate matrix. Only the read can
            # fault (the write has the same address and is never reached after a fault). (An)+
            # increments after the read, so a faulting access leaves An unchanged.
            meta = self._address_error_meta(
                addr, opcode, self.ADDRESS_ERROR_PC_OFFSET[(mode, register if mode == 7 else 0)]) + ' '
            read = 'm68k_read16(_ea)'
        return (f'{{ {before}uint32_t _ea = {ea}; {meta}uint16_t _tmp = {read};'
                f'{after_read} M68K_{op}16(_tmp, 1); bus_write16(_ea, _tmp); }}')

    _gen_asl_memory = _gen_shift_memory

    def _gen_shift(self, op, ops, size):
        if len(ops) == 2:
            cnt = self._ea_read(ops[0], 8)
            r = self._reg(ops[1])
            if r:
                return f'M68K_{op}{size}({r}, {cnt});'
            # Memory destination
            ea_addr = self._ea_addr(ops[1])
            return (f'{{ uint32_t _ea = {ea_addr}; uint{size}_t _tmp = bus_read{size}(_ea); '
                    f'M68K_{op}{size}(_tmp, {cnt}); bus_write{size}(_ea, _tmp); }}')
        elif len(ops) == 1:
            # Memory shifts/rotates are one-bit word RMW operations.
            # Capture the address after predecrement, before postincrement.
            ea_addr = self._ea_addr(ops[0])
            before = after_read = ''
            register = self._predec(ops[0])
            if register is not None:
                before = f'g_m68k.a[{register}] -= 2; '
            register = self._postinc(ops[0])
            if register is not None:
                after_read = f' g_m68k.a[{register}] += 2;'
            return (f'{{ {before}uint32_t _ea = {ea_addr}; uint16_t _tmp = bus_read16(_ea);'
                    f'{after_read} M68K_{op}16(_tmp, 1); bus_write16(_ea, _tmp); }}')
        return None

    @staticmethod
    def _logical_pc(physical):
        """Translated PC-relative constant -> current raw logical PC (physical + bias)."""
        return f'func_table_logical_pc({physical})'

    def _is_local_target(self, target):
        """Check if target address is within current function."""
        if self.local_instructions is not None:
            return target in self.local_instructions
        return self.func_start <= target < self.func_end

    def _control(self, raw_bytes, addr):
        """Decode a static control target once: (key, C expression, local_ok, absolute_raw).

        ``key`` is the masked 24-bit label/entry selector. The C expression is
        the unmasked 32-bit physical sum plus the logical-PC bias for relative
        forms (BRA/BSR/Bcc/DBcc/(d,PC)), or the operand's own raw address for
        absolute JSR/JMP, which replaces the logical context. A local ``goto``
        keeps the current bias, so it is only valid for a relative branch that
        did not wrap through the 24-bit boundary."""
        decoded = decode_control_operand(raw_bytes, addr)
        if decoded is None:
            return None
        relative, raw = decoded
        key = raw & 0xFFFFFF
        expression = self._logical_pc(f'0x{raw:08X}u') if relative else f'0x{raw:08X}u'
        local = relative and raw == key and self._is_local_target(key)
        return key, expression, local, None if relative else raw

    @staticmethod
    def _fetch_error(target, stacked_pc, raw_bytes):
        """Raise vector 3 on a failed instruction fetch, without reading the target."""
        opcode = int.from_bytes(raw_bytes[:2], 'big')
        return f'm68k_insn_meta({stacked_pc}, 0x{opcode:04X}u); m68k_address_error({target}, true, true);'

    def _gen_bra(self, ops, addr, raw_bytes):
        control = self._control(raw_bytes, addr)
        if control is None:
            raise ValueError(f'unresolved BRA target: {ops[0]}')
        target, expression, local, _ = control
        if target & 1:
            fault = self._fetch_error(expression, self._logical_pc(addr + 2), raw_bytes)
            return f'{{ {fault} }}'
        if local:
            action = f'goto {self.labels.get(target, f"loc_{target:06X}")};'
        else:
            action = f'{{ func_table_call({expression}); return; }}'
        if self.instrument_timing and self._short_branch_width(raw_bytes):
            # No operand bus beats. The interval closes before the transfer, so queued work
            # drains with the destination as its resume PC.
            return f'{self._insn_begin(addr)}bus_insn_end({expression}, {self.BRA_CYCLES}u); {action}'
        return action

    @staticmethod
    def _short_branch_width(raw_bytes):
        """16 or 8 for the 68000 word / byte displacement forms of BRA and Bcc, else None. A byte
        displacement of $FF is an ordinary (always odd) 68000 byte displacement; the 68020 long
        form that shares it is longer than one word."""
        if len(raw_bytes) == 4 and raw_bytes[1] == 0:
            return 16
        if len(raw_bytes) == 2 and raw_bytes[1] != 0:
            return 8
        return None

    def _gen_bsr(self, ops, addr, raw_bytes):
        control = self._control(raw_bytes, addr)
        if control is None:
            raise ValueError(f'unresolved BSR target: {ops[0]}')
        target, expression, _, _ = control
        label = self.labels.get(target, f'sub_{target:06X}')
        ret = self._logical_pc(f"0x{self._ret:06X}")
        opcode = int.from_bytes(raw_bytes[:2], 'big')
        guard = self._call_stack_guard(addr, raw_bytes, self.ADDRESS_ERROR_BSR_RTS_PC_OFFSET)
        if target & 1:
            # BSR pushes the return word before fetching; the frame stacks the odd destination.
            fault = self._fetch_error('_t', '_t', raw_bytes)
            return (f'{{ uint32_t _t = {expression}; {guard}g_m68k.a[7] -= 4u; '
                    f'bus_write32(g_m68k.a[7], {ret}); {fault} }}')
        # An even destination excludes the $FF byte displacement.
        if self.instrument_call_timing and (opcode & 0xFF) != 0xFF and len(raw_bytes) in (2, 4):
            return (f'{guard}func_table_jsr_timed({expression}, {ret}, '
                    f'{self._logical_pc(f"0x{addr:06X}u")}, {self.BSR_CYCLES - 8}u); /* {label} */')
        return f'{guard}func_table_jsr({expression}, {ret}); /* {label} */'

    def _gen_jmp(self, ops, addr, raw_bytes):
        control = self._control(raw_bytes, addr)
        stacked_pc = self._logical_pc(addr + 2)
        if control is not None:
            target, expression, local, absolute = control
            if target & 1:
                fault = self._fetch_error(expression, stacked_pc, raw_bytes)
                return f'{{ {fault} }}'
            label = self.labels.get(target, f'sub_{target:06X}')
            if label.startswith('loc_') and (self.local_instructions is None or self._is_local_target(target)):
                if absolute is not None:  # Absolute JMP replaces the logical PC.
                    return f'{{ func_table_set_logical_pc(0x{absolute:08X}u); goto {label}; }}'
                if local:
                    return f'goto {label};'  # No 24-bit wrap: bias is unchanged.
            return f'{{ func_table_call({expression}); return; }} /* {label} */'
        ea_addr = self._ea_addr(ops[0])
        fault = self._fetch_error('_j', stacked_pc, raw_bytes)
        guard = f'if (_j & 1u) {{ {fault} }} '
        cases = getattr(self, 'pc_switches', {}).get(addr)
        if cases:
            # Compiled switch: every case is a label in this function
            # Cases in this region are gotos; the rest become registered
            # entry points reached by tail jump (the region can end at the
            # JMP, leaving the case code in the next one).
            # The computed raw target is the new logical PC in every case.
            body = ' '.join(
                f'case 0x{t:06X}: {{ func_table_set_logical_pc(_j); goto {self.labels[t]}; }}'
                if self._is_local_target(t)
                else f'case 0x{t:06X}: {{ func_table_tail(_j); return; }}'
                for t in sorted(set(cases)))
            return (f'{{ uint32_t _j = (uint32_t)({ea_addr}); {guard}switch (_j & 0x00FFFFFFu) {{ {body} '
                    f'default: {{ func_table_call(_j); return; }} }} }} /* switch via {ops[0]} */')
        return (f'{{ uint32_t _j = (uint32_t)({ea_addr}); {guard}func_table_call(_j); return; }} '
                f'/* JMP indirect via {ops[0]} */')

    def _gen_jsr(self, ops, addr, raw_bytes):
        # Odd A7 still stacks the return address. For an odd target, WinUAE's MC68000
        # stacks PC+2 for displacement and indexed EAs, before the return address is pushed.
        guard = self._call_stack_guard(addr, raw_bytes, len(raw_bytes))
        ret = self._logical_pc(f"0x{self._ret:06X}")
        ea = raw_bytes[1] & 0x3F
        stacked_pc = self._logical_pc(addr + 2) if ea >> 3 in (5, 6) or ea in (0x3A, 0x3B) else ret
        control = self._control(raw_bytes, addr)
        if control is not None:
            target, expression, _, _ = control
            label = self.labels.get(target, f'sub_{target:06X}')
            if target & 1:
                fault = self._fetch_error(expression, stacked_pc, raw_bytes)
                return f'{{ {fault} }}'
            # Only JSR (xxx).L (opcode $4EB9, 6 bytes) is timed; every other form keeps legacy emission.
            if self.instrument_call_timing and raw_bytes[:2] == bytes.fromhex('4eb9') and len(raw_bytes) == 6:
                return (f'{guard}func_table_jsr_timed({expression}, {ret}, '
                        f'{self._logical_pc(f"0x{addr:06X}u")}, {self.JSR_ABS_L_CYCLES - 8}u); /* {label} */')
            return f'{guard}func_table_jsr({expression}, {ret}); /* {label} */'
        # Unlike BSR, the target fetch faults before JSR pushes anything.
        ea_addr = self._ea_addr(ops[0])
        fault = self._fetch_error('_t', stacked_pc, raw_bytes)
        return (f'{{ uint32_t _t = {ea_addr}; if (_t & 1u) {{ {fault} }} '
                f'{guard}func_table_jsr(_t, {ret}); }} /* JSR indirect via {ops[0]} */')

    def _gen_bcc(self, cc_macro, ops, addr, raw_bytes):
        control = self._control(raw_bytes, addr)
        if control is None:
            raise ValueError(f'unresolved conditional branch target: {ops[0]}')
        target, expression, local, _ = control
        if target & 1:
            fault = self._fetch_error(expression, self._logical_pc(addr + 2), raw_bytes)
            action = f'{{ {fault} }}'
            # Only the untaken path closes the interval; a taken fetch fault abandons it
            # (m68k_address_error clears the live interval and does not return).
            timing = self._bcc_timing(raw_bytes)
            if timing is None:
                return f'if ({cc_macro}) {action}'
            next_pc = self._logical_pc((addr + len(raw_bytes)) & 0xFFFFFFFF)
            return (f'{self._insn_begin(addr)}if ({cc_macro}) {action} '
                    f'bus_insn_end({next_pc}, {timing[1]}u);')
        if local:
            action = f'goto {self.labels.get(target, f"loc_{target:06X}")};'
        else:
            action = f'{{ func_table_call({expression}); return; }}'
        timed = self._bcc_timing(raw_bytes)
        if timed is not None:
            # Bcc.B / Bcc.W under --instrument-timing. No operand bus beats, so the whole total is
            # charged at the closing boundary. The interval opens BEFORE the condition is evaluated and
            # closes exactly once on each path, before the goto / tail dispatch, with the full logical
            # PC of wherever execution continues (taken: the target; otherwise the fallthrough).
            taken_cycles, not_taken_cycles = timed
            next_pc = (addr + len(raw_bytes)) & 0xFFFFFFFF
            return (f'{self._insn_begin(addr)}'
                    f'if ({cc_macro}) {{ bus_insn_end({expression}, {taken_cycles}u); {action} }} '
                    f'bus_insn_end({self._logical_pc(next_pc)}, {not_taken_cycles}u);')
        return f'if ({cc_macro}) {action}'

    BRA_CYCLES = 10
    BCC_TAKEN_CYCLES = 10
    BCC_B_NOT_TAKEN_CYCLES = 8
    BCC_W_NOT_TAKEN_CYCLES = 12

    def _bcc_timing(self, raw_bytes):
        """(taken, not_taken) CPU cycles for Bcc.B / Bcc.W when --instrument-timing is on, else
        None (including the 68020 .L form). Bcc timing is condition-independent: 10 taken,
        8 (.B) / 12 (.W) not taken."""
        width = self._short_branch_width(raw_bytes) if self.instrument_timing else None
        if width is None:
            return None
        not_taken = self.BCC_B_NOT_TAKEN_CYCLES if width == 8 else self.BCC_W_NOT_TAKEN_CYCLES
        return self.BCC_TAKEN_CYCLES, not_taken

    def _gen_scc(self, cc_macro, ops):
        r = self._reg(ops[0])
        if r:
            return f'{r} = ({r} & 0xFFFFFF00u) | ({cc_macro} ? 0xFFu : 0x00u);'
        return self._scc_memory_write(ops[0], f'{cc_macro} ? 0xFF : 0x00')

    def _gen_dbcc(self, cc_macro, ops, addr, raw_bytes):
        r = self._reg(ops[0])
        control = self._control(raw_bytes, addr) if len(ops) > 1 else None
        if r and control is not None:
            target, expression, local, _ = control
            if target & 1:
                # The speculative fetch occurs before decrement, even on expiry. WinUAE
                # advances the target PC by one word before stacking it on this fault.
                fault = self._fetch_error('_t', '_t + 2u', raw_bytes)
                fault = f'uint32_t _t = {expression}; {fault}'
                return f'{{ {fault} }}' if cc_macro == '0' else f'if (!({cc_macro})) {{ {fault} }}'
            decrement = (f'int16_t _cnt = (int16_t)(uint16_t){r}; _cnt--; '
                         f'{r} = ({r} & 0xFFFF0000u) | (uint16_t)_cnt; ')
            if local:
                action = f'goto {self.labels.get(target, f"loc_{target:06X}")};'
            else:  # Cross-function DBcc, or one that wrapped: emit as a call.
                action = f'{{ func_table_call({expression}); return; }}'
            if self.instrument_timing and cc_macro == '0':
                # DBRA only. Conditional DBcc has a third path when the condition
                # is true (no decrement); it keeps legacy emission.
                # DBRA: 10 CPU cycles taken, 14 expired (no bus beats). Each exit is a
                # safe instruction boundary: the interval closes BEFORE the transfer,
                # so queued VBlank/IRQ work drains with the correct resume PC.
                next_pc = (addr + len(raw_bytes)) & 0xFFFFFFFF
                taken_pc = self._logical_pc(target) if local else expression
                taken = f'{{ bus_insn_end({taken_pc}, 10u); {action} }}'
                fallthrough = f'bus_insn_end({self._logical_pc(next_pc)}, 14u);'
                begin = self._insn_begin(addr)
                return f'{begin}{{ {decrement}if (_cnt != -1) {taken} {fallthrough} }}'
            if cc_macro == '0':
                return f'{{ {decrement}if (_cnt != -1) {action} }}'
            return f'if (!({cc_macro})) {{ {decrement}if (_cnt != -1) {action} }}'
        return None

    def _gen_st(self, ops):
        r = self._reg(ops[0])
        if r:
            return f'{r} = ({r} & 0xFFFFFF00u) | 0xFFu;'
        return self._scc_memory_write(ops[0], '0xFF')

    def _gen_sf(self, ops):
        r = self._reg(ops[0])
        if r:
            return f'{r} = ({r} & 0xFFFFFF00u);'
        return self._scc_memory_write(ops[0], '0x00')

    def _scc_memory_write(self, operand, value):
        """Write one byte to a memory Scc/ST/SF destination with the operand's An update.

        (An)+ and -(An) go through _ea_write(): write then increment, or decrement then
        write, with A7 byte steps of two. Other modes keep the direct write. Like CLR and
        MOVE SR,<ea> (and pinned GPGX), the 68000's dummy read before the write is omitted.
        """
        if self._postinc(operand) is not None or self._predec(operand) is not None:
            return self._ea_write(operand, 8, value)
        return f'bus_write8({self._ea_addr(operand)}, {value});'

    def _privilege_guard(self, addr, statement):
        """Vector 8 in user mode: the frame holds the faulting instruction's logical PC.

        RTE may retry in this function, skip to the next instruction, or redirect.
        Only supervisor execution evaluates the privileged statement or its operands."""
        pc = self._logical_pc(f'0x{addr:08X}u')
        next_pc = self._logical_pc(f'0x{self._ret:08X}u')
        trace = f'{self._trace_call(addr)} ' if self.trace_timing else ''
        if ('m68k_rte_checked(' not in statement
                and ('m68k_set_sr(' in statement or re.search(r'\b(?:bus_(?:read|write)|m68k_(?:read|write))', statement))):
            statement = f'm68k_insn_defer_begin(); {statement} m68k_insn_defer_end();'
        return (f'for (;;) {{ {trace}if (!g_m68k.flag_S) {{ '
                f'm68k_insn_defer_begin(); if (m68k_sync_privilege({pc}, {next_pc})) {{ return; }} '
                f'if (g_m68k.pc == {pc}) {{ continue; }} }} else {{ {statement} }} break; }}')

    def _gen_move_sr(self, ops, addr, raw_bytes=b''):
        if len(ops) != 2:
            return None
        source, destination = (operand.strip().lower() for operand in ops)
        if source == 'ccr':
            raise ValueError('MOVE from CCR is not a 68000 instruction')
        if source == 'sr':
            # Unlike later processors, the 68000 permits this in user mode.
            if destination in ('sr', 'ccr', 'usp') or re.fullmatch(r'a[0-7]|sp', destination):
                return None
            guard = self._checked_dummy_read_guard(16, addr, raw_bytes)
            if guard and not self._reg(ops[1]):
                before, ea_addr, after_read = self._rmw_memory_address(ops[1], 16)
                return f'{{ {before}uint32_t _ea = {ea_addr}; {guard}bus_write16(_ea, m68k_get_sr());{after_read} }}'
            return self._ea_write(ops[1], 16, 'm68k_get_sr()')
        if re.fullmatch(r'a[0-7]|sp', source):
            return None
        checked = self._checked_ea_read(ops[0], 16, addr, raw_bytes)
        if destination == 'ccr':
            if checked:
                meta, src = checked
                return f'{{ {meta} uint16_t _ccr_v = {src}; m68k_set_ccr((uint8_t)_ccr_v); }}'
            return f'm68k_set_ccr((uint8_t)({self._ea_read(ops[0], 16)}));'
        if destination == 'sr':
            if checked:
                meta, src = checked
                return self._privilege_guard(addr, f'{{ {meta} uint16_t _sr_v = {src}; m68k_set_sr(_sr_v); }}')
            return self._privilege_guard(addr, f'm68k_set_sr({self._ea_read(ops[0], 16)});')
        return None

    def _gen_move_usp(self, ops, addr):
        if len(ops) != 2:
            return None
        source, destination = (operand.strip().lower() for operand in ops)
        if source == 'usp' and re.fullmatch(r'a[0-7]|sp', destination):
            statement = f'{self._reg(destination)} = g_m68k.usp;'
        elif destination == 'usp' and re.fullmatch(r'a[0-7]|sp', source):
            statement = f'g_m68k.usp = {self._reg(source)};'
        else:
            return None
        # Always a long address-register transfer; CCR is unaffected.
        return self._privilege_guard(addr, statement)

# ============================================================
# Code generator — produces .c and .h files
# ============================================================

class CodeGenerator:
    MAX_FUNCS_PER_FILE = 50

    def __init__(self, rom, analyzer, translator, output_dir):
        self.rom = rom
        self.analyzer = analyzer
        self.translator = translator
        self.output_dir = output_dir
        self.cross_func_targets = set()  # addresses used by func_table_call
        self.ramcode = []                # RamCodeSpan list (opt-in "ram_code" config; see ramcode.py)
        # Do not touch existing output until every instruction translates.
        self.sources = {}
        self.control_sites = {}
        self.title = 'a Genesis ROM'

    def generate_all(self):
        """Generate all recompiled C files."""
        functions = sorted(self.analyzer.functions.values(), key=lambda f: f['start'])

        if not functions:
            raise GenerationError('analysis found no functions to translate')
        instructions = self.analyzer.instructions
        end = 0
        for addr in sorted(instructions):
            if addr < end:
                raise GenerationError(f'overlapping decoded instruction at ${addr:06X} (previous ends at ${end:06X})')
            end = addr + instructions[addr][2]
        self.sources.clear()
        self.cross_func_targets.clear()
        self.control_sites.clear()

        # Split into chunks for manageable file sizes
        chunks = []
        for i in range(0, len(functions), self.MAX_FUNCS_PER_FILE):
            chunk = functions[i:i + self.MAX_FUNCS_PER_FILE]
            chunk_start = chunk[0]['start']
            chunk_end = chunk[-1]['end']
            chunk_name = f"recomp_{chunk_start:06X}_{chunk_end:06X}"
            chunks.append((chunk_name, chunk))

        # Generate each chunk (first pass — discovers cross-function targets)
        all_func_names = []
        for chunk_name, chunk_funcs in chunks:
            self._generate_chunk(chunk_name, chunk_funcs, functions)
            for f in chunk_funcs:
                all_func_names.append(f['name'])

        # Iteratively resolve cross-function call targets until stable.
        # Each pass may discover new targets from newly-split functions.
        for iteration in range(10):  # safety limit
            unregistered = self.cross_func_targets - set(f['start'] for f in functions)
            # Only split at surviving instruction starts; never decode bytes in the emitter.
            unregistered &= self.analyzer.instructions.keys()
            if not unregistered:
                break
            print(f"  Pass {iteration+1}: {len(unregistered)} cross-function targets — splitting and regenerating...")
            for addr in unregistered:
                if addr not in self.analyzer.labels:
                    self.analyzer.labels[addr] = f'loc_{addr:06X}'
            all_entries = set(f['start'] for f in functions) | unregistered
            self.analyzer._build_functions(all_entries)
            functions = sorted(self.analyzer.functions.values(), key=lambda f: f['start'])
            chunks = []
            for i in range(0, len(functions), self.MAX_FUNCS_PER_FILE):
                chunk = functions[i:i + self.MAX_FUNCS_PER_FILE]
                chunk_start = chunk[0]['start']
                chunk_end = chunk[-1]['end']
                chunk_name = f"recomp_{chunk_start:06X}_{chunk_end:06X}"
                chunks.append((chunk_name, chunk))
            self.sources.clear()
            self.cross_func_targets.clear()
            self.control_sites.clear()
            all_func_names = []
            for chunk_name, chunk_funcs in chunks:
                self._generate_chunk(chunk_name, chunk_funcs, functions)
                for f in chunk_funcs:
                    all_func_names.append(f['name'])
            print(f"    Now have {len(functions)} functions")

        rom_starts = {f['start'] for f in functions}
        ram_starts = {addr for span in self.ramcode for addr in span.entries}
        unresolved = self.cross_func_targets - rom_starts - ram_starts
        if unresolved:
            sites = {target: [] for target in unresolved}
            for addr, (_, _, _, targets) in sorted(self.control_sites.items()):
                for target in targets:
                    if target in sites:
                        sites[target].append(f'${addr:06X}')
            details = ', '.join(f'${target:06X}' + (f' (from {", ".join(sites[target])})' if sites[target] else '')
                                for target in sorted(unresolved))
            raise GenerationError(f'unregistered ROM targets or external static targets after function discovery: {details}')

        ram_entries = self._generate_ramcode(functions)
        self._generate_control_inventory(rom_starts, ram_starts)

        # Generate registration header, then publish only complete output.
        self._generate_registration(functions, ram_entries)
        os.makedirs(self.output_dir, exist_ok=True)
        for name in os.listdir(self.output_dir):
            if name.startswith('recomp_') and name.endswith('.c') and name not in self.sources:
                os.remove(os.path.join(self.output_dir, name))
        for name, source in self.sources.items():
            with open(os.path.join(self.output_dir, name), 'w') as output:
                output.write(source)

        # Skip main.c generation — hand-written src/main.c is used instead
        # self._generate_main(functions)

        print(f"\nGenerated {len(chunks)} source files with {len(functions)} functions")
        print(f"Output directory: {self.output_dir}")

    def _generate_control_inventory(self, rom_starts, ram_starts):
        import json

        sites = []
        for addr, (mnemonic, operands, kind, targets) in sorted(self.control_sites.items()):
            sites.append({
                'site': f'0x{addr:06X}', 'mnemonic': mnemonic, 'operands': operands, 'kind': kind,
                'targets': [{'address': f'0x{target:06X}', 'status': (
                    'declared-ram' if target in ram_starts else
                    'registered-rom' if target in rom_starts else 'local'
                )} for target in targets],
            })
        self.sources['recomp_control_flow.json'] = json.dumps({'sites': sites}, indent=2) + '\n'

    def _generate_ramcode(self, functions):
        '''Translate each declared RAM-code span; returns [(entry address, entry name)].'''
        if not self.ramcode:
            return []
        import ramcode
        options = dict(instrument_timing=self.translator.instrument_timing,
                       instrument_call_timing=self.translator.instrument_call_timing,
                       trace_timing=self.translator.trace_timing,
                       require_timing=self.translator.require_timing)
        starts = {f['start'] for f in functions}
        names = {f['name'] for f in functions} | set(self.analyzer.labels.values())
        entries = []
        for span in self.ramcode:
            text, span_entries, sites = ramcode.generate_span(span, self.rom, CodeGenerator, M68KTranslator,
                                                              options, starts, names, GenerationError)
            self.control_sites.update(sites)
            self.sources[f'recomp_ramcode_{span.ram:06X}_{span.ram_hi:06X}.c'] = text
            entries.extend(span_entries)
        return entries

    def _generate_chunk(self, chunk_name, funcs, all_functions=None):
        """Generate one C source file for a chunk of functions."""
        lines = []
        lines.append(f'/* Generated by genrecomp tools/recompiler from {self.title}. Do not commit. */')
        lines.append(f'/* Source range: ${funcs[0]["start"]:06X} - ${funcs[-1]["end"]:06X} */')
        lines.append(f'/* Functions: {len(funcs)} */')
        lines.append(f'')
        lines.append(f'#include <genrecomp/genrecomp.h>')
        lines.append(f'#include "recomp_funcs.h"')
        lines.append(f'')

        # Build a map from function start -> next function for fall-through
        next_func_map = {}
        if all_functions:
            for i in range(len(all_functions) - 1):
                next_func_map[all_functions[i]['start']] = all_functions[i + 1]

        regions = self._fallthrough_regions(all_functions or funcs, self.analyzer.instructions)

        for func in funcs:
            region = regions[func['start']]
            next_func = next_func_map.get(region[-1]['start'])
            lines.extend(self._generate_function(func, next_func, region))
            lines.append('')

        self.sources[f'{chunk_name}.c'] = '\n'.join(lines)

    @staticmethod
    def _fallthrough_regions(functions, instructions):
        """Group functions that run into each other into regions.

        The analyzer splits code at every externally-referenced address, so a
        loop whose head is such an address ends up spanning two C functions,
        and its back-edge becomes a recursive call that grows the C stack
        every iteration (see docs/debugging.md). Every function in a region
        is emitted with the whole region's code and enters it with a goto,
        so all branches inside the region stay gotos.
        """
        regions, cur = {}, []
        for f in functions:
            if cur:
                prev = cur[-1]
                last = prev['insn_addrs'][-1] if prev['insn_addrs'] else None
                mnem = instructions[last][0] if last in instructions else ''
                runs_on = (prev['end'] == f['start'] and not prev['has_return']
                           and not mnem.startswith(('bra', 'jmp')))
                if not runs_on:
                    for g in cur:
                        regions[g['start']] = cur
                    cur = []
            cur.append(f)
        for g in cur:
            regions[g['start']] = cur
        return regions

    def _generate_function(self, func, next_func=None, region=None):
        """Generate C code for one function (entered at func['start'])."""
        region = region or [func]
        lines = []
        name = func['name']
        start = func['start']
        end = func['end']
        reg_start, reg_end = region[0]['start'], region[-1]['end']
        insn_addrs = [a for g in region for a in g.get('insn_addrs', [])]

        lines.append(f'/* ${start:06X}-${end:06X}  ({func["insn_count"]} instructions, {func["size"]} bytes) */')
        if len(region) > 1:
            lines.append(f'/* region ${reg_start:06X}-${reg_end:06X}, entered at ${start:06X} */')
        lines.append(f'void {name}(void) {{')

        if not insn_addrs:
            raise GenerationError(f'empty function {name} at ${start:06X}')

        # Every function start is a potential goto target within the region
        for g in region:
            self.analyzer.labels.setdefault(g['start'], g['name'])
        if start != reg_start:
            lines.append(f'    goto {self.analyzer.labels[start]};')

        local_instructions = set(insn_addrs)
        for addr in insn_addrs:
            if addr in self.analyzer.instructions:
                target = decode_control_target(self.analyzer.instructions[addr][3], addr)
                if target is not None and target in local_instructions:
                    self.analyzer.labels.setdefault(target, f'loc_{target:06X}')
        self.translator.local_instructions = local_instructions
        for i, addr in enumerate(insn_addrs):
            if addr not in self.analyzer.instructions:
                raise GenerationError(f'missing instruction ${addr:06X} in function {name}')
            mnemonic, op_str, size, raw = self.analyzer.instructions[addr]
            base = mnemonic.split('.')[0]
            target = decode_control_target(raw, addr)
            cases = self.translator.pc_switches.get(addr, ())
            if target is not None:
                self.control_sites[addr] = (mnemonic, op_str, 'static', (target,))
            elif cases:
                self.control_sites[addr] = (mnemonic, op_str, 'switch', sorted(set(cases)))
            elif base in ('jmp', 'jsr'):
                self.control_sites[addr] = (mnemonic, op_str, 'unresolved-indirect', ())
            if (i + 1 < len(insn_addrs) and base not in ('bra', 'jmp', 'rts', 'rte', 'rtr')
                    and addr + size != insn_addrs[i + 1]):
                raise GenerationError(f'non-adjacent fall-through at ${addr:06X}: '
                                      f'expected ${addr + size:06X}, found ${insn_addrs[i + 1]:06X}')
            c_lines = self.translator.translate_instruction(addr, mnemonic, op_str, raw, reg_start, reg_end)
            lines.extend(c_lines)
            if base == 'rte' and i + 1 < len(insn_addrs) and addr + size != insn_addrs[i + 1]:
                # A user-mode RTE continues inline when the privilege handler resumes at RTE+2. That is
                # not the next decoded instruction here, so dispatch there instead of running it.
                lines.append(f'    {{ func_table_tail_checked(func_table_logical_pc(0x{addr + size:06X}), '
                             f'"user-mode RTE continuation has no registered entry"); return; }}')
        self.translator.local_instructions = None

        func = region[-1]
        last_addr = insn_addrs[-1]
        last_base = self.analyzer.instructions[last_addr][0].split('.')[0]
        if not func['has_return'] and last_base not in ('bra', 'jmp', 'rts', 'rte', 'rtr'):
            if next_func is None or func['end'] != next_func['start']:
                found = f'${next_func["start"]:06X}' if next_func else 'end of translated code'
                raise GenerationError(f'non-adjacent fall-through at ${last_addr:06X}: '
                                      f'expected ${func["end"]:06X}, found {found}')
            next_name = next_func['name']
            lines.append('    /* Fall through to next function */')
            lines.append(f'    func_table_tail(func_table_logical_pc(0x{next_func["start"]:06X})); /* {next_name} */')

        if last_base == 'rte':
            # The guarded RTE returns itself in supervisor mode. In user mode the privilege handler may
            # resume at the next PC, which m68k_sync_privilege reports as "continue inline": with no
            # instruction after the RTE in this function, dispatch there instead of returning to the caller.
            lines.append('    /* User-mode RTE resumed at the next instruction */')
            lines.append(f'    func_table_tail_checked(func_table_logical_pc(0x{func["end"]:06X}), '
                         f'"user-mode RTE continuation has no registered entry");')

        lines.append(f'}}')

        # Post-process: fix cross-function gotos
        # Collect all labels defined in this function
        defined_labels = set()
        for line in lines:
            stripped = line.strip()
            if stripped.endswith(':') and not stripped.startswith('/*') and not stripped.startswith('//'):
                label_name = stripped[:-1]
                defined_labels.add(label_name)

        undefined = set(re.findall(r'goto (\w+);', '\n'.join(lines))) - defined_labels
        if undefined:
            raise GenerationError(f'undefined C labels in {name}: {", ".join(sorted(undefined))}')

        # Jumps out of the function are tail calls: hand them to the
        # dispatcher's trampoline so M68K loops through JMP/BRA chains don't
        # grow the C stack (genrecomp func_table_tail).
        fixed_lines = [re.sub(r'func_table_call\(([^;]*)\); return;', r'func_table_tail(\1); return;', line)
                       for line in lines]

        # Drop labels nothing jumps to (every instruction address with a
        # label gets one, which would otherwise trip unused-label warnings)
        used = set(re.findall(r'goto (\w+);', '\n'.join(fixed_lines)))
        fixed_lines = [l for l in fixed_lines
                       if not (re.fullmatch(r'\w+:', l.strip()) and l.strip()[:-1] not in used)]

        # Also track all func_table_call targets already in the code
        # (from translator's _gen_bsr, _gen_bcc, etc.)
        for line in fixed_lines:
            for m in re.finditer(r'func_table_(?:call|tail|jsr(?:_timed)?)\((?:func_table_logical_pc\()?0x([0-9A-Fa-f]+)u?[,)]', line):
                self.cross_func_targets.add(int(m.group(1), 16) & 0xFFFFFF)
            for m in re.finditer(r'case 0x([0-9A-Fa-f]+): \{ func_table_tail\(_j\)', line):
                self.cross_func_targets.add(int(m.group(1), 16))

        return fixed_lines

    def _generate_registration(self, functions, ram_entries=()):
        """Generate the header with forward declarations and registration function."""
        lines = []
        lines.append('/* Auto-generated — forward declarations + registration */')
        lines.append('#ifndef RECOMP_FUNCS_H')
        lines.append('#define RECOMP_FUNCS_H')
        lines.append('')
        lines.append('#include <genrecomp/genrecomp.h>')
        # Every generated .c file (ROM chunks and RAM code) includes this header.
        if getattr(self.translator, 'trace_timing', False):  # translator is optional here
            lines.append('#include <genrecomp/timing_trace.h>')
        lines.append('')
        # MSVC-compatible helpers for post-increment/pre-decrement addressing modes
        lines.append('/* Post-increment read: read from (An) then An += size */')
        for sz in [8, 16, 32]:
            inc = sz // 8
            step = '(n == 7 ? 2 : 1)' if sz == 8 else str(inc)   # byte (A7)+ moves SP by 2
            lines.append(f'static inline uint{sz}_t _postinc{sz}(int n) {{ uint{sz}_t v = bus_read{sz}(g_m68k.a[n]); g_m68k.a[n] += {step}; return v; }}')
        lines.append('/* Pre-decrement read: An -= size then read from (An) */')
        for sz in [8, 16, 32]:
            dec = sz // 8
            step = '(n == 7 ? 2 : 1)' if sz == 8 else str(dec)   # byte -(A7) moves SP by 2
            lines.append(f'static inline uint{sz}_t _predec{sz}(int n) {{ g_m68k.a[n] -= {step}; return bus_read{sz}(g_m68k.a[n]); }}')
        lines.append('')

        # Forward declarations
        for func in functions:
            lines.append(f'void {func["name"]}(void);')
        for _, name in ram_entries:
            lines.append(f'void {name}(void);  /* RAM code entry (guarded) */')
        lines.append('')

        # Registration function
        lines.append('static inline void recomp_register_all(void) {')
        for func in functions:
            lines.append(f'    func_table_register(0x{func["start"]:06X}, {func["name"]});')
        for address, name in ram_entries:
            lines.append(f'    func_table_register(0x{address:06X}, {name});  /* RAM code */')
        lines.append('}')
        lines.append('')
        lines.append('#endif /* RECOMP_FUNCS_H */')

        self.sources['recomp_funcs.h'] = '\n'.join(lines)


def main():
    import argparse
    parser = argparse.ArgumentParser(description='genrecomp 68K recompiler')
    parser.add_argument('rom', help='Path to Genesis ROM file')
    parser.add_argument('--output-dir', '-o', default='src/recomp', help='Output directory for generated C files')
    parser.add_argument('--config', '-c', help='Title config JSON (title, seeds, code_ranges)')
    parser.add_argument('--instrument-call-timing', action='store_true',
                        help='separate opt-in: timed JSR (xxx).L (20 cycles), BSR.B/.W (18) and RTS (16) '
                             'closing each interval at the stack-operation boundary; independent of '
                             '--instrument-timing, all other forms keep legacy behaviour')
    parser.add_argument('--instrument-timing', action='store_true',
                        help='emit opt-in bus_insn_begin/end brackets for the pilot instruction forms '
                             '(MOVE, LEA, MOVEQ, ANDI.B/.W #i,Dn, EOR.W Dn,Dn, ADDQ.W #i8,Dn, '
                             'ADD.W (An)+,Dn, CLR.W (An)+, CMPA.L #imm,An, even-target BRA.B/.W, Bcc.B/.W, '
                             'DBRA); all other instructions keep the legacy bus-driven behaviour')
    parser.add_argument('--require-timing', action='store_true',
                        help='enable --instrument-timing and --instrument-call-timing, and fail generation '
                             'on any instruction that has no nominal timing rule (static odd-target '
                             'abort paths of otherwise timed branches and calls are accepted)')
    parser.add_argument('--trace-timing', action='store_true',
                        help='emit opt-in genrecomp_timing_trace_instruction(logical_pc) at the start of '
                             'every translated instruction; independent of the timing instrumentation flags')
    args = parser.parse_args()

    import json
    cfg = json.load(open(args.config)) if args.config else {}
    print(f"=== genrecomp recompiler: {cfg.get('title', args.rom)} ===\n")

    rom = GenesisROM(args.rom)
    rom.print_info()

    import ramcode
    from analyze import (DispatchConfigError, DispatchConflict, ExclusionConflict, UnresolvedRootError,
                         VectorOmissionError)
    ram_spans = ramcode.parse_ram_code(cfg, rom.size, GenerationError)
    ramcode.check_not_seeded(ram_spans, cfg, GenerationError)
    for span in ram_spans:
        print(f"RAM code: {span}, {len(span.entries)} declared entr{'y' if len(span.entries) == 1 else 'ies'}")

    print("\n--- Phase 1: Analysis ---")
    analyzer = M68KAnalyzer(rom)
    try:
        analyzer.load_config(cfg)
    except (VectorOmissionError, DispatchConfigError) as error:
        raise GenerationError(str(error)) from error
    analyzer.excluded = [(s.source_lo, s.source_hi, s.label) for s in ram_spans]
    try:
        analyzer.analyze()
    except (ExclusionConflict, UnresolvedRootError, DispatchConfigError, DispatchConflict) as error:
        raise GenerationError(str(error)) from error

    # Promote existing, overlap-checked instructions to entries. Never start a
    # second disassembly here: recursive descent already followed static edges.
    extra_entries = set()
    for func in analyzer.functions.values():
        for call_addr in func['calls']:
            if call_addr not in analyzer.functions and 0x200 <= call_addr < rom.size:
                extra_entries.add(call_addr)
    # Also scan decoded instructions for static transfers.
    for addr, (mnemonic, _, _, raw) in analyzer.instructions.items():
        if mnemonic.split('.')[0] in ('jmp', 'jsr', 'bra', 'bsr'):
            target = decode_control_target(raw, addr)
            if target is not None and target in analyzer.instructions and target not in analyzer.functions:
                extra_entries.add(target)

    extra_entries &= analyzer.instructions.keys()
    if extra_entries:
        print(f"\n--- Phase 1.5: Promoting {len(extra_entries)} decoded entries ---")
        analyzer._build_functions(extra_entries | set(analyzer.functions.keys()))
        print(f"Now have {len(analyzer.functions)} functions, {len(analyzer.instructions)} instructions")

    print("\n--- Phase 2: Code Generation ---")
    translator = M68KTranslator(rom, analyzer.labels, instrument_timing=args.instrument_timing,
                                  instrument_call_timing=args.instrument_call_timing,
                                  trace_timing=args.trace_timing, require_timing=args.require_timing)
    translator.pc_switches = analyzer.pc_switches
    generator = CodeGenerator(rom, analyzer, translator, args.output_dir)
    generator.title = cfg.get('title', rom.title_overseas or 'a Genesis ROM')
    generator.ramcode = ram_spans
    generator.generate_all()

    print("\nDone!")


if __name__ == '__main__':
    try:
        main()
    except GenerationError as error:
        print(f'genrecomp: generation failed: {error}', file=sys.stderr)
        sys.exit(1)
