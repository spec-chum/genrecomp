"""SingleStepTests runner for the 68000 control-flow and trap families, using actual emitted C.

Covers Bcc, DBcc, BSR, JMP, JSR, RTS, RTR, RTE, CHK and TRAP. Each vector is emitted
by CodeGenerator as a one-instruction function (external targets: tail/call plus the
fall-through tail). Bcc, DBcc and static JMP are also emitted with a local target
(goto). A vector passes only if every emitted variant matches the next PC (final
PC - 4), transfer route and exception vector, D/A registers, USP/SSP, defined flags
and SR control bits, sparse memory including pushed words and exception frames, and
per-byte operand access counts. Stack and exception effects come from the production
src/func_table.c and src/address_error.c.

Odd instruction targets of Bcc, DBcc, BSR, JMP, JSR, RTS, RTR and RTE are run: a
program-space read address error for the raw target must be raised (by the emitted code,
or by the checked return entry points) and the production runtime must build the
14-byte frame and enter vector 3. The runner's state comes only from the vector's
initial state; reference final values are used only as expectations and to select the
cohort. An odd static target has no local-goto variant. Returns run in a frameless
top-level activation, so the dispatcher's activation/anchor rules are not exercised.

CHK.W operand faults also run. The production runtime must enter vector 3 before
any bound read or CHK comparison, and stack the original SR. The one known SST
postincrement disagreement is reported separately from passes and failures. Other
operand address errors and trace entry remain skips. A user-mode RTE is skipped
unless --suite privilege is given.

--suite privilege (opt-in; the default families are unchanged) validates the user-mode
privilege violation, vector 8, of every privileged form the generator guards: RTE,
MOVE to SR, MOVE USP,An, MOVE An,USP and ANDI/ORI/EORI to SR. Each family file is a
SingleStepTests vector file of that name (RTE, MOVEtoSR, MOVEtoUSP, MOVEfromUSP,
ANDItoSR, ORItoSR, EORItoSR); naming one of the six non-RTE families in --families runs
the same user-mode check. Only vectors which start in user mode run; supervisor-mode
vectors are counted as skips (supervisor RTE is covered by the default suite). The
reference must show exactly the vector 8 operand accesses: three stack writes (the
frame holds the pre-fault SR and the instruction's address) and two vector reads, with
no operand access. The runner requires the exception route once with
vector 8, the stacked PC to be the instruction address and, separately, the inline PC
(the next instruction) the generator passes for an RTE resuming inline, plus SSP/USP
banks, the supervisor-mode SR (T cleared) and the frame bytes.

Not compared: prefetch state, the instruction fetches (including the
failed odd-target bus beat, which the recompiled code never issues), access order and
cycles. Timed emission and analyzer-discovered jump tables are not exercised.

Known SST/WinUAE odd-target stacked-PC disagreements (DBcc, and JSR with d16(An), d8(An,Xn),
d16(PC) or d8(PC,Xn); see docs/cpu-validation.md) are classified only when the reference shows
the audited SST frame (P+4 and the displacement target for DBcc) and the failing vector differs
from SST in exactly the route's stacked PC and those frame bytes, the native PC being WinUAE's
(DBcc target+2, JSR P+2). Anything else stays a failure. A cohort vector which stacks the raw
SST PC is also a failure. Matches are written to winuae-stacked-pc-disagreements.jsonl, are
counted apart from passes and do not affect the exit status.

One decoder limitation is known: Capstone 5.0.6 returns dc.w for Bcc.B with displacement
$FF. A conditional branch of that form which the reference did not take is counted and
listed as a known limitation. It is not run, is not a pass and does not affect the exit
status. All other decoding/translation/coverage failures are errors.

The upstream DBcc file has no vector whose counter expires. Each DBcc vector which
loops is therefore also run with Dn.w = 0 (expect Dn.w = $FFFF and fall-through).
These synthetic cases are derived from the PRM, not the reference, and are reported
separately from the vector counts.
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import re
import shutil
import struct
import subprocess
import sys
from types import SimpleNamespace

from validation_common import EXE_SUFFIX, arguments, load_decoder

CONDITIONS = ('hi', 'ls', 'cc', 'cs', 'ne', 'eq', 'vc', 'vs', 'pl', 'mi', 'ge', 'lt', 'gt', 'le')
# SingleStepTests file name -> base mnemonics its vectors may decode to.
FAMILIES = {
    'Bcc': {f'b{cc}' for cc in CONDITIONS} | {'bra'},
    'DBcc': {f'db{cc}' for cc in CONDITIONS + ('t', 'f', 'ra')},
} | {name: {name.lower()} for name in ('BSR', 'JMP', 'JSR', 'RTS', 'RTR', 'RTE', 'CHK', 'TRAP')}
# Privileged forms (vector 8 in user mode), validated only by --suite privilege or by naming
# them. The first six have no meaningful default run, so they are not default families.
PRIVILEGE_ONLY = {'MOVEtoSR': 'move', 'MOVEtoUSP': 'move', 'MOVEfromUSP': 'move',
                  'ANDItoSR': 'andi', 'ORItoSR': 'ori', 'EORItoSR': 'eori'}
PRIVILEGE_OPERANDS = {'MOVEtoSR': r'.*, sr', 'MOVEtoUSP': r'a[0-7], usp', 'MOVEfromUSP': r'usp, a[0-7]',
                      'ANDItoSR': r'#.*, sr', 'ORItoSR': r'#.*, sr', 'EORItoSR': r'#.*, sr'}
PRIVILEGE_SUITE = ['RTE', *PRIVILEGE_ONLY]
DEFAULT_FAMILIES = list(FAMILIES)
FAMILIES |= {name: {mnemonic} for name, mnemonic in PRIVILEGE_ONLY.items()}
PRIVILEGE_VECTOR = 8
# Families which may also be emitted as a goto inside one function.
LOCAL_FAMILIES = {'Bcc', 'DBcc', 'JMP'}

# Families whose odd-target address error is run. The others are skipped.
ODD_TARGET_FAMILIES = {'Bcc', 'DBcc', 'BSR', 'JMP', 'JSR', 'RTS', 'RTR', 'RTE'}
ADDRESS_ERROR_VECTOR = 3

# Transfer routes, matching control_flow_runner.c.
TAIL, CALL, LOCAL, FALL, JSR, RTS, RTE, EXCEPTION, ADDRESS_ERROR = (1 << n for n in range(9))
DISPATCH_ROUTES = {'Bcc': TAIL, 'DBcc': TAIL, 'JMP': TAIL, 'BSR': JSR, 'JSR': JSR,
                   'RTS': RTS, 'RTR': RTS, 'RTE': RTE, 'CHK': TAIL, 'TRAP': EXCEPTION}
# An odd return target is found by the runtime, so the return entry point is on the route.
RETURN_ROUTES = {'RTS': RTS, 'RTR': RTS, 'RTE': RTE}
VARIANTS = ('dispatch', 'local')

# Production translation units and the entry points the harness wraps.
RUNTIME = {
    'func_table.c': ('func_table_logical_pc', 'func_table_tail', 'func_table_call',
                     'func_table_jsr', 'func_table_rts', 'func_table_rts_checked'),
    'address_error.c': ('func_table_logical_pc', 'm68k_sync_exception', 'm68k_sync_privilege', 'm68k_rte',
                        'm68k_rte_checked', 'm68k_address_error'),
}

args = arguments(__doc__, 'control-flow', families=list(FAMILIES), default_families=DEFAULT_FAMILIES,
                 suites={'privilege': (PRIVILEGE_SUITE, 'control-flow-privilege')}, jobs=True)
from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000
from generate import CodeGenerator, GenerationError, M68KTranslator
from analyze import decode_control_operand, decode_instruction

decoder = load_decoder(args.tests)


def register_values(state):
    return [state[f'd{i}'] for i in range(8)] + [state[f'a{i}'] for i in range(7)] + [
        state['ssp'] if state['sr'] & 0x2000 else state['usp']]


def integers(values):
    return '{' + ','.join(f'0x{v:08X}u' for v in values) + '}'


def transaction_bytes(tx):
    address = tx[3] & 0xFFFFFF
    if tx[4] == '.w':
        return [address, (address + 1) & 0xFFFFFF]
    if tx[4] == '.b' and tx[6] != tx[7]:
        return [(address + (1 if tx[7] else 0)) & 0xFFFFFF]
    raise ValueError(f'Unexpected transaction width/lanes: {tx}')


def entered(test, vector):
    """True if the reference took this exception: vector fetch, stacking and S set."""
    reads = {tx[3] for tx in test['transactions']
             if tx[0] == 'r' and tx[2] == 5 and tx[4] == '.w'}
    return ({vector * 4, vector * 4 + 2} <= reads and bool(test['final']['sr'] & 0x2000)
            and any(tx[0] == 'w' for tx in test['transactions']))


def stacked_long(state, offset):
    """Big-endian longword at SSP + offset in a reference state."""
    ram = dict(state['ram'])
    return int.from_bytes(bytes(ram[(state['ssp'] + offset + n) & 0xFFFFFF] for n in range(4)), 'big')


def address_faults(test):
    return [tx for tx in test['transactions'] if tx[0] in ('re', 'we')]


def checks_privilege(family):
    """True if this family's user-mode vector 8 entry is validated rather than skipped."""
    return family in PRIVILEGE_ONLY or (family == 'RTE' and args.suite == 'privilege')


def privilege_reference(test, address):
    """Verify the reference took exactly a vector 8 entry and nothing else.

    Returns (reads, writes) of the six stacked bytes and four vector bytes it must show. The
    stacked PC is the instruction's own address (restart PC) and the stacked SR the SR in
    force, with T still set; the handler is the vector 8 longword."""
    initial, final = test['initial'], test['final']
    ssp = initial['ssp']
    frame = stacked_long(final, 0)
    if frame >> 16 != initial['sr'] or frame & 0xFFFF != address >> 16:
        raise ValueError(f'vector 8 frame {frame:08X} is not SR {initial["sr"]:04X} and the PC high word')
    if stacked_long(final, 2) != address:
        raise ValueError('vector 8 frame PC is not the instruction address')
    ram = dict(initial['ram'])
    handler = int.from_bytes(bytes(ram[32 + n] for n in range(4)), 'big')
    if (final['pc'] - 4 - handler) & 0xFFFFFF or final['ssp'] != ssp - 6 or final['usp'] != initial['usp']:
        raise ValueError('vector 8 handler or stack banks do not match the reference')
    if final['sr'] != (initial['sr'] | 0x2000) & 0x7FFF:
        raise ValueError('vector 8 SR is not the supervisor SR with T cleared')
    reads = Counter(range(32, 36))
    writes = Counter((ssp - 6 + n) & 0xFFFFFF for n in range(6))
    return reads, writes


def chk_fault_reference(test, opcode, faults):
    """Validate that the reference took vector 3 directly on a CHK bound read."""
    initial, final = test['initial'], test['final']
    pc_relative = (opcode & 0x3F) in (0x3A, 0x3B)
    fc = (4 if initial['sr'] & 0x2000 else 0) | (2 if pc_relative else 1)
    ssw = stacked_long(final, 0) >> 16
    fault = faults[0]
    if (len(faults) != 1 or fault[0] != 're' or fault[2] != fc
            or fault[4] != '.w' or ssw & 0x1F != (0x10 | fc)):
        raise ValueError('reference CHK fault is not a single word read of its bound')
    # Vector 3 must preserve the flags CHK would otherwise be free to change.
    if (stacked_long(final, 8) >> 16 != initial['sr']
            or final['sr'] != (initial['sr'] | 0x2000) & 0x7FFF
            or final['ssp'] != (initial['ssp'] - 14) & 0xFFFFFFFF):
        raise ValueError('reference CHK fault does not preserve SR or push a single vector-3 frame')


# JSR EAs for which current WinUAE (MC68000 cycle-exact, e99268e4) and SST stack different PCs
# for a failed odd-target fetch, keyed by mode (5, 6) or by mode 7 EA ($3A, $3B). DBcc differs
# too. See docs/cpu-validation.md, "Odd-target stacked PC audit".
JSR_WINUAE_MODES = {5: 'd16(An)', 6: 'd8(An,Xn)', 0x3A: 'd16(PC)', 0x3B: 'd8(PC,Xn)'}


def winuae_stacked_pc_disagreement(family, test, opcode, fault):
    """(form, SST PC, WinUAE PC) if this odd-target vector is a known SST/WinUAE split.

    Only a DBcc, or a JSR with a displacement or index EA, can match. The reference must
    show the SST frame (P+4) and the odd target the audit assumes, otherwise this raises
    and the vector is a coverage error. Whether native stacks the WinUAE PC is decided later."""
    if family == 'DBcc':
        form = 'DBcc'
    else:
        ea = (opcode & 0x3F) if opcode & 0x38 == 0x38 else (opcode >> 3) & 7
        if family != 'JSR' or ea not in JSR_WINUAE_MODES:
            return None
        form = f'JSR {JSR_WINUAE_MODES[ea]}'
    initial, final = test['initial'], test['final']
    address = (initial['pc'] - 4) & 0xFFFFFFFF
    target = stacked_long(final, 2)
    sst = stacked_long(final, 10)
    if (not fault or fault[2] not in (2, 6) or fault[0] != 're' or not target & 1
            or sst != (address + 4) & 0xFFFFFFFF):
        raise ValueError(f'{form} odd-target frame is not the audited SST P+4 frame')
    if family == 'DBcc':
        displacement = initial['prefetch'][1]
        if target != (address + 2 + displacement - ((displacement & 0x8000) << 1)) & 0xFFFFFFFF:
            raise ValueError('DBcc odd target is not its displacement target')
        return form, sst, (target + 2) & 0xFFFFFFFF
    return form, sst, (address + 2) & 0xFFFFFFFF


def skip_reason(family, test):
    """Name of the out-of-scope case the reference took, or None. Raises if unverifiable."""
    initial = test['initial']
    if checks_privilege(family) and initial['sr'] & 0x2000:
        return 'supervisor_mode'  # Not this suite. Supervisor RTE is in the default one.
    faults = address_faults(test)
    if faults:
        # Verify against the reference's own vector-3 frame: SSW at +0, access address at +2.
        if not entered(test, ADDRESS_ERROR_VECTOR):
            raise ValueError('address-error transaction without vector 3 entry')
        address = stacked_long(test['final'], 2)
        first = faults[0]
        if not address & 1 or (address & 0xFFFFFE) != (first[3] & 0xFFFFFE):
            raise ValueError(f'address-error frame ({address:08X}) does not match an odd access')
        if family == 'CHK':
            return None  # Validated as an operand read after decoding the instruction.
        if first[2] not in (2, 6):
            return 'address_error'
        if first[0] != 're':
            raise ValueError('program-space address error on a write')
        if family not in ODD_TARGET_FAMILIES:
            return 'odd_instruction_target'
        if len(faults) != 1:
            raise ValueError('odd target with more than one failed access')
        # Program read: R set and function code 2 or 6 in the reference status word.
        if stacked_long(test['final'], 0) >> 16 & 0x13 != 0x12:
            raise ValueError('odd-target status word is not a program-space read')
        return None
    if not initial['sr'] & 0x2000 and (family == 'RTE' or family in PRIVILEGE_ONLY):
        if not entered(test, PRIVILEGE_VECTOR):
            raise ValueError('user-mode privileged instruction without privilege violation')
        return None if checks_privilege(family) else 'privilege_violation'
    if initial['sr'] & 0x8000 and entered(test, 9):
        return 'trace_exception'
    return None


def condition(sr, number):
    """Reference 68000 condition code, used only to label skips and coverage."""
    c, v, z, n = (bool(sr & bit) for bit in (1, 2, 4, 8))
    return (True, False, not c and not z, c or z, not c, c, not z, z, not v, v, not n, n,
            n == v, n != v, not z and n == v, z or n != v)[number]


def known_decoder_limitation(family, test, opcode, decoded):
    """Reason if this is the known undecodable Bcc.B, confirmed untaken, otherwise None.

    Requires a conditional branch opcode (not BRA or BSR) with displacement $FF, the exact
    dc.w decode of that word, and a reference which only fell through: condition false,
    PC advanced by 2, no state change and no bus access beyond one instruction fetch.
    """
    number = (opcode >> 8) & 15
    if family != 'Bcc' or opcode & 0xF0FF != 0x60FF or number < 2:
        return None
    if decoded != ('dc.w', f'${opcode:04x}', 2, opcode.to_bytes(2, 'big')):
        return None
    initial, final = test['initial'], test['final']
    changed = any(initial.get(key) != final.get(key)
                  for key in initial.keys() | final.keys() if key not in ('pc', 'prefetch', 'ram'))
    bus = [tx for tx in test['transactions'] if tx[0] != 'n']
    if (condition(initial['sr'], number) or changed or dict(initial['ram']) != dict(final['ram'])
            or final['pc'] != (initial['pc'] + 2) & 0xFFFFFFFF or len(bus) != 1):
        return None
    kind, _, function_code, access, width = bus[0][:5]
    if (kind != 'r' or function_code not in (2, 6) or width != '.w'
            or access != initial['pc'] & 0xFFFFFF):
        return None
    return 'untaken_bcc_b_ff_decoded_as_dc_w'


def operand_accesses(family, test, size, opcode, address, fault):
    """Per-byte operand (reads, writes) Counters from the reference bus log.

    The single failed read is checked separately. Native code raises before issuing
    it, whether it is an instruction fetch or a CHK operand."""
    initial, final = test['initial'], test['final']
    target = (final['pc'] - 4) & 0xFFFFFF
    # Instruction fetches allowed in program space: the instruction stream, the new
    # prefetch queue and, for DBcc, the speculative fetch of the branch target.
    fetch = Counter((initial['pc'] + n) & 0xFFFFFF for n in range(0, size, 2))
    fetch.update([target, (target + 2) & 0xFFFFFF])
    if family == 'DBcc':
        displacement = int.from_bytes(initial['prefetch'][1].to_bytes(2, 'big'), 'big', signed=True)
        fetch[(address + 2 + displacement) & 0xFFFFFF] += 1
    pc_operand = family == 'CHK' and (opcode >> 3) & 7 == 7 and opcode & 7 in (2, 3)
    reads, writes = Counter(), Counter()
    program_operands = 0
    for tx in test['transactions']:
        if tx[0] == 'n' or tx is fault:
            continue
        if tx[0] not in ('r', 'w'):
            raise ValueError(f'unsupported bus transaction kind: {tx[0]}')
        if tx[0] == 'r' and tx[2] in (2, 6):
            if tx[4] == '.w' and fetch[tx[3]]:
                fetch[tx[3]] -= 1
                continue
            program_operands += 1
            if not pc_operand or program_operands > 1:
                raise ValueError(f'unexplained program-space read at {tx[3]:06X}')
        (reads if tx[0] == 'r' else writes).update(transaction_bytes(tx))
    if pc_operand and program_operands != (0 if fault else 1):
        raise ValueError('PC-relative CHK operand read not identified')
    return reads, writes


def form_name(family, mnemonic, opcode):
    if family == 'MOVEtoSR':
        mode, register = (opcode >> 3) & 7, opcode & 7
        return f'move_to_sr_ea_{mode}_{register if mode == 7 else "n"}'
    if family in ('Bcc', 'DBcc', 'BSR'):
        size = '' if family == 'DBcc' else ('.w' if not opcode & 0xFF else '.b')
        return mnemonic.split('.')[0] + size
    if family in ('JMP', 'JSR', 'CHK'):
        mode, register = (opcode >> 3) & 7, opcode & 7
        return f'ea_{mode}_{register if mode == 7 else "n"}'
    return mnemonic


def outcome(family, test, opcode, vector):
    initial, final = test['initial'], test['final']
    if vector == ADDRESS_ERROR_VECTOR:
        return 'operand_address_error' if family == 'CHK' else 'odd_target'
    if family == 'Bcc':
        return 'taken' if condition(initial['sr'], (opcode >> 8) & 15) else 'not_taken'
    if family == 'DBcc':
        if condition(initial['sr'], (opcode >> 8) & 15):
            return 'condition_true'
        return 'expired' if not initial[f'd{opcode & 7}'] & 0xFFFF else 'looped'
    if family == 'CHK':
        if not vector:
            return 'in_bounds'
        return 'trap_negative' if final['sr'] & 8 else 'trap_above'
    if family == 'TRAP':
        return f'vector_{vector}'
    if vector == PRIVILEGE_VECTOR:
        return 'privilege_violation'
    return 'executed'


def emit(phys, decoded, variant):
    """C body for one variant, or None if that variant does not exist for this instruction.

    Translation happens at the 24-bit physical address, as in production; the harness
    enters at the raw address so the dispatcher supplies the logical-PC bias."""
    mnemonic, operands, size, raw = decoded
    base = mnemonic.split('.')[0]
    control = decode_control_operand(raw, phys)
    target = None if control is None else control[1] & 0xFFFFFF
    if variant == 'dispatch':
        if target == phys and base not in ('bsr', 'jsr'):
            return None  # A branch to itself is always a local goto.
        labels = {}
        analyzer = SimpleNamespace(instructions={phys: decoded}, labels=labels)
        generator = CodeGenerator(None, analyzer, M68KTranslator(None, labels), None)
        ends = base in ('rts', 'rtr', 'rte')
        function = {'start': phys, 'end': phys + size, 'name': 'cf_operation', 'insn_addrs': [phys],
                    'insn_count': 1, 'size': size, 'has_return': ends}
        following = {'start': phys + size, 'name': 'cf_next'}
        lines = generator._generate_function(function, following)
        start = lines.index('void cf_operation(void) {')
        return '\n'.join(lines[start + 1:-1])
    if control is None:
        return None
    relative, unmasked = control
    # A goto keeps the logical-PC bias: invalid for a relative target which wraps 24 bits.
    # An odd target is never an instruction, so there is no label to go to.
    if relative and unmasked != target or target & 1:
        return None
    label = f'loc_{target:06X}'
    labels = {target: label}
    translator = M68KTranslator(None, labels)
    translator.local_instructions = {phys, target}
    lines = [line for line in translator.translate_instruction(
        phys, mnemonic, operands, raw, phys, phys + size) if line != f'{label}:']
    if f'goto {label};' not in '\n'.join(lines):
        raise ValueError(f'local target was not emitted as a goto: {lines}')
    return '\n'.join(lines + [f'    cf_fallthrough(0x{phys + size:06X}u);', '    return;',
                              f'{label}:', f'    cf_local(0x{target:06X}u);'])


def build_cases(family):
    data = (args.tests / 'v1' / f'{family}.json.bin').read_bytes()
    magic, total = struct.unpack_from('<II', data)
    if magic != 0x1A3F5D71:
        raise ValueError('Unrecognised SingleStep binary format')
    cs = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)
    position = 8
    built = SimpleNamespace(total=total, selected=0, skips=Counter(), forms=Counter(),
                            outcomes=Counter(), variants=Counter(), errors=[], limitations=[],
                            details={}, winuae={}, winuae_matched={},
                            cases=[], cells=[], operations={}, tests={}, synthetic={})
    for index in range(total):
        position, test = decoder.decode_test(data, position)
        initial = test['initial']
        opcode = initial['prefetch'][0]

        def unrun():
            return {'index': index, 'name': test['name'], 'opcode': f'{opcode:04X}',
                    'prefetch': initial['prefetch']}

        def error(message):
            built.errors.append(unrun() | {'error': message})

        try:
            reason = skip_reason(family, test)
        except (KeyError, ValueError) as problem:
            error(f'unverified exception case: {problem!r}')
            continue
        if reason:
            built.skips[reason] += 1
            continue
        ram = dict(initial['ram'])
        address = (initial['pc'] - 4) & 0xFFFFFFFF
        phys = address & 0xFFFFFF
        raw = struct.pack('>HH', *initial['prefetch']) + bytes(
            ram.get((initial['pc'] + n) & 0xFFFFFF, 0) for n in range(8))
        decoded = decode_instruction(cs, raw, phys)
        if decoded is None:
            error('68000 instruction does not decode')
            continue
        limitation = known_decoder_limitation(family, test, opcode, decoded)
        if limitation:
            built.limitations.append(unrun() | {'limitation': limitation})
            continue
        mnemonic, operands, size, instruction_bytes = decoded
        if mnemonic.split('.')[0] not in FAMILIES[family]:
            error(f'unexpected mnemonic: {mnemonic} {operands}')
            continue
        if family in PRIVILEGE_ONLY and not re.fullmatch(PRIVILEGE_OPERANDS[family], operands.lower()):
            error(f'unexpected operands: {mnemonic} {operands}')
            continue
        try:
            vector, known = 0, None
            faults = address_faults(test)
            fault = faults[0] if faults else None
            fault_program = bool(fault and fault[2] in (2, 6))
            if fault:
                vector = ADDRESS_ERROR_VECTOR
                if family == 'CHK':
                    chk_fault_reference(test, opcode, faults)
                known = winuae_stacked_pc_disagreement(family, test, opcode, fault)
            elif family == 'TRAP':
                vector = 32 + (opcode & 15)
                if not entered(test, vector):
                    raise ValueError(f'reference did not enter TRAP vector {vector}')
            elif checks_privilege(family):
                vector = PRIVILEGE_VECTOR
                if not entered(test, vector):
                    raise ValueError('reference did not enter the privilege violation vector')
            elif family == 'CHK' and any(tx[0] == 'w' for tx in test['transactions']):
                vector = 6
                if not entered(test, vector):
                    raise ValueError('reference CHK wrote memory without entering vector 6')
            if vector:
                stacked_long(test['final'], 2)  # the reference frame must be present
            if vector == PRIVILEGE_VECTOR:
                # Exactly the vector 8 entry: no operand read or write, no extra bus access.
                reads, writes = privilege_reference(test, address)
                seen_reads, seen_writes = operand_accesses(family, test, size, opcode, address, None)
                if (seen_reads, seen_writes) != (reads, writes):
                    raise ValueError('privilege violation reference shows operand or extra accesses')
            else:
                reads, writes = operand_accesses(family, test, size, opcode, address, fault)
                if fault and family == 'CHK':
                    ssp = test['final']['ssp']
                    if reads != Counter(range(12, 16)) or writes != Counter((ssp + n) & 0xFFFFFF for n in range(14)):
                        raise ValueError('reference CHK fault shows accesses beyond the vector-3 frame and vector')
            bodies = {}
            for variant in VARIANTS if family in LOCAL_FAMILIES else VARIANTS[:1]:
                body = emit(phys, decoded, variant)
                if body is not None:
                    bodies[variant] = body
            if not bodies:
                raise ValueError('no emitted variant for this instruction')
        except (GenerationError, KeyError, ValueError) as problem:
            error(str(problem))
            continue

        # CHK: X is unaffected and N defined only when it traps; Z, V and C are undefined.
        # A faulting bound read aborts before CHK changes any flags.
        mask = (0x18 if vector == 6 else 0x10) if family == 'CHK' and not fault else 0x1F
        result = outcome(family, test, opcode, vector)
        scenarios = [(test, reads, writes, result in ('taken', 'looped'), False)]
        if result == 'looped':
            built.synthetic[index] = expiry_test(test, f'd{opcode & 7}')
            scenarios.append((built.synthetic[index], Counter(), Counter(), False, True))
        for scenario, scenario_reads, scenario_writes, branched, synthetic in scenarios:
            for variant, body in bodies.items():
                if vector == ADDRESS_ERROR_VECTOR:
                    # Taken odd targets have no local variant. All bits are required.
                    routes = ADDRESS_ERROR | RETURN_ROUTES.get(family, 0)
                elif variant == 'dispatch':
                    routes = EXCEPTION if vector else DISPATCH_ROUTES[family]
                else:
                    routes = LOCAL if family == 'JMP' or branched else FALL
                operation = built.operations.setdefault(body, len(built.operations))
                add_case(built, index, scenario, variant, operation, routes, mask,
                         scenario_reads, scenario_writes, vector, synthetic, size, fault_program)
                if not synthetic:
                    built.variants[variant] += 1
        built.selected += 1
        built.forms[form_name(family, mnemonic, opcode)] += 1
        built.outcomes[result] += 1
        built.details[index] = {'index': index, 'name': test['name'], 'mnemonic': mnemonic,
                                'operands': operands, 'bytes': instruction_bytes.hex(),
                                'address': address, 'flag_mask': mask, 'code': bodies}
        built.tests[index] = test
        if known:
            built.winuae[index] = known
    unrun_total = sum(built.skips.values()) + len(built.limitations) + len(built.errors)
    if total != built.selected + unrun_total:
        raise RuntimeError(f'{family}: vector accounting does not add up')
    return built


def expiry_test(test, register):
    """Synthetic DBcc case: the same looping vector with an exhausted word counter."""
    initial = dict(test['initial'])
    initial[register] &= 0xFFFF0000
    final = dict(initial, pc=(initial['pc'] + 4) & 0xFFFFFFFF)
    final[register] |= 0xFFFF
    return {'name': f'{test["name"]} (synthetic expiry)', 'initial': initial, 'final': final,
            'transactions': []}


def add_case(built, index, test, variant, operation, routes, mask, reads, writes, vector,
             synthetic, size, fault_program):
    """Append one runner case and its sparse memory cells."""
    initial, final = test['initial'], test['final']
    ram, after = dict(initial['ram']), dict(final['ram'])
    address = (initial['pc'] - 4) & 0xFFFFFFFF
    next_pc = (final['pc'] - 4) & 0xFFFFFFFF
    # Expectations only. The vector-3 frame holds the access address at +2 and the PC at
    # +10; the short exception frame holds the PC at +2.
    fault_address = stacked_long(final, 2) if vector == ADDRESS_ERROR_VECTOR else 0
    pc_offset = 10 if vector == ADDRESS_ERROR_VECTOR else 2
    stacked_pc = stacked_long(final, pc_offset) if vector else 0
    # TRAP and CHK pass one PC for both arguments. A privilege violation stacks the instruction
    # itself and reports the next instruction as the PC at which an RTE continues inline.
    inline_pc = (address + size) & 0xFFFFFFFF if vector == PRIVILEGE_VECTOR else stacked_pc
    # A CHK trap's undefined flags also appear in the low byte of the SR it stacks.
    masks = {(final['ssp'] + 1) & 0xFFFFFF: 0xE0 | mask} if vector == 6 else {}
    addresses = sorted(set(ram) | set(after) | set(reads) | set(writes))
    offset = len(built.cells)
    for a in addresses:
        built.cells.append('{' + f'{a}u,{ram.get(a, 0)},{after.get(a, ram.get(a, 0))},'
                           f'{int(a in ram)},{masks.get(a, 0xFF)},{reads[a]},{writes[a]}' + '}')
    number = VARIANTS.index(variant) + (len(VARIANTS) if synthetic else 0)
    built.cases.append(
        '{' + integers(register_values(initial)) + ',' + integers(register_values(final))
        + f',{initial["sr"]},{final["sr"]},{mask},{initial["prefetch"][0]},{index},{number},'
        f'{operation},{offset},{len(addresses)},{initial["usp"]}u,{initial["ssp"]}u,'
        f'{final["usp"]}u,{final["ssp"]}u,{address}u,{next_pc}u,{vector},{stacked_pc}u,'
        f'{fault_address}u,{routes},{inline_pc}u,{int(fault_program)}'
        + '}')


def cases_header(built):
    functions = [f'static void cf_operation_{op}(void) {{\n{body}\n}}'
                 for body, op in built.operations.items()]
    table = ',\n'.join(f'cf_operation_{op}' for op in range(len(built.operations)))
    return ('\n'.join(functions)
            + '\nstatic void (*const operations[])(void) = {\n' + table + '\n};\n'
            + 'static void execute(unsigned operation) { operations[operation](); }\n'
            + 'static const Cell initial_cells[] = {\n' + ',\n'.join(built.cells) + '\n};\n'
            + 'static const Case cases[] = {\n' + ',\n'.join(built.cases) + '\n};\n')


def shape(mnemonic, operands):
    """Instruction text with register numbers and constants removed, to group failures."""
    text = re.sub(r'#-?\$?[0-9a-fA-F]+', '#imm', operands)
    text = re.sub(r'-?\$[0-9a-fA-F]+', 'X', text)
    text = re.sub(r'\b([ad])[0-7]\b', lambda m: m.group(1).upper() + 'n', text)
    return f'{mnemonic} {text}'.strip()


def known_chk_postinc_disagreement(record):
    """Match only the disputed early An increment, with every other check passing."""
    opcode = int(record['opcode'], 16)
    reg = opcode & 7
    if (record['mnemonic'].split('.')[0] != 'chk' or record['control']['expected_vector'] != ADDRESS_ERROR_VECTOR
            or (opcode >> 3) & 7 != 3 or reg == 7 or record['categories'] != ['registers']):
        return False
    base = f'a{reg}'
    before = record['initial'][base]
    return (record['control']['expected_fault_address'] == before
            and record['differences'] == {base: {'actual': before, 'expected': (before + 2) & 0xFFFFFFFF}})


def known_winuae_stacked_pc_disagreement(built, record):
    """Match only a native WinUAE frame which differs from SST in the stacked PC bytes.

    Everything else must agree with SST: registers, SR, stacks, vector, routes and
    their count, fault address, kind and opcode, every other memory byte and every bus access
    count. The runner fails only the route (stacked PC) and memory (its frame bytes)."""
    expected = built.winuae.get(record['index'])
    if expected is None or record['synthetic']:
        return False
    form, sst, winuae = expected
    control = record['control']
    if (record['categories'] != ['route', 'memory'] or record['exception'] or record['differences']
            or record['access'] or record['stray']
            or control['transfers'] != 1 or control['routes'] != control['allowed_routes']
            or control['next_pc'] != control['expected_next_pc']
            or control['vector'] != ADDRESS_ERROR_VECTOR or control['expected_vector'] != ADDRESS_ERROR_VECTOR
            or control['fault_arguments_observed'] != 1 or control['fault_read'] != 1
            or control['fault_program'] != 1 or control['expected_fault_program'] != 1
            or control['fault_address'] != control['expected_fault_address']
            or control['fault_opcode'] != int(record['opcode'], 16)
            or control['stacked_pc'] != winuae or control['expected_stacked_pc'] != sst):
        return False
    frame = (built.tests[record['index']]['final']['ssp'] + 10) & 0xFFFFFF
    wanted = {(frame + n) & 0xFFFFFF: (winuae >> (24 - 8 * n) & 0xFF, sst >> (24 - 8 * n) & 0xFF)
              for n in range(4) if (winuae ^ sst) >> (24 - 8 * n) & 0xFF}
    changed = {m['address']: (m['actual'], m['expected']) for m in record['memory']}
    return len(record['memory']) == len(wanted) and changed == wanted


def describe_failures(built, path, raw_failures):
    """Enrich runner diagnostics and separate the known SST postincrement disagreement."""
    records, disagreements, winuae_records, groups = [], [], [], {}
    for line in path.read_text(encoding='utf-8').splitlines():
        observed = json.loads(line)
        synthetic, number = divmod(observed['variant'], len(VARIANTS))
        detail = built.details[observed['index']]
        test = (built.synthetic if synthetic else built.tests)[observed['index']]
        initial, final = test['initial'], test['final']
        variant = VARIANTS[number]
        expected = {k: v for k, v in final.items() if k not in ('ram', 'prefetch', 'pc')}
        expected['a7'] = final['ssp' if final['sr'] & 0x2000 else 'usp']
        record = detail | {
            'opcode': f'{initial["prefetch"][0]:04X}', 'variant': variant,
            'synthetic': bool(synthetic), 'name': test['name'],
            'code': detail['code'][variant], 'categories': observed['categories'],
            'exception': observed['exception'], 'control': observed['control'],
            'initial': {k: v for k, v in initial.items() if k != 'prefetch'},
            'differences': {k: {'actual': v, 'expected': expected[k]}
                            for k, v in observed['actual'].items()
                            if (v != expected[k] if k != 'sr'
                                else (v ^ expected[k]) & (detail['flag_mask'] | 0xA700))},
            'memory': observed['memory'], 'access': observed['access'], 'stray': observed['stray'],
            'actual': observed['actual'], 'expected_ram': final['ram'],
            'transactions': test['transactions'],
        }
        if known_chk_postinc_disagreement(record):
            disagreements.append(record)
            continue
        if known_winuae_stacked_pc_disagreement(built, record):
            built.winuae_matched[record['index']] = built.winuae[record['index']]
            winuae_records.append(record | {'sst_stacked_pc': record['control']['expected_stacked_pc'],
                                            'winuae_stacked_pc': record['control']['stacked_pc']})
            continue
        records.append(record)
        key = (shape(detail['mnemonic'], detail['operands']),
               f'{variant} synthetic' if synthetic else variant,
               '+'.join(observed['categories']))
        group = groups.setdefault(key, {'instruction': key[0], 'variant': key[1], 'categories': key[2],
                                        'count': 0, 'example_index': detail['index']})
        group['count'] += 1
    if len(records) + len(disagreements) + len(winuae_records) != raw_failures:
        raise RuntimeError('runner failure records do not add up')
    path.write_text(''.join(json.dumps(r) + '\n' for r in records), encoding='utf-8')
    if disagreements:
        path.with_name('sst-postinc-disagreements.jsonl').write_text(
            ''.join(json.dumps(r) + '\n' for r in disagreements), encoding='utf-8')
    if winuae_records:
        path.with_name('winuae-stacked-pc-disagreements.jsonl').write_text(
            ''.join(json.dumps(r) + '\n' for r in winuae_records), encoding='utf-8')
    failed, synthetic_failed = (len({r['index'] for r in records if r['synthetic'] == synthetic})
                                for synthetic in (False, True))
    # The cohort is defined as "WinUAE differs from SST". A vector which stacked the raw SST PC
    # (the runner passed it) is not a disagreement and not a pass: it is a failure.
    failed_indices = {r['index'] for r in records if not r['synthetic']}
    raw_sst = [index for index in built.winuae if index not in failed_indices and index not in built.winuae_matched]
    if raw_sst:
        path.with_name('winuae-cohort-raw-sst-pc.jsonl').write_text(''.join(
            json.dumps({'index': i, 'name': built.details[i]['name'], 'form': built.winuae[i][0],
                        'raw_sst_stacked_pc': built.winuae[i][1], 'winuae_stacked_pc': built.winuae[i][2],
                        'error': 'expected WinUAE stacked PC, native stacked the raw SST PC'}) + '\n'
            for i in raw_sst), encoding='utf-8')
        groups['winuae-cohort-raw-sst-pc'] = {
            'instruction': 'known SST/WinUAE odd-target cohort', 'variant': 'dispatch',
            'categories': ['native matched raw SST stacked PC'], 'count': len(raw_sst), 'example_index': raw_sst[0]}
        failed += len(raw_sst)
    return failed, synthetic_failed, len(disagreements), sorted(groups.values(), key=lambda g: (-g['count'], g['instruction']))


def compile_step(command, log):
    done = subprocess.run(command, capture_output=True, text=True)
    log.append(' '.join(command) + '\n' + done.stdout + done.stderr)
    if done.returncode:
        raise RuntimeError(f'compile failed, see compile.log: {done.stderr[:2000]}')


def run_family(family):
    output = args.output / family
    output.mkdir(parents=True, exist_ok=True)
    result = {'passed': 0, 'failed': 0, 'family': family, 'total': 0, 'selected': 0, 'forms': {},
              'outcomes': {}, 'variants': {}, 'skipped': {}, 'known_limitations': {},
              'coverage_errors': 0, 'known_sst_postinc_disagreements': 0,
              'known_winuae_stacked_pc_disagreements': {},
              'synthetic_expiry': {'vectors': 0, 'failed': 0}, 'error_examples': [],
              'family_error': None}
    executable = output / f'cf-vectors{EXE_SUFFIX}'
    # Never leave a previous run's evidence next to this run's summary.
    for name in ('cases.json', 'errors.json', 'limitations.json', 'cf-cases.h', 'compile.log',
                 'failures.jsonl', 'sst-postinc-disagreements.jsonl',
                 'winuae-stacked-pc-disagreements.jsonl',
                 'winuae-cohort-raw-sst-pc.jsonl', 'summary.json', executable.name,
                 *(f'{Path(s).stem}.o' for s in RUNTIME)):
        (output / name).unlink(missing_ok=True)
    try:
        built = build_cases(family)
        (output / 'cases.json').write_text(
            json.dumps(list(built.details.values()), indent=1) + '\n', encoding='utf-8')
        (output / 'errors.json').write_text(json.dumps(built.errors, indent=2) + '\n', encoding='utf-8')
        (output / 'limitations.json').write_text(
            json.dumps(built.limitations, indent=2) + '\n', encoding='utf-8')
        kinds = Counter(re.sub(r'^\$[0-9A-F]+: ', '', e['error']) for e in built.errors)
        result.update(total=built.total, selected=built.selected, forms=dict(sorted(built.forms.items())),
                      outcomes=dict(built.outcomes), variants=dict(built.variants),
                      skipped=dict(built.skips), coverage_errors=len(built.errors),
                      known_limitations=dict(Counter(e['limitation'] for e in built.limitations)),
                      error_examples=built.errors[:10], distinct_errors=len(kinds))
        if built.cases:
            (output / 'cf-cases.h').write_text(cases_header(built), encoding='utf-8')
            include = ['-I', str(args.genrecomp / 'include')]
            log, objects = [], []
            try:
                for source, wrapped in RUNTIME.items():
                    objects.append(str(output / f'{Path(source).stem}.o'))
                    compile_step([args.cc, '-O1', '-std=c17', *include,
                                  *(f'-D{name}=rt_{name}' for name in wrapped), '-c',
                                  str(args.genrecomp / 'src' / source), '-o', objects[-1]], log)
                compile_step([args.cc, '-O1', '-std=c17', *include, '-I', str(output),
                              str(Path(__file__).with_name('control_flow_runner.c')), *objects,
                              '-o', str(executable)], log)
            finally:
                (output / 'compile.log').write_text(''.join(log), encoding='utf-8')
            records = output / 'failures.jsonl'
            run = subprocess.run([str(executable), str(records)], capture_output=True, text=True,
                                 timeout=120)
            if run.returncode not in (0, 1) or not run.stdout.strip():
                raise RuntimeError(f'runner crashed: {run.returncode}\n{run.stderr[-3000:]}')
            counts = json.loads(run.stdout)
            if counts['cases_passed'] + counts['cases_failed'] != len(built.cases):
                raise RuntimeError('runner case accounting does not add up')
            if bool(run.returncode) != bool(counts['cases_failed']):
                raise RuntimeError('runner exit status disagrees with its case counts')
            failed, synthetic_failed, disagreed, groups = describe_failures(built, records, counts['cases_failed'])
            winuae = Counter(known[0] for known in built.winuae_matched.values())
            result.update(counts, failed=failed,
                          passed=built.selected - failed - disagreed - len(built.winuae_matched),
                          known_sst_postinc_disagreements=disagreed,
                          known_winuae_stacked_pc_disagreements=dict(sorted(winuae.items())),
                          synthetic_expiry={'vectors': len(built.synthetic),
                                            'failed': synthetic_failed},
                          failure_groups=groups)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as problem:
        result['family_error'] = f'{type(problem).__name__}: {problem}'
    (output / 'summary.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    return result


def report(results):
    reasons = sorted({reason for r in results for reason in r['skipped']})
    limitations = sorted({reason for r in results for reason in r['known_limitations']})
    columns = ['Family', 'Total', 'Passed', 'Failed', *(f'Skip: {r}' for r in reasons),
               'SST/WinUAE stacked-PC disagreements (ran)', 'SST postincrement disagreements (ran)',
               'Known decoder limitation (not run)', 'Coverage errors']
    rows = [[r['family'], r['total'], r['passed'], r['failed'],
             *(r['skipped'].get(reason, 0) for reason in reasons),
             sum(r['known_winuae_stacked_pc_disagreements'].values()),
             r['known_sst_postinc_disagreements'], sum(r['known_limitations'].values()), r['coverage_errors']]
            for r in results]
    totals = ['**All**', *(sum(row[n] for row in rows) for n in range(1, len(columns)))]
    lines = ['| ' + ' | '.join(map(str, row)) + ' |'
             for row in [columns, ['---'] + ['---:'] * (len(columns) - 1), *rows, totals]]
    lines += ['', 'Executed outcomes and emitted variants:', '']
    lines += [f'- {r["family"]}: {json.dumps(r["outcomes"])}; variants {json.dumps(r["variants"])}'
              for r in results]
    limited = {reason: sum(r['known_limitations'].get(reason, 0) for r in results)
               for reason in limitations}
    if limited:
        lines += ['', 'Known decoder limitations (vectors not run and not passes; see each '
                  "family's limitations.json):", '',
                  *(f'- {reason}: {count}' for reason, count in limited.items())]
    winuae = dict(sorted(sum((Counter(r['known_winuae_stacked_pc_disagreements']) for r in results),
                             Counter()).items()))
    if winuae:
        lines += ['', 'Known SST/WinUAE odd-target stacked-PC disagreements (ran, native stacks the '
                  "WinUAE PC, not passes; see each family's winuae-stacked-pc-disagreements.jsonl):", '',
                  *(f'- {form}: {count}' for form, count in winuae.items())]
    synthetic = {key: sum(r['synthetic_expiry'][key] for r in results)
                 for key in ('vectors', 'failed')}
    if synthetic['vectors']:
        lines += ['', 'Synthetic DBcc expiry cases (not reference vectors, not counted above): '
                  f'{synthetic["vectors"]} run, {synthetic["failed"]} failed.']
    broken = [f'- {r["family"]}: {r["family_error"]}' for r in results if r['family_error']]
    if broken:
        lines += ['', 'Families which did not run:', *broken]
    return '\n'.join(lines) + '\n', {
        'families': len(results), 'total': totals[1], 'passed': totals[2], 'failed': totals[3],
        'skipped': {reason: totals[4 + n] for n, reason in enumerate(reasons)},
        'known_limitations': limited,
        'known_winuae_stacked_pc_disagreements': winuae,
        'known_sst_postinc_disagreements': totals[-3],
        'coverage_errors': totals[-1], 'synthetic_expiry': synthetic,
        'failing_families': [r['family'] for r in results if r['failed']],
        'families_with_known_limitations': [r['family'] for r in results if r['known_limitations']],
        'families_with_coverage_errors': [r['family'] for r in results if r['coverage_errors']],
        'family_errors': [r['family'] for r in results if r['family_error']]}


def main():
    if not shutil.which(args.cc):
        sys.exit(f'compiler not found: {args.cc} (see --cc)')
    families = list(dict.fromkeys(args.families))
    results = []
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for result in pool.map(run_family, families):
            results.append(result)
            line = {k: v for k, v in result.items() if k not in ('failure_groups', 'forms')}
            print(json.dumps(line), flush=True)
    table, totals = report(results)
    (args.output / 'summary.json').write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
    (args.output / 'totals.json').write_text(json.dumps(totals, indent=2) + '\n', encoding='utf-8')
    (args.output / 'report.md').write_text(table, encoding='utf-8')
    print(f'totals: {json.dumps(totals)}', file=sys.stderr)
    return 1 if any(r['failed'] or r['synthetic_expiry']['failed'] or r['coverage_errors']
                    or r['family_error'] for r in results) else 0


sys.exit(main())
