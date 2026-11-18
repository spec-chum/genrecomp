"""Compare ordinary ASL.w memory operations against SingleStepTests.

Runs the actual generator output with an isolated one-word bus, comparing
D0-D7, A0-A7, CCR, effective address and memory result. Address-error cases,
full SR/PC, prefetch and cycle-level bus timing are out of scope.
"""
from collections import Counter
import json
import struct
import subprocess
import sys

from validation_common import EXE_SUFFIX, arguments, load_decoder

args = arguments(__doc__, 'asl-memory')
from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000
from generate import M68KTranslator
from analyze import decode_asl_brief

decoder = load_decoder(args.tests)
cs = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)
translator = M68KTranslator(None, {})
data = (args.tests / 'v1/ASL.w.json.bin').read_bytes()
magic, count = struct.unpack_from('<II', data)
if magic != 0x1A3F5D71:
    raise ValueError('Unrecognised SingleStep binary format')
position = 8
skips = Counter()
skip_examples = {}
cases = []
codes = []
details = []
for _ in range(count):
    position, test = decoder.decode_test(data, position)
    initial, final = test['initial'], test['final']
    opcode = initial['prefetch'][0]
    if (opcode & 0xFFC0) != 0xE1C0:  # 68000 ASL memory form, not register form
        skips['register'] += 1
        continue
    if any(tx[0] in ('re', 'we') for tx in test['transactions']):
        skips['address_error'] += 1
        continue
    initial_ram, final_ram = dict(initial['ram']), dict(final['ram'])
    extra = bytes(initial_ram.get((initial['pc'] + i) & 0xFFFFFF, 0) for i in range(8))
    raw = struct.pack('>HH', *initial['prefetch']) + extra
    address = initial['pc'] - 4
    brief = decode_asl_brief(raw)
    if brief:
        mnemonic, operands, size, instruction_bytes = brief
    else:
        instruction = next(cs.disasm(raw, address, count=1), None)
        if instruction is None or instruction.mnemonic != 'asl.w':
            skips['decode'] += 1
            continue
        mnemonic, operands, size, instruction_bytes = instruction.mnemonic, instruction.op_str, instruction.size, bytes(instruction.bytes)
    if size > 4 and any(((initial['pc'] + i) & 0xFFFFFF) not in initial_ram
                        for i in range(size - 4)):
        skips['missing_extension'] += 1
        skip_examples.setdefault('missing_extension', (test['name'], operands, size, raw.hex()))
        continue
    if final['pc'] != initial['pc'] + size:
        skips['other_exception_or_flow'] += 1
        skip_examples.setdefault('other_exception_or_flow', (test['name'], operands, size, raw.hex(), initial['pc'], final['pc']))
        continue
    reads = [t for t in test['transactions'] if t[0] == 'r' and t[2] in (1, 5)]
    writes = [t for t in test['transactions'] if t[0] == 'w' and t[2] in (1, 5)]
    if len(reads) != 1 or len(writes) != 1 or reads[0][3] != writes[0][3]:
        skips['unexpected_data_access'] += 1
        continue
    ea = reads[0][3]
    if any(a not in initial_ram or a not in final_ram for a in (ea, ea + 1)):
        skips['missing_data'] += 1
        continue
    before = (initial_ram[ea] << 8) | initial_ram[ea + 1]
    after = (final_ram[ea] << 8) | final_ram[ea + 1]
    if before != reads[0][5] or after != writes[0][5]:
        raise ValueError(f'RAM/transaction mismatch: {test["name"]}')
    code = '\n'.join(translator.translate_instruction(address, mnemonic,
        operands, instruction_bytes, address, address + size))
    if 'TODO' in code or 'UNHANDLED_' in code:
        skips['unsupported_address'] += 1
        continue
    def regs(state):
        values = [state[f'd{i}'] for i in range(8)] + [state[f'a{i}'] for i in range(7)]
        values.append(state['ssp'] if state['sr'] & 0x2000 else state['usp'])
        return ','.join(f'0x{v:08X}u' for v in values)
    # A write must target the same address, happen exactly once and produce the
    # expected value. This detects both wrong EA and missing address updates.
    cases.append('{{' + regs(initial) + '},{' + regs(final) + '},'
                 + f'{initial["sr"] & 31},{final["sr"] & 31},{ea},{before},{after},{opcode}' + '}')
    codes.append(code)
    details.append({'name': test['name'], 'operands': operands, 'code': code})
if not cases:
    raise RuntimeError('No eligible memory cases')
(args.output / 'ASL.memory.cases.json').write_text(json.dumps(details, indent=2) + '\n', encoding='utf-8')
source = args.output / 'ASL.memory.c'
executable = args.output / f'ASL.memory{EXE_SUFFIX}'
source.write_text('''#include <genrecomp/address_error.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
M68kContext g_m68k;
/* Emitted ASL.W code uses checked accessors; address-error cases are skipped above. */
uint32_t func_table_logical_pc(uint32_t pc) { return pc; }
_Noreturn void m68k_address_error(uint32_t a, bool read, bool program) {
 (void)read; (void)program; fprintf(stderr, "unexpected address error at %08X\\n", a); exit(2);
}
typedef struct { uint32_t before[16], after[16]; uint8_t ccr_before, ccr_after; uint32_t address; uint16_t value_before, value_after, opcode; } Case;
static const Case cases[] = {
''' + ',\n'.join(cases) + '''
};
static uint32_t expected_address;
static uint16_t cell;
static int reads, writes, wrong_address;
uint16_t bus_read16(uint32_t address) {
 reads++; wrong_address |= (address & 0xFFFFFFu) != expected_address; return cell;
}
void bus_write16(uint32_t address, uint16_t value) {
 writes++; wrong_address |= (address & 0xFFFFFFu) != expected_address; cell = value;
}
int main(void) {
 unsigned passed=0, failed=0, registers=0, flags=0, memory=0, address=0;
 for (unsigned i=0; i<sizeof(cases)/sizeof(cases[0]); i++) {
  const Case *test=&cases[i];
  memset(&g_m68k,0,sizeof(g_m68k));
  memcpy(g_m68k.d,test->before,sizeof(g_m68k.d));
  memcpy(g_m68k.a,test->before+8,sizeof(g_m68k.a));
  m68k_set_ccr(test->ccr_before);
  expected_address=test->address; cell=test->value_before; reads=writes=wrong_address=0;
  switch(i) {
''' + '\n'.join(f'case {i}: {{ {code} }} break;' for i, code in enumerate(codes)) + '''
  }
  int reg=memcmp(g_m68k.d,test->after,sizeof(g_m68k.d))!=0 || memcmp(g_m68k.a,test->after+8,sizeof(g_m68k.a))!=0;
  int flag=m68k_get_ccr()!=test->ccr_after;
  int mem=cell!=test->value_after;
  int bad_address=wrong_address || reads!=1 || writes!=1;
  if(reg || flag || mem || bad_address) {
   if(failed<12) fprintf(stderr,"case=%u opcode=%04X reg=%d flags=%d mem=%d address=%d\\n",i,test->opcode,reg,flag,mem,bad_address);
   failed++; registers+=reg; flags+=flag; memory+=mem; address+=bad_address;
  } else passed++;
 }
 printf("{\\"passed\\":%u,\\"failed\\":%u,\\"register_failures\\":%u,\\"flag_failures\\":%u,\\"memory_failures\\":%u,\\"address_failures\\":%u}\\n",passed,failed,registers,flags,memory,address);
 return failed ? 1 : 0;
}
''', encoding='utf-8')
subprocess.run([args.cc, '-O2', '-std=c17', '-I', str(args.genrecomp / 'include'),
                str(source), '-o', str(executable)], check=True)
run = subprocess.run([str(executable)], capture_output=True, text=True, timeout=15)
if run.returncode not in (0, 1):
    raise RuntimeError(f'Runner crashed: {run.returncode}')
result = json.loads(run.stdout)
unexpected_skips = {reason: amount for reason, amount in skips.items()
                    if reason not in ('register', 'address_error')}
result.update(selected=len(cases), total=count, skipped=dict(skips),
              skip_examples=skip_examples, unexpected_skips=unexpected_skips)
(args.output / 'ASL.memory.log').write_text(run.stderr, encoding='utf-8')
(args.output / 'ASL.memory.summary.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
print(json.dumps(result))
sys.exit(1 if run.returncode or unexpected_skips else 0)
