"""Small SingleStepTests pilot: register-only ADD.w and ASL.b/w/l through genrecomp.

Not a complete CPU conformance runner. Tests D0-D7 and CCR, not PC, prefetch,
transactions or cycles. Uses the upstream decoder without expanding all JSON.
"""
import json
import re
import struct
import subprocess
import sys

from validation_common import EXE_SUFFIX, arguments, load_decoder

args = arguments(__doc__, 'registers')
from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000
from generate import M68KTranslator

decoder = load_decoder(args.tests)
cs = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)
translator = M68KTranslator(None, {})
results = []

for family in ['ADD.w', 'ASL.b', 'ASL.w', 'ASL.l']:
    data = (args.tests / 'v1' / f'{family}.json.bin').read_bytes()
    magic, count = struct.unpack_from('<II', data)
    if magic != 0x1A3F5D71:
        raise ValueError('Unrecognised SingleStep binary format')
    position = 8
    cases = []
    operations = {}
    expected_register_cases = 0
    for _ in range(count):
        position, test = decoder.decode_test(data, position)
        initial, final = test['initial'], test['final']
        if family.startswith('ASL.') and (initial['prefetch'][0] & 0xFFC0) != 0xE1C0:
            expected_register_cases += 1
        address = initial['pc'] - 4  # MAME's next-prefetch convention
        raw = struct.pack('>HH', *initial['prefetch'])
        instruction = next(cs.disasm(raw, address, count=1), None)
        if instruction is None or instruction.size != 2:
            continue
        if not re.fullmatch(r'(?:d[0-7]|#\$[0-9a-f]+), d[0-7]', instruction.op_str):
            continue
        if instruction.mnemonic not in {'add.w', 'addq.w', 'asl.b', 'asl.w', 'asl.l'}:
            continue
        # Only ordinary completion; do not accidentally compare exception entry.
        if final['pc'] != initial['pc'] + instruction.size:
            continue
        code = '\n'.join(translator.translate_instruction(address, instruction.mnemonic,
            instruction.op_str, bytes(instruction.bytes), address, address + instruction.size))
        if 'TODO' in code or 'bus_' in code:
            continue
        opcode = initial['prefetch'][0]
        if opcode in operations and operations[opcode] != code:
            raise ValueError(f'Inconsistent translation of {opcode:04x}')
        operations[opcode] = code
        values = lambda state: ','.join(f'0x{state[f"d{i}"]:08X}u' for i in range(8))
        cases.append('{{' + values(initial) + '},{' + values(final) + '},'
                     + f'{initial["sr"] & 31},{final["sr"] & 31},{opcode}' + '}')
    if not cases:
        raise RuntimeError(f'No eligible cases in {family}')
    source = args.output / f'{family}.c'
    executable = args.output / f'{family}{EXE_SUFFIX}'
    source.write_text('''#include <genrecomp/m68k.h>
#include <stdio.h>
#include <string.h>
M68kContext g_m68k;
typedef struct { uint32_t before[8], after[8]; uint8_t ccr_before, ccr_after; uint16_t opcode; } Case;
static const Case cases[] = {
''' + ',\n'.join(cases) + '''
};
int main(void) {
 unsigned passed=0, failed=0, register_failures=0, flag_failures=0, flag_difference_mask=0;
 for (unsigned i=0; i<sizeof(cases)/sizeof(cases[0]); i++) {
  const Case *test=&cases[i];
  memset(&g_m68k,0,sizeof(g_m68k));
  memcpy(g_m68k.d,test->before,sizeof(g_m68k.d));
  m68k_set_ccr(test->ccr_before);
  switch(test->opcode) {
''' + '\n'.join(f'case {opcode}: {{ {code} }} break;' for opcode, code in sorted(operations.items())) + '''
  }
  int reg=memcmp(g_m68k.d,test->after,sizeof(g_m68k.d))!=0;
  int flag=m68k_get_ccr()!=test->ccr_after;
  if(reg || flag) {
   if(failed<5) fprintf(stderr,"opcode=%04X CCR actual=%02X expected=%02X register_mismatch=%d\\n",test->opcode,m68k_get_ccr(),test->ccr_after,reg);
   failed++; register_failures+=reg; flag_failures+=flag;
   flag_difference_mask |= m68k_get_ccr() ^ test->ccr_after;
  } else passed++;
 }
 printf("{\\"passed\\":%u,\\"failed\\":%u,\\"register_failures\\":%u,\\"flag_failures\\":%u,\\"flag_difference_mask\\":%u}\\n",passed,failed,register_failures,flag_failures,flag_difference_mask);
 return failed ? 1 : 0;
}
''', encoding='utf-8')
    subprocess.run([args.cc, '-O2', '-std=c17', '-I', str(args.genrecomp / 'include'),
                    str(source), '-o', str(executable)], check=True)
    run = subprocess.run([str(executable)], capture_output=True, text=True, timeout=15)
    if run.returncode not in (0, 1):
        raise RuntimeError(f'{family} runner crashed: {run.returncode}')
    result = json.loads(run.stdout)
    coverage_failure = family.startswith('ASL.') and len(cases) != expected_register_cases
    result.update(family=family, eligible=len(cases), skipped=count-len(cases), total=count,
                  coverage_failure=coverage_failure)
    results.append(result)
    (args.output / f'{family}.log').write_text(run.stderr, encoding='utf-8')
    print(json.dumps(result), flush=True)

(args.output / 'summary.json').write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
sys.exit(1 if any(result['failed'] or result['coverage_failure'] for result in results) else 0)
