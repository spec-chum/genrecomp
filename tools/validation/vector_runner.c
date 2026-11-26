/* Sparse, isolated architectural bus for generated SingleStepTests cases.
 * No Mega Drive hardware, instruction interpreter or expected-value reads.
 * cpu-cases.h is generated under build/validation by check_cpu.py.
 */
#include <genrecomp/m68k.h>
#include <genrecomp/func_table.h>
#include <genrecomp/address_error.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

M68kContext g_m68k;

/* Standalone vectors decode at their supplied logical PC, so there is no
 * translated-entry bias to add. No control transfers run in this harness. */
uint32_t func_table_logical_pc(uint32_t pc) { return pc; }
bool m68k_sync_exception(uint8_t vector, uint32_t pc, uint32_t successor) {
    (void)successor;
    fprintf(stderr, "unexpected exception vector %u at %08X\n", (unsigned)vector, pc);
    exit(2);
}
typedef struct {
    uint32_t address;
    uint8_t before, after, initialized;
    unsigned reads, writes;
} Cell;
typedef struct {
    uint32_t before[16], after[16];
    uint16_t sr_before, sr_after, flag_mask, opcode;
    unsigned index, operation, offset, count;
    uint32_t usp, ssp;
} Case;

uint8_t bus_read8(uint32_t address);
uint16_t bus_read16(uint32_t address);
uint32_t bus_read32(uint32_t address);
void bus_write8(uint32_t address, uint8_t value);
void bus_write16(uint32_t address, uint16_t value);
void bus_write32(uint32_t address, uint32_t value);

#define READ_HELPERS(bits, bytes) \
static uint##bits##_t _postinc##bits(int n) { \
    uint##bits##_t v = bus_read##bits(g_m68k.a[n]); \
    g_m68k.a[n] += (bytes == 1 && n == 7) ? 2 : bytes; return v; \
} \
static uint##bits##_t _predec##bits(int n) { \
    g_m68k.a[n] -= (bytes == 1 && n == 7) ? 2 : bytes; \
    return bus_read##bits(g_m68k.a[n]); \
}
READ_HELPERS(8, 1)
READ_HELPERS(16, 2)
READ_HELPERS(32, 4)

#include "cpu-cases.h"
static Cell *memory;
static unsigned *read_counts, *write_counts;
static unsigned cell_count, bus_errors;
/* Emitted word/long memory code uses checked accessors. check_cpu.py skips address-error cases,
 * so an odd access reaching the fault path here is a harness error. */
_Noreturn void m68k_address_error(uint32_t a, bool read, bool program) {
    (void)read; (void)program; fprintf(stderr, "unexpected address error at %08X\n", a); exit(2);
}

static int find_cell(uint32_t address) {
    address &= 0xFFFFFF;
    for (unsigned i = 0; i < cell_count; i++)
        if (memory[i].address == address) return (int)i;
    bus_errors++;
    return -1;
}
uint8_t bus_read8(uint32_t address) {
    int cell = find_cell(address);
    if (cell < 0) return 0;
    read_counts[cell]++;
    if (!memory[cell].initialized) bus_errors++;
    return memory[cell].before;
}
uint16_t bus_read16(uint32_t address) {
    if (address & 1) bus_errors++;
    uint16_t high = bus_read8(address);
    return (uint16_t)((high << 8) | bus_read8(address + 1));
}
uint32_t bus_read32(uint32_t address) {
    uint32_t high = bus_read16(address);
    return (high << 16) | bus_read16(address + 2);
}
void bus_write8(uint32_t address, uint8_t value) {
    int cell = find_cell(address);
    if (cell < 0) return;
    write_counts[cell]++;
    memory[cell].before = value;
    memory[cell].initialized = 1;
}
void bus_write16(uint32_t address, uint16_t value) {
    if (address & 1) bus_errors++;
    bus_write8(address, (uint8_t)(value >> 8));
    bus_write8(address + 1, (uint8_t)value);
}
void bus_write32(uint32_t address, uint32_t value) {
    bus_write16(address, (uint16_t)(value >> 16));
    bus_write16(address + 2, (uint16_t)value);
}

int main(void) {
    unsigned capacity = 0;
    for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); i++)
        if (cases[i].count > capacity) capacity = cases[i].count;
    memory = malloc(capacity * sizeof(*memory));
    read_counts = malloc(capacity * sizeof(*read_counts));
    write_counts = malloc(capacity * sizeof(*write_counts));
    if (!memory || !read_counts || !write_counts) return 2;
    unsigned passed=0, failed=0, registers=0, flags=0, mem=0, accesses=0, flag_mask=0, undefined_flags=0;
    for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); i++) {
        const Case *test = &cases[i];
        memset(&g_m68k, 0, sizeof(g_m68k));
        /* Select mode before restoring raw bank/register state: SR writes
         * now perform real A7 bank transitions rather than just setting S. */
        m68k_set_sr(test->sr_before);
        memcpy(g_m68k.d, test->before, sizeof(g_m68k.d));
        memcpy(g_m68k.a, test->before + 8, sizeof(g_m68k.a));
        g_m68k.usp = test->usp; g_m68k.ssp = test->ssp;
        cell_count = test->count;
        memcpy(memory, initial_cells + test->offset, cell_count * sizeof(*memory));
        memset(read_counts, 0, cell_count * sizeof(*read_counts));
        memset(write_counts, 0, cell_count * sizeof(*write_counts));
        bus_errors = 0;
        execute(test->operation);
        int reg = memcmp(g_m68k.d, test->after, sizeof(g_m68k.d)) != 0
               || memcmp(g_m68k.a, test->after + 8, sizeof(g_m68k.a)) != 0
               || g_m68k.usp != test->usp || g_m68k.ssp != test->ssp;
        unsigned difference = m68k_get_sr() ^ test->sr_after;
        unsigned defined = difference & (test->flag_mask | 0xA700);
        int flag = defined != 0;
        int bad_memory = 0, bad_access = bus_errors != 0;
        for (unsigned n = 0; n < cell_count; n++) {
            bad_memory |= memory[n].before != memory[n].after;
            bad_access |= read_counts[n] != memory[n].reads || write_counts[n] != memory[n].writes;
        }
        undefined_flags += (difference & (0x1F & ~test->flag_mask)) != 0;
        if (reg || flag || bad_memory || bad_access) {
            if (failed < 12) {
                fprintf(stderr, "case=%u opcode=%04X reg=%d flag=%d memory=%d access=%d CCR=%02X expected=%02X mask=%02X\n",
                        test->index, test->opcode, reg, flag, bad_memory, bad_access,
                        m68k_get_ccr(), test->sr_after & 31, test->flag_mask);
                for (int n = 0; n < 8; n++)
                    if (g_m68k.d[n] != test->after[n])
                        fprintf(stderr, " D%d=%08X expected=%08X\n", n, g_m68k.d[n], test->after[n]);
                for (int n = 0; n < 8; n++)
                    if (g_m68k.a[n] != test->after[n+8])
                        fprintf(stderr, " A%d=%08X expected=%08X\n", n, g_m68k.a[n], test->after[n+8]);
            }
            failed++; registers += reg; flags += flag; mem += bad_memory; accesses += bad_access;
            flag_mask |= defined;
        } else passed++;
    }
    printf("{\"passed\":%u,\"failed\":%u,\"register_failures\":%u,\"flag_failures\":%u,\"memory_failures\":%u,\"access_failures\":%u,\"flag_difference_mask\":%u,\"undefined_flag_differences\":%u}\n",
           passed, failed, registers, flags, mem, accesses, flag_mask, undefined_flags);
    free(memory); free(read_counts); free(write_counts);
    return failed ? 1 : 0;
}
