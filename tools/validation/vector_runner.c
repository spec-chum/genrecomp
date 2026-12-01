/* Sparse, isolated architectural bus for generated SingleStepTests cases.
 * No Mega Drive hardware, instruction interpreter or expected-value reads.
 * cpu-cases.h is generated under build/validation by check_cpu.py.
 *
 * Usage: cpu-vectors [failures.jsonl]
 * stdout: one JSON summary. stderr: the first few failures, readable.
 * failures.jsonl: one record of observed state for every failing case.
 * Exit: 0 all passed, 1 failures, 2 harness error.
 */
#include <genrecomp/m68k.h>
#include <genrecomp/func_table.h>
#include <genrecomp/address_error.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

M68kContext g_m68k;

/* No executed vector may raise an exception: check_cpu.py skips reference exception
 * cases. One raised by emitted code fails that case and the sweep carries on. */
static jmp_buf escape;
static char raised[64];

/* Standalone vectors decode at their supplied logical PC, so there is no
 * translated-entry bias to add. No control transfers run in this harness. */
uint32_t func_table_logical_pc(uint32_t pc)
{
    return pc;
}
bool m68k_sync_exception(uint8_t vector, uint32_t pc, uint32_t successor)
{
    (void)successor;
    snprintf(raised, sizeof(raised), "vector %u at %08X", (unsigned)vector, (unsigned)pc);
    longjmp(escape, 1);
}
bool m68k_sync_privilege(uint32_t pc, uint32_t successor)
{
    return m68k_sync_exception(8, pc, successor);
}
typedef struct
{
    uint32_t address;
    uint8_t before, after, initialized;
    /* Architectural read/write counts. `omitted` is the part of `reads` that is a
     * documented 68000 dummy read which the emitter is known not to perform. */
    unsigned reads, writes, omitted;
} Cell;
typedef struct
{
    uint32_t before[16], after[16];
    uint16_t sr_before, sr_after, flag_mask, opcode;
    unsigned index, operation, offset, count;
    uint32_t usp, ssp, usp_after, ssp_after;
} Case;

uint8_t bus_read8(uint32_t address);
uint16_t bus_read16(uint32_t address);
uint32_t bus_read32(uint32_t address);
void bus_write8(uint32_t address, uint8_t value);
void bus_write16(uint32_t address, uint16_t value);
void bus_write32(uint32_t address, uint32_t value);

#define READ_HELPERS(bits, bytes)                                                                                      \
    static inline uint##bits##_t _postinc##bits(int n)                                                                 \
    {                                                                                                                  \
        uint##bits##_t v = bus_read##bits(g_m68k.a[n]);                                                                \
        g_m68k.a[n] += (bytes == 1 && n == 7) ? 2 : bytes;                                                             \
        return v;                                                                                                      \
    }                                                                                                                  \
    static inline uint##bits##_t _predec##bits(int n)                                                                  \
    {                                                                                                                  \
        g_m68k.a[n] -= (bytes == 1 && n == 7) ? 2 : bytes;                                                             \
        return bus_read##bits(g_m68k.a[n]);                                                                            \
    }
READ_HELPERS(8, 1)
READ_HELPERS(16, 2)
READ_HELPERS(32, 4)

#include "cpu-cases.h"
static Cell *memory;
static unsigned *read_counts, *write_counts;
static unsigned cell_count, bus_errors;
/* First few illegal accesses of the current case, for diagnostics. */
#define STRAY_LIMIT 8
static struct
{
    uint32_t address;
    const char *kind;
} stray[STRAY_LIMIT];

static void bus_error(uint32_t address, const char *kind)
{
    if (bus_errors < STRAY_LIMIT)
    {
        stray[bus_errors].address = address;
        stray[bus_errors].kind = kind;
    }
    bus_errors++;
}
/* Emitted word/long memory code uses checked accessors. check_cpu.py skips address-error cases,
 * so an odd access reaching the fault path here is a failure. */
_Noreturn void m68k_address_error(uint32_t a, bool read, bool program)
{
    snprintf(raised, sizeof(raised), "address error %s %08X%s", read ? "read" : "write", (unsigned)a,
             program ? " (program)" : "");
    longjmp(escape, 1);
}

static int find_cell(uint32_t address, const char *kind)
{
    address &= 0xFFFFFF;
    for (unsigned i = 0; i < cell_count; i++)
        if (memory[i].address == address)
            return (int)i;
    bus_error(address, kind);
    return -1;
}
uint8_t bus_read8(uint32_t address)
{
    int cell = find_cell(address, "unmapped read");
    if (cell < 0)
        return 0;
    read_counts[cell]++;
    if (!memory[cell].initialized)
        bus_error(address & 0xFFFFFF, "uninitialised read");
    return memory[cell].before;
}
uint16_t bus_read16(uint32_t address)
{
    if (address & 1)
        bus_error(address & 0xFFFFFF, "odd word read");
    uint16_t high = bus_read8(address);
    return (uint16_t)((high << 8) | bus_read8(address + 1));
}
uint32_t bus_read32(uint32_t address)
{
    uint32_t high = bus_read16(address);
    return (high << 16) | bus_read16(address + 2);
}
void bus_write8(uint32_t address, uint8_t value)
{
    int cell = find_cell(address, "unmapped write");
    if (cell < 0)
        return;
    write_counts[cell]++;
    memory[cell].before = value;
    memory[cell].initialized = 1;
}
void bus_write16(uint32_t address, uint16_t value)
{
    if (address & 1)
        bus_error(address & 0xFFFFFF, "odd word write");
    bus_write8(address, (uint8_t)(value >> 8));
    bus_write8(address + 1, (uint8_t)value);
}
void bus_write32(uint32_t address, uint32_t value)
{
    bus_write16(address, (uint16_t)(value >> 16));
    bus_write16(address + 2, (uint16_t)value);
}

/* False if the emitted code left through an exception. */
static bool run(unsigned operation)
{
    if (setjmp(escape))
        return false;
    execute(operation);
    return true;
}

typedef struct
{
    int registers, stacks, flags, memory, access, exception;
} Verdict;

static void record(FILE *out, const Case *test, Verdict v, uint32_t usp, uint32_t ssp)
{
    fprintf(out, "{\"index\":%u,\"categories\":[", test->index);
    const char *names[] = {"registers", "stack_pointers", "flags", "memory", "access", "exception"};
    const int set[] = {v.registers, v.stacks, v.flags, v.memory, v.access, v.exception};
    for (unsigned n = 0, first = 1; n < 6; n++)
        if (set[n])
        {
            fprintf(out, "%s\"%s\"", first ? "" : ",", names[n]);
            first = 0;
        }
    fprintf(out, "],\"exception\":\"%s\",\"actual\":{", v.exception ? raised : "");
    for (int n = 0; n < 8; n++)
        fprintf(out, "\"d%d\":%u,", n, (unsigned)g_m68k.d[n]);
    for (int n = 0; n < 8; n++)
        fprintf(out, "\"a%d\":%u,", n, (unsigned)g_m68k.a[n]);
    fprintf(out, "\"usp\":%u,\"ssp\":%u,\"sr\":%u},\"memory\":[", (unsigned)usp, (unsigned)ssp,
            (unsigned)m68k_get_sr());
    for (unsigned n = 0, first = 1; n < cell_count; n++)
        if (memory[n].before != memory[n].after)
        {
            fprintf(out, "%s{\"address\":%u,\"actual\":%u,\"expected\":%u}", first ? "" : ",",
                    (unsigned)memory[n].address, memory[n].before, memory[n].after);
            first = 0;
        }
    fprintf(out, "],\"access\":[");
    for (unsigned n = 0, first = 1; n < cell_count; n++)
        if (read_counts[n] != memory[n].reads || write_counts[n] != memory[n].writes)
        {
            fprintf(out,
                    "%s{\"address\":%u,\"reads\":%u,\"expected_reads\":%u,\"omittable_reads\":%u,"
                    "\"writes\":%u,\"expected_writes\":%u}",
                    first ? "" : ",", (unsigned)memory[n].address, read_counts[n], memory[n].reads, memory[n].omitted,
                    write_counts[n], memory[n].writes);
            first = 0;
        }
    fprintf(out, "],\"stray\":[");
    for (unsigned n = 0; n < bus_errors && n < STRAY_LIMIT; n++)
        fprintf(out, "%s{\"address\":%u,\"kind\":\"%s\"}", n ? "," : "", (unsigned)stray[n].address, stray[n].kind);
    fprintf(out, "]}\n");
}

int main(int argc, char **argv)
{
    FILE *failures = NULL;
    if (argc > 1 && !(failures = fopen(argv[1], "w")))
    {
        perror(argv[1]);
        return 2;
    }
    unsigned capacity = 0;
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        if (cases[i].count > capacity)
            capacity = cases[i].count;
    memory = malloc(capacity * sizeof(*memory));
    read_counts = malloc(capacity * sizeof(*read_counts));
    write_counts = malloc(capacity * sizeof(*write_counts));
    if (capacity && (!memory || !read_counts || !write_counts))
        return 2;
    unsigned passed = 0, failed = 0, registers = 0, stacks = 0, flags = 0, mem = 0, accesses = 0, exceptions = 0;
    unsigned flag_mask = 0, undefined_flags = 0, omitted_reads = 0;
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    {
        const Case *test = &cases[i];
        memset(&g_m68k, 0, sizeof(g_m68k));
        /* Select mode before restoring raw bank/register state: SR writes
         * now perform real A7 bank transitions rather than just setting S. */
        m68k_set_sr(test->sr_before);
        memcpy(g_m68k.d, test->before, sizeof(g_m68k.d));
        memcpy(g_m68k.a, test->before + 8, sizeof(g_m68k.a));
        /* A7 is canonical for the active bank and that bank's saved field may be stale,
         * so poison it: emitted code which relies on the stale copy must fail. */
        g_m68k.usp = g_m68k.flag_S ? test->usp : 0xDEAD0001u;
        g_m68k.ssp = g_m68k.flag_S ? 0xDEAD0001u : test->ssp;
        cell_count = test->count;
        memcpy(memory, initial_cells + test->offset, cell_count * sizeof(*memory));
        memset(read_counts, 0, cell_count * sizeof(*read_counts));
        memset(write_counts, 0, cell_count * sizeof(*write_counts));
        bus_errors = 0;
        Verdict v = {0};
        v.exception = !run(test->operation);
        uint32_t usp = g_m68k.flag_S ? g_m68k.usp : g_m68k.a[7];
        uint32_t ssp = g_m68k.flag_S ? g_m68k.a[7] : g_m68k.ssp;
        v.registers = memcmp(g_m68k.d, test->after, sizeof(g_m68k.d)) != 0 ||
                      memcmp(g_m68k.a, test->after + 8, sizeof(g_m68k.a)) != 0;
        v.stacks = usp != test->usp_after || ssp != test->ssp_after;
        unsigned difference = m68k_get_sr() ^ test->sr_after;
        unsigned defined = difference & (test->flag_mask | 0xA700);
        v.flags = defined != 0;
        /* Reads must match the reference exactly, or exactly minus every documented
         * dummy read. Nothing in between, and writes are never relaxed. */
        bool exact = true, without_dummy = true;
        for (unsigned n = 0; n < cell_count; n++)
        {
            v.memory |= memory[n].before != memory[n].after;
            bool writes_match = write_counts[n] == memory[n].writes;
            exact &= writes_match && read_counts[n] == memory[n].reads;
            without_dummy &= writes_match && read_counts[n] == memory[n].reads - memory[n].omitted;
        }
        v.access = bus_errors != 0 || (!exact && !without_dummy);
        undefined_flags += (difference & (0x1F & ~test->flag_mask)) != 0;
        if (v.registers || v.stacks || v.flags || v.memory || v.access || v.exception)
        {
            if (failed < 12)
            {
                fprintf(stderr,
                        "case=%u opcode=%04X reg=%d stack=%d flag=%d memory=%d access=%d exception=%d SR=%04X "
                        "expected=%04X mask=%02X\n",
                        test->index, test->opcode, v.registers, v.stacks, v.flags, v.memory, v.access, v.exception,
                        m68k_get_sr(), test->sr_after, test->flag_mask);
                if (v.exception)
                    fprintf(stderr, " raised %s\n", raised);
                for (int n = 0; n < 8; n++)
                    if (g_m68k.d[n] != test->after[n])
                        fprintf(stderr, " D%d=%08X expected=%08X\n", n, (unsigned)g_m68k.d[n],
                                (unsigned)test->after[n]);
                for (int n = 0; n < 8; n++)
                    if (g_m68k.a[n] != test->after[n + 8])
                        fprintf(stderr, " A%d=%08X expected=%08X\n", n, (unsigned)g_m68k.a[n],
                                (unsigned)test->after[n + 8]);
                if (v.stacks)
                    fprintf(stderr, " USP=%08X expected=%08X SSP=%08X expected=%08X\n", (unsigned)usp,
                            (unsigned)test->usp_after, (unsigned)ssp, (unsigned)test->ssp_after);
            }
            if (failures)
                record(failures, test, v, usp, ssp);
            failed++;
            registers += v.registers;
            stacks += v.stacks;
            flags += v.flags;
            mem += v.memory;
            accesses += v.access;
            exceptions += v.exception;
            flag_mask |= defined;
        }
        else
        {
            passed++;
            omitted_reads += !exact;
        }
    }
    printf("{\"passed\":%u,\"failed\":%u,\"register_failures\":%u,\"stack_pointer_failures\":%u,\"flag_failures\":%u,"
           "\"memory_failures\":%u,\"access_failures\":%u,\"exception_failures\":%u,\"flag_difference_mask\":%u,"
           "\"undefined_flag_differences\":%u,\"passed_with_omitted_dummy_read\":%u}\n",
           passed, failed, registers, stacks, flags, mem, accesses, exceptions, flag_mask, undefined_flags,
           omitted_reads);
    free(memory);
    free(read_counts);
    free(write_counts);
    if (failures && fclose(failures))
        return 2;
    return failed ? 1 : 0;
}
