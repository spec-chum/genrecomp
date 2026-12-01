/* Sparse, isolated architectural bus and control-transfer probes for generated
 * SingleStepTests control-flow cases. No Mega Drive hardware, instruction
 * interpreter or expected-value reads during execution. cf-cases.h is generated
 * under build/validation by check_control_flow.py.
 *
 * Generated code never reaches real targets. The harness defines the transfer
 * entry points it calls and records where execution would continue:
 *   func_table_tail / func_table_call   record the target only (no state effect).
 *   func_table_jsr / func_table_rts[_checked] /
 *   m68k_rte[_checked] / m68k_sync_exception /
 *   m68k_sync_privilege (vector 8) /
 *   m68k_address_error                  record, register a probe at the destination,
 *                                       then run the PRODUCTION implementation, so
 *                                       pushes, pops, SR/bank changes and exception
 *                                       frames are genrecomp's own.
 * src/func_table.c and src/address_error.c are compiled with those names prefixed
 * rt_ (see check_control_flow.py). The destination is read back from the probe the
 * production dispatcher actually enters. A checked return whose initial stack holds
 * an odd target gets that probe at the vector-3 handler instead. Calls which
 * address_error.c makes to its own entry points bypass these wrappers: an address
 * error raised inside the RTE is observed as the production read of vector 3, with
 * the instruction metadata it left. Its arguments are then checked only through the
 * frame bytes.
 *
 * A case starts from the vector's initial registers and memory only; expected values
 * are read after execution. Instruction fetches are not issued or compared, including
 * the failed bus beat at an odd target.
 *
 * Usage: cf-vectors [failures.jsonl]
 * stdout: one JSON summary. failures.jsonl: observed state of every failing case.
 * Exit: 0 all passed, 1 failures, 2 harness error. A fatal runtime diagnostic
 * exits through the runtime; the atexit hook names the case.
 */
#include <genrecomp/m68k.h>
#include <genrecomp/bus.h>
#include <genrecomp/func_table.h>
#include <genrecomp/address_error.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

M68kContext g_m68k;

/* Production implementations, renamed at compile time. */
uint32_t rt_func_table_logical_pc(uint32_t physical);
bool rt_func_table_jsr(uint32_t m68k_addr, uint32_t ret);
void rt_func_table_rts(void);
void rt_m68k_rte(void);
bool rt_m68k_sync_exception(uint8_t vector, uint32_t stacked_pc, uint32_t inline_pc);
bool rt_m68k_sync_privilege(uint32_t stacked_pc, uint32_t inline_pc);
_Noreturn void rt_m68k_address_error(uint32_t address, bool read, bool program_space);
void rt_func_table_rts_checked(uint32_t stacked_pc, uint16_t opcode);
void rt_m68k_rte_checked(uint32_t stacked_pc);

#define ADDRESS_ERROR_VECTOR 3u
#define PRIVILEGE_VECTOR 8u

enum
{
    ROUTE_TAIL = 1,
    ROUTE_CALL = 2,
    ROUTE_LOCAL = 4,
    ROUTE_FALL = 8,
    ROUTE_JSR = 16,
    ROUTE_RTS = 32,
    ROUTE_RTE = 64,
    ROUTE_EXCEPTION = 128,
    ROUTE_ADDRESS_ERROR = 256
};

typedef struct
{
    uint32_t address;
    uint8_t value, after, initialized;
    uint8_t mask;           /* Defined bits of the resulting byte. */
    unsigned reads, writes; /* Architectural operand access counts. */
} Cell;
typedef struct
{
    uint32_t before[16], after[16];
    uint16_t sr_before, sr_after, flag_mask, opcode;
    unsigned index, variant, operation, offset, count;
    uint32_t usp, ssp, usp_after, ssp_after;
    uint32_t entry;         /* Raw logical instruction address. */
    uint32_t next_pc;       /* Expected raw logical continuation. */
    unsigned vector;        /* Expected exception vector, 0 if none. */
    uint32_t stacked_pc;    /* Expected PC in that exception's frame. */
    uint32_t fault_address; /* Expected raw access address of vector 3. */
    unsigned routes;        /* Allowed ROUTE_* bits. */
    uint32_t inline_pc;     /* Expected inline-continuation PC the emitted code passed. */
    bool fault_program;     /* Program-space fetch or PC-relative operand read. */
} Case;

/* What the emitted code did. */
static struct
{
    unsigned transfers, routes, vector;
    uint32_t next_pc, stacked_pc, inline_pc, fault_address;
    uint16_t fault_opcode;
    unsigned vector3_bytes; /* Bytes of vector 3 the production code read. */
    bool have_next, dispatch_expected, fault_arguments, fault_read, fault_program;
} seen;

enum
{
    ESCAPE_DONE = 1,
    ESCAPE_FAULT = 2
};
static jmp_buf escape;
static char raised[96];
static uint32_t probe_key;

static _Noreturn void fault(const char *what, uint32_t value)
{
    snprintf(raised, sizeof(raised), "%s %08X", what, (unsigned)value);
    longjmp(escape, ESCAPE_FAULT);
}

static void note(unsigned route)
{
    seen.transfers++;
    seen.routes |= route;
}
static void note_target(unsigned route, uint32_t target)
{
    note(route);
    seen.next_pc = target;
    seen.have_next = true;
}

/* Entered by the production dispatcher: it has set the logical-PC bias. */
static void probe(void)
{
    seen.next_pc = rt_func_table_logical_pc(probe_key);
    seen.have_next = true;
    longjmp(escape, ESCAPE_DONE);
}
static void expect_dispatch(uint32_t raw)
{
    probe_key = raw & 0xFFFFFFu;
    func_table_register(probe_key, probe);
    seen.dispatch_expected = true;
}

/* --- Stubs for the entry points generated code calls ------------------------ */
uint32_t func_table_logical_pc(uint32_t physical)
{
    return rt_func_table_logical_pc(physical);
}
void func_table_tail(uint32_t m68k_addr)
{
    note_target(ROUTE_TAIL, m68k_addr);
}
bool func_table_call(uint32_t m68k_addr)
{
    note_target(ROUTE_CALL, m68k_addr);
    return true;
}

static uint32_t peek32(uint32_t address);
static bool initial_long(uint32_t address, uint32_t *value);

/* Place the probe at the vector-3 handler the case supplied. */
static void expect_address_error(void)
{
    /* Conditions the runtime treats as fatal: report them per case instead. */
    uint32_t sp = g_m68k.flag_S ? g_m68k.a[7] : g_m68k.ssp;
    if (sp & 1u)
        fault("address error with odd SSP", sp);
    uint32_t handler;
    if (!initial_long(ADDRESS_ERROR_VECTOR * 4u, &handler))
        fault("address-error vector missing from the case", ADDRESS_ERROR_VECTOR);
    if (handler & 1u)
        fault("odd address-error handler", handler);
    expect_dispatch(handler);
}
/* A checked return continues at the word on the initial stack, or faults if it is odd. */
static void expect_checked_return(uint32_t slot)
{
    uint32_t target;
    if (!initial_long(slot, &target))
        fault("return word missing from the case", slot);
    if (target & 1u)
        expect_address_error();
    else
        expect_dispatch(target);
}

bool func_table_jsr(uint32_t m68k_addr, uint32_t ret)
{
    note(ROUTE_JSR);
    expect_dispatch(m68k_addr);
    return rt_func_table_jsr(m68k_addr, ret);
}
void func_table_rts(void)
{
    note(ROUTE_RTS);
    expect_dispatch(peek32(g_m68k.a[7]));
    rt_func_table_rts();
}
void func_table_rts_checked(uint32_t stacked_pc, uint16_t opcode)
{
    note(ROUTE_RTS);
    expect_checked_return(g_m68k.a[7]);
    rt_func_table_rts_checked(stacked_pc, opcode);
}
void m68k_rte(void)
{
    note(ROUTE_RTE);
    /* Conditions the runtime treats as fatal: report them per case instead. */
    if (!g_m68k.flag_S)
        fault("RTE reached the runtime in user mode, A7", g_m68k.a[7]);
    if (g_m68k.a[7] & 1u)
        fault("RTE reached the runtime with odd A7", g_m68k.a[7]);
    uint32_t target = peek32(g_m68k.a[7] + 2u);
    if (target & 1u)
        fault("RTE popped an odd PC", target);
    expect_dispatch(target);
    rt_m68k_rte();
}
void m68k_rte_checked(uint32_t stacked_pc)
{
    note(ROUTE_RTE);
    /* Conditions the runtime treats as fatal: report them per case instead. */
    if (!g_m68k.flag_S)
        fault("RTE reached the runtime in user mode, A7", g_m68k.a[7]);
    if (g_m68k.a[7] & 1u)
        fault("RTE reached the runtime with odd A7", g_m68k.a[7]);
    expect_checked_return(g_m68k.a[7] + 2u);
    rt_m68k_rte_checked(stacked_pc);
}
static void expect_sync_exception(uint8_t vector, uint32_t stacked_pc, uint32_t inline_pc)
{
    note(ROUTE_EXCEPTION);
    seen.vector = vector;
    seen.stacked_pc = stacked_pc;
    seen.inline_pc = inline_pc;
    uint32_t sp = g_m68k.flag_S ? g_m68k.a[7] : g_m68k.ssp;
    if (sp & 1u)
        fault("exception entry with odd SSP", sp);
    uint32_t handler = peek32((uint32_t)vector * 4u);
    if (handler & 1u)
        fault("odd exception handler", handler);
    expect_dispatch(handler);
}
bool m68k_sync_exception(uint8_t vector, uint32_t stacked_pc, uint32_t inline_pc)
{
    expect_sync_exception(vector, stacked_pc, inline_pc);
    return rt_m68k_sync_exception(vector, stacked_pc, inline_pc);
}
bool m68k_sync_privilege(uint32_t stacked_pc, uint32_t inline_pc)
{
    expect_sync_exception(PRIVILEGE_VECTOR, stacked_pc, inline_pc);
    return rt_m68k_sync_privilege(stacked_pc, inline_pc);
}
/* Arguments and instruction metadata are recorded as the emitted code left them. An
 * address error the case does not expect fails on its route and vector. */
_Noreturn void m68k_address_error(uint32_t address, bool read, bool program_space)
{
    note(ROUTE_ADDRESS_ERROR);
    seen.vector = ADDRESS_ERROR_VECTOR;
    seen.fault_arguments = true;
    seen.fault_address = address;
    seen.fault_read = read;
    seen.fault_program = program_space;
    seen.stacked_pc = g_m68k.insn.stacked_pc;
    seen.fault_opcode = g_m68k.insn.opcode;
    expect_address_error();
    rt_m68k_address_error(address, read, program_space);
}
/* Timed emission is not enabled. */
void bus_insn_begin(uint32_t pc)
{
    fault("unexpected bus_insn_begin", pc);
}
void bus_insn_end(uint32_t pc, unsigned extra)
{
    (void)extra;
    fault("unexpected bus_insn_end", pc);
}

/* --- Markers used by the local-goto variant --------------------------------- */
static void cf_fallthrough(uint32_t physical)
{
    note_target(ROUTE_FALL, rt_func_table_logical_pc(physical));
}
static void cf_local(uint32_t key)
{
    note_target(ROUTE_LOCAL, rt_func_table_logical_pc(key));
}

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

#include "cf-cases.h"

/* --- Sparse bus ------------------------------------------------------------- */
static Cell *memory;
static unsigned *read_counts, *write_counts;
static unsigned cell_count, bus_errors;
#define STRAY_LIMIT 8
static struct
{
    uint32_t address;
    const char *kind;
} stray[STRAY_LIMIT];

static const Case *current;

static void bus_error(uint32_t address, const char *kind)
{
    if (bus_errors < STRAY_LIMIT)
    {
        stray[bus_errors].address = address;
        stray[bus_errors].kind = kind;
    }
    bus_errors++;
}
static int lookup_cell(uint32_t address)
{
    address &= 0xFFFFFF;
    for (unsigned i = 0; i < cell_count; i++)
        if (memory[i].address == address)
            return (int)i;
    return -1;
}
/* Harness-only look-ahead to place a probe: not counted, never changes state.
 * A wrong address yields zero here and is reported by the real access. */
static uint32_t peek32(uint32_t address)
{
    uint32_t value = 0;
    for (unsigned n = 0; n < 4; n++)
    {
        int cell = lookup_cell(address + n);
        value = (value << 8) | (cell < 0 || !memory[cell].initialized ? 0u : memory[cell].value);
    }
    return value;
}
/* A big-endian longword exactly as the case supplied it, whatever the emitted code has
 * written since. False if any of its bytes is not initial memory. */
static bool initial_long(uint32_t address, uint32_t *value)
{
    unsigned found = 0;
    *value = 0;
    for (unsigned i = 0; i < current->count; i++)
    {
        const Cell *cell = &initial_cells[current->offset + i];
        uint32_t byte = (cell->address - address) & 0xFFFFFFu;
        if (byte < 4u && cell->initialized)
        {
            *value |= (uint32_t)cell->value << (24u - 8u * byte);
            found++;
        }
    }
    return found == 4u;
}
uint8_t bus_read8(uint32_t address)
{
    int cell = lookup_cell(address);
    if (cell < 0)
    {
        bus_error(address & 0xFFFFFF, "unmapped read");
        return 0;
    }
    uint32_t vector_byte = (address & 0xFFFFFFu) - ADDRESS_ERROR_VECTOR * 4u;
    if (vector_byte < 4u)
        seen.vector3_bytes |= 1u << vector_byte;
    read_counts[cell]++;
    if (!memory[cell].initialized)
        bus_error(address & 0xFFFFFF, "uninitialised read");
    return memory[cell].value;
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
    int cell = lookup_cell(address);
    if (cell < 0)
    {
        bus_error(address & 0xFFFFFF, "unmapped write");
        return;
    }
    write_counts[cell]++;
    memory[cell].value = value;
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

/* --- Execution -------------------------------------------------------------- */
static void report_exit(void)
{
    if (current)
        fprintf(stderr, "runner exited inside case index=%u variant=%u opcode=%04X\n", current->index, current->variant,
                current->opcode);
}

static void activation(void)
{
    execute(current->operation);
    /* RTS/RTE leave a tail target for the production dispatcher, which then enters
     * the probe. Everything else ends the case here. */
    if (seen.dispatch_expected)
        return;
    longjmp(escape, ESCAPE_DONE);
}

/* False if the emitted code or a runtime precondition faulted. The activation is
 * a frameless top-level one, so every pop is a guest transfer. */
static bool run(void)
{
    int code = setjmp(escape);
    if (code)
        return code == ESCAPE_DONE;
    func_table_init();
    func_table_register(current->entry, activation);
    func_table_enter(current->entry);
}

typedef struct
{
    int next_pc, route, registers, stacks, flags, memory, access, exception;
} Verdict;
#define CATEGORIES 8
static const char *const category_names[CATEGORIES] = {"next_pc", "route",  "registers", "stack_pointers",
                                                       "flags",   "memory", "access",    "exception"};

/* address_error.c raises for RTE inside its own translation unit, out of the wrapper's
 * reach. Its fetch of all of vector 3 after the checked RTE is the observation. */
static void observe_internal_address_error(void)
{
    if (!(seen.routes & ROUTE_RTE) || (seen.routes & ROUTE_ADDRESS_ERROR) || seen.vector3_bytes != 0xFu)
        return;
    note(ROUTE_ADDRESS_ERROR);
    seen.vector = ADDRESS_ERROR_VECTOR;
    seen.stacked_pc = g_m68k.insn.stacked_pc;
    seen.fault_opcode = g_m68k.insn.opcode;
}

/* An odd-target case needs exactly its routes: the address error, preceded by the return
 * entry point for RTS, RTR and RTE. */
static bool address_error_route_differs(const Case *test)
{
    unsigned transfers = (test->routes & (ROUTE_RTS | ROUTE_RTE)) ? 2 : 1;
    if (seen.transfers != transfers || seen.routes != test->routes || seen.vector != test->vector ||
        seen.stacked_pc != test->stacked_pc || seen.fault_opcode != test->opcode)
        return true;
    if (!seen.fault_arguments) /* Only an RTE may raise out of the wrapper's sight. */
        return !(test->routes & ROUTE_RTE);
    return seen.fault_address != test->fault_address || !seen.fault_read || seen.fault_program != test->fault_program;
}

static void record(FILE *out, const Case *test, const int *set, uint32_t usp, uint32_t ssp)
{
    fprintf(out, "{\"index\":%u,\"variant\":%u,\"categories\":[", test->index, test->variant);
    for (unsigned n = 0, first = 1; n < CATEGORIES; n++)
        if (set[n])
        {
            fprintf(out, "%s\"%s\"", first ? "" : ",", category_names[n]);
            first = 0;
        }
    fprintf(out, "],\"exception\":\"%s\",\"control\":{\"transfers\":%u,\"routes\":%u,\"allowed_routes\":%u,",
            set[7] ? raised : "", seen.transfers, seen.routes, test->routes);
    if (seen.have_next)
        fprintf(out, "\"next_pc\":%u,", (unsigned)seen.next_pc);
    else
        fprintf(out, "\"next_pc\":null,");
    fprintf(out,
            "\"expected_next_pc\":%u,\"vector\":%u,\"expected_vector\":%u,\"stacked_pc\":%u,"
            "\"inline_pc\":%u,\"expected_stacked_pc\":%u,\"expected_inline_pc\":%u,",
            (unsigned)test->next_pc, seen.vector, test->vector, (unsigned)seen.stacked_pc, (unsigned)seen.inline_pc,
            (unsigned)test->stacked_pc, (unsigned)test->inline_pc);
    fprintf(out,
            "\"fault_arguments_observed\":%u,\"fault_address\":%u,\"expected_fault_address\":%u,"
            "\"fault_read\":%u,\"fault_program\":%u,\"expected_fault_program\":%u,\"fault_opcode\":%u},\"actual\":{",
            (unsigned)seen.fault_arguments, (unsigned)seen.fault_address, (unsigned)test->fault_address,
            (unsigned)seen.fault_read, (unsigned)seen.fault_program, (unsigned)test->fault_program,
            (unsigned)seen.fault_opcode);
    for (int n = 0; n < 8; n++)
        fprintf(out, "\"d%d\":%u,", n, (unsigned)g_m68k.d[n]);
    for (int n = 0; n < 8; n++)
        fprintf(out, "\"a%d\":%u,", n, (unsigned)g_m68k.a[n]);
    fprintf(out, "\"usp\":%u,\"ssp\":%u,\"sr\":%u},\"memory\":[", (unsigned)usp, (unsigned)ssp,
            (unsigned)m68k_get_sr());
    for (unsigned n = 0, first = 1; n < cell_count; n++)
        if ((memory[n].value ^ memory[n].after) & memory[n].mask)
        {
            fprintf(out, "%s{\"address\":%u,\"actual\":%u,\"expected\":%u,\"mask\":%u}", first ? "" : ",",
                    (unsigned)memory[n].address, memory[n].value, memory[n].after, memory[n].mask);
            first = 0;
        }
    fprintf(out, "],\"access\":[");
    for (unsigned n = 0, first = 1; n < cell_count; n++)
        if (read_counts[n] != memory[n].reads || write_counts[n] != memory[n].writes)
        {
            fprintf(out,
                    "%s{\"address\":%u,\"reads\":%u,\"expected_reads\":%u,\"writes\":%u,"
                    "\"expected_writes\":%u}",
                    first ? "" : ",", (unsigned)memory[n].address, read_counts[n], memory[n].reads, write_counts[n],
                    memory[n].writes);
            first = 0;
        }
    fprintf(out, "],\"stray\":[");
    for (unsigned n = 0; n < bus_errors && n < STRAY_LIMIT; n++)
        fprintf(out, "%s{\"address\":%u,\"kind\":\"%s\"}", n ? "," : "", (unsigned)stray[n].address, stray[n].kind);
    fprintf(out, "]}\n");
}

int main(int argc, char **argv)
{
    static FILE *failures;
    if (argc > 1 && !(failures = fopen(argv[1], "w")))
    {
        perror(argv[1]);
        return 2;
    }
    const unsigned total = sizeof(cases) / sizeof(cases[0]);
    unsigned capacity = 0;
    for (unsigned i = 0; i < total; i++)
        if (cases[i].count > capacity)
            capacity = cases[i].count;
    memory = malloc(capacity * sizeof(*memory));
    read_counts = malloc(capacity * sizeof(*read_counts));
    write_counts = malloc(capacity * sizeof(*write_counts));
    if (capacity && (!memory || !read_counts || !write_counts))
        return 2;
    if (atexit(report_exit))
        return 2;
    static unsigned passed, failed, counts[CATEGORIES], flag_mask, undefined_flags, undefined_stacked;
    static unsigned i;
    for (i = 0; i < total; i++)
    {
        const Case *test = &cases[i];
        current = test;
        memset(&g_m68k, 0, sizeof(g_m68k));
        /* Select mode before restoring raw bank/register state: SR writes
         * perform real A7 bank transitions rather than just setting S. */
        m68k_set_sr(test->sr_before);
        memcpy(g_m68k.d, test->before, sizeof(g_m68k.d));
        memcpy(g_m68k.a, test->before + 8, sizeof(g_m68k.a));
        /* A7 is canonical for the active bank and that bank's saved field may be stale,
         * so poison it: code which relies on the stale copy must fail. */
        g_m68k.usp = g_m68k.flag_S ? test->usp : 0xDEAD0001u;
        g_m68k.ssp = g_m68k.flag_S ? 0xDEAD0001u : test->ssp;
        cell_count = test->count;
        memcpy(memory, initial_cells + test->offset, cell_count * sizeof(*memory));
        memset(read_counts, 0, cell_count * sizeof(*read_counts));
        memset(write_counts, 0, cell_count * sizeof(*write_counts));
        memset(&seen, 0, sizeof(seen));
        bus_errors = 0;
        raised[0] = 0;
        m68k_address_error_reset();
        /* Poison the metadata: emitted code must set it before raising. */
        g_m68k.insn.stacked_pc = 0xDEAD0003u;
        g_m68k.insn.opcode = 0xFFFFu;
        Verdict v = {0};
        v.exception = !run();
        uint32_t usp = g_m68k.flag_S ? g_m68k.usp : g_m68k.a[7];
        uint32_t ssp = g_m68k.flag_S ? g_m68k.a[7] : g_m68k.ssp;
        v.next_pc = !seen.have_next || seen.next_pc != test->next_pc;
        if (test->vector == ADDRESS_ERROR_VECTOR)
        {
            observe_internal_address_error();
            v.route = address_error_route_differs(test);
        }
        else
        {
            v.route = seen.transfers != 1 || (seen.routes & ~test->routes) != 0 || seen.vector != test->vector ||
                      (test->vector && (seen.stacked_pc != test->stacked_pc || seen.inline_pc != test->inline_pc));
        }
        v.registers = memcmp(g_m68k.d, test->after, sizeof(g_m68k.d)) != 0 ||
                      memcmp(g_m68k.a, test->after + 8, sizeof(g_m68k.a)) != 0;
        v.stacks = usp != test->usp_after || ssp != test->ssp_after;
        unsigned difference = m68k_get_sr() ^ test->sr_after;
        unsigned defined = difference & (test->flag_mask | 0xA700);
        v.flags = defined != 0;
        bool undefined_byte = false;
        for (unsigned n = 0; n < cell_count; n++)
        {
            unsigned delta = memory[n].value ^ memory[n].after;
            v.memory |= (delta & memory[n].mask) != 0;
            undefined_byte |= (delta & ~memory[n].mask & 0xFFu) != 0;
            v.access |= read_counts[n] != memory[n].reads || write_counts[n] != memory[n].writes;
        }
        v.access |= bus_errors != 0;
        undefined_flags += (difference & (0x1F & ~test->flag_mask)) != 0;
        undefined_stacked += undefined_byte;
        const int set[CATEGORIES] = {v.next_pc, v.route,  v.registers, v.stacks,
                                     v.flags,   v.memory, v.access,    v.exception};
        int bad = 0;
        for (unsigned n = 0; n < CATEGORIES; n++)
        {
            counts[n] += set[n];
            bad |= set[n];
        }
        if (bad)
        {
            if (failures)
                record(failures, test, set, usp, ssp);
            failed++;
            flag_mask |= defined;
        }
        else
        {
            passed++;
        }
    }
    current = NULL;
    printf("{\"cases_passed\":%u,\"cases_failed\":%u", passed, failed);
    for (unsigned n = 0; n < CATEGORIES; n++)
        printf(",\"%s_failures\":%u", category_names[n], counts[n]);
    printf(",\"flag_difference_mask\":%u,\"undefined_flag_differences\":%u,"
           "\"undefined_stacked_flag_differences\":%u}\n",
           flag_mask, undefined_flags, undefined_stacked);
    free(memory);
    free(read_counts);
    free(write_counts);
    if (failures && fclose(failures))
        return 2;
    return failed ? 1 : 0;
}
