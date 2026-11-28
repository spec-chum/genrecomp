/* Execute emitted instructions with the production vector-3 runtime on an isolated bus. */
#include <genrecomp/address_error.h>
#include <genrecomp/func_table.h>
#include <stdio.h>
#include <string.h>

M68kContext g_m68k;
static uint8_t memory[1u << 24];
static unsigned reads, writes, stray;
static uint32_t written[14], vector, resume_pc;
static bool returning;
#define MASK 0xFFFFFFu

typedef struct
{
    uint32_t address;
    uint8_t value;
} Byte;
typedef struct
{
    uint32_t d[8], a[7], usp, ssp, pc;
    uint16_t sr;
} State;
typedef struct
{
    State initial, final;
    unsigned index, offset, count, operation;
    uint8_t frame[14];
} Case;

static uint8_t peek(uint32_t a)
{
    return memory[a & MASK];
}
static uint32_t peek32(uint32_t a)
{
    return (uint32_t)peek(a) << 24 | (uint32_t)peek(a + 1) << 16 | (uint32_t)peek(a + 2) << 8 | peek(a + 3);
}
static uint8_t read_byte(uint32_t a)
{
    uint32_t expected = returning ? g_m68k.a[7] + reads - 4u : 12u + reads;
    if (a != expected)
        stray++;
    reads++;
    return peek(a);
}
static void write_byte(uint32_t a, uint8_t value)
{
    if (writes < 14)
        written[writes] = a;
    else
        stray++;
    writes++;
    memory[a & MASK] = value;
}
uint8_t bus_read8(uint32_t a)
{
    stray++;
    return read_byte(a);
}
void bus_write8(uint32_t a, uint8_t v)
{
    stray++;
    write_byte(a, v);
}
uint16_t bus_read16(uint32_t a)
{
    if (a & 1u)
        stray++;
    uint16_t hi = read_byte(a);
    return (uint16_t)(hi << 8 | read_byte(a + 1));
}
void bus_write16(uint32_t a, uint16_t v)
{
    if (a & 1u)
        stray++;
    write_byte(a, (uint8_t)(v >> 8));
    write_byte(a + 1, (uint8_t)v);
}
uint32_t bus_read32(uint32_t a)
{
    uint32_t hi = bus_read16(a);
    return hi << 16 | bus_read16(a + 2);
}
void bus_insn_begin(uint32_t pc)
{
    (void)pc;
}
void bus_insn_end(uint32_t pc, unsigned extra)
{
    (void)pc;
    (void)extra;
}
void bus_write32(uint32_t a, uint32_t v)
{
    bus_write16(a, (uint16_t)(v >> 16));
    bus_write16(a + 2, (uint16_t)v);
}

#include "address-error-cases.h"

static unsigned operation, completed, handled, resumed, entry_reads, entry_writes, entry_stray;
static M68kContext at_handler;
static uint16_t handler_sr;
static uint32_t handler_pc;
static uint8_t frame[14];
static void entry(void)
{
    execute(operation);
    completed++;
}
static void resume(void)
{
    resumed++;
}
static void handler(void)
{
    handled++;
    at_handler = g_m68k;
    handler_sr = m68k_get_sr();
    handler_pc = func_table_logical_pc(vector & MASK);
    entry_reads = reads;
    entry_writes = writes;
    entry_stray = stray;
    uint32_t sp = g_m68k.a[7];
    for (unsigned i = 0; i < 14; i++)
        frame[i] = peek(sp + i);
    /* Observe first, then run a controlled RTE; no corpus final values drive it. */
    for (unsigned i = 0; i < 4; i++)
        memory[(sp + 10u + i) & MASK] = (uint8_t)(resume_pc >> (24u - 8u * i));
    g_m68k.a[7] += 8;
    returning = true;
    m68k_rte();
}

/* The checks that depend on the expected register file: at the handler and after its RTE. */
typedef struct
{
    bool registers, banks, control;
} StateChecks;
static StateChecks check_state(const State *in, const State *expected)
{
    uint32_t restored_a7 = (in->sr & 0x2000u) ? expected->ssp + 14u : expected->usp;
    return (StateChecks){
        .registers = !memcmp(at_handler.d, expected->d, sizeof(expected->d)) &&
                     !memcmp(at_handler.a, expected->a, sizeof(expected->a)),
        .banks = at_handler.a[7] == expected->ssp && at_handler.ssp == expected->ssp && at_handler.usp == expected->usp,
        .control = handled == 1 && resumed == 1 && !completed && g_m68k.pc == resume_pc && g_m68k.a[7] == restored_a7 &&
                   g_m68k.ssp == expected->ssp + 14u && m68k_get_sr() == in->sr,
    };
}

/* Known SingleStepTests (MAME) disagreement: for a faulting EA mode 3 word read it expects
 * An + 2, while genrecomp leaves An unchanged (see address_error.h). If the case has that shape,
 * rewrite only that expected register to its input value. A supervisor A7 is never rewritten. */
static bool expect_unchanged_postinc(const Case *c, State *expected)
{
    const State *in = &c->initial;
    unsigned ea = c->frame[7]; /* low byte of the stacked opcode */
    unsigned r = ea & 7u;
    if (((ea >> 3) & 7u) != 3u)
        return false;
    if (r < 7u)
    {
        if (expected->a[r] != in->a[r] + 2u)
            return false;
        expected->a[r] = in->a[r];
        return true;
    }
    if ((in->sr & 0x2000u) || expected->usp != in->usp + 2u)
        return false;
    expected->usp = in->usp;
    return true;
}

int main(void)
{
    unsigned failed = 0, known = 0, high = 0, total = sizeof(cases) / sizeof(cases[0]);
    for (unsigned i = 0; i < total; i++)
    {
        const Case *c = &cases[i];
        const State *in = &c->initial, *out = &c->final;
        memset(&g_m68k, 0, sizeof(g_m68k));
        m68k_set_sr(in->sr);
        memcpy(g_m68k.d, in->d, sizeof(in->d));
        memcpy(g_m68k.a, in->a, sizeof(in->a));
        g_m68k.usp = in->usp;
        g_m68k.ssp = in->ssp;
        g_m68k.a[7] = g_m68k.flag_S ? in->ssp : in->usp;
        for (unsigned j = 0; j < c->count; j++)
        {
            const Byte *b = &initial_ram[c->offset + j];
            memory[b->address & MASK] = b->value;
        }
        vector = peek32(12);
        resume_pc = 0xA5000200u;
        while ((resume_pc & MASK) == (vector & MASK) || (resume_pc & MASK) == (in->pc & MASK))
            resume_pc += 2;
        if ((vector & MASK) == (in->pc & MASK))
            return 2;
        func_table_init();
        m68k_address_error_reset();
        func_table_register(in->pc, entry);
        func_table_register(vector, handler);
        func_table_register(resume_pc, resume);
        reads = writes = stray = completed = handled = resumed = 0;
        entry_reads = entry_writes = entry_stray = 0;
        returning = false;
        operation = c->operation;
        func_table_call(in->pc);
        bool bus_ok = !entry_stray && !stray && entry_reads == 4 && reads == 10 && entry_writes == 14 && writes == 14;
        unsigned lanes = 0;
        for (unsigned j = 0; j < entry_writes && j < 14; j++)
        {
            uint32_t lane = written[j] - at_handler.a[7];
            if (lane < 14)
                lanes |= 1u << lane;
        }
        bus_ok &= lanes == 0x3FFFu;
        StateChecks state = check_state(in, out);
        bool frame_ok = !memcmp(frame, c->frame, 2) && !memcmp(frame + 3, c->frame + 3, 11);
        bool pc_ok = at_handler.pc == vector && handler_pc == vector && vector + 4u == out->pc;
        high += handled == 1 && frame[2] != c->frame[2];
        bool others_ok = frame_ok && pc_ok && bus_ok && handler_sr == out->sr;
        if (!others_ok || !state.registers || !state.banks || !state.control)
        {
            State unchanged = *out;
            bool disagreement = false;
            /* Stricter than a pass: the high fault-address byte must match too. */
            if (others_ok && frame[2] == c->frame[2] && expect_unchanged_postinc(c, &unchanged))
            {
                StateChecks adjusted = check_state(in, &unchanged);
                disagreement = adjusted.registers && adjusted.banks && adjusted.control;
            }
            if (disagreement)
            {
                known++;
            }
            else
            {
                if (failed < 20)
                    fprintf(stderr, "case %u IR=%02X%02X regs=%d banks=%d frame=%d vector=%d control=%d bus=%d sr=%d\n",
                            c->index, c->frame[6], c->frame[7], state.registers, state.banks, frame_ok, pc_ok,
                            state.control, bus_ok, handler_sr == out->sr);
                failed++;
            }
        }
        /* Discard only bytes populated by this case (including the exception frame). */
        for (unsigned j = 0; j < c->count; j++)
            memory[initial_ram[c->offset + j].address & MASK] = 0;
        for (unsigned j = 0; j < writes && j < 14; j++)
            memory[written[j] & MASK] = 0;
    }
    printf("{\"passed\":%u,\"known_sst_postinc_disagreements\":%u,\"failed\":%u,\"fault_address_high_byte_"
           "differences\":%u}\n",
           total - known - failed, known, failed, high);
    return failed ? 1 : 0;
}
