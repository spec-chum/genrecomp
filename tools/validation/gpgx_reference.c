/* Test-only adapter around the UNMODIFIED GPGX Musashi core.
 * Compile from the existing submodule, not a copied/reimplemented CPU.
 * The linked reference is non-commercial: see LICENSES/Genesis-Plus-GX.txt
 * and ext/Genesis-Plus-GX/core/m68k/readme.txt (Karl Stenerud).
 */
#include "differential.h"
#include <string.h>
#include <setjmp.h>
#include <stdio.h>
#include <limits.h>

/* Include as one translation unit because GPGX's existing cpuhook.h defines
 * its hook pointer rather than declaring it extern. No core edits needed. */
#define HOOK_CPU
#include "m68kcpu.c"

static uint16_t program[32768]; /* Native-endian words, as GPGX fetch expects. */
static jmp_buf failed;
static unsigned instruction_count;
static uint32_t instruction_pc;
static char failure[160];

static _Noreturn void reference_error(const char *reason)
{
    snprintf(failure, sizeof(failure), "%s", reason);
    longjmp(failed, 1);
}
static unsigned unexpected_read(unsigned address)
{
    (void)address;
    reference_error("unexpected GPGX operand read or exception access");
}
static void unexpected_write(unsigned address, unsigned value)
{
    (void)address;
    (void)value;
    reference_error("unexpected GPGX operand write or exception access");
}
int vdp_68k_irq_ack(int level)
{
    (void)level;
    reference_error("unexpected GPGX interrupt acknowledge");
}
static void instruction_hook(hook_type_t type, int width, unsigned address, unsigned value)
{
    (void)width;
    (void)value;
    if (type != HOOK_M68K_E)
        reference_error("unexpected GPGX data-access hook");
    if (++instruction_count != 1)
        reference_error("GPGX attempted a second instruction");
    if (address != instruction_pc)
        reference_error("GPGX started at the wrong PC");
}
static void snapshot(DiffState *state)
{
    memset(state, 0, sizeof(*state));
    for (unsigned i = 0; i < 8; i++)
    {
        state->d[i] = m68k_get_reg((m68k_register_t)(M68K_REG_D0 + i));
        state->a[i] = m68k_get_reg((m68k_register_t)(M68K_REG_A0 + i));
    }
    state->pc = m68k_get_reg(M68K_REG_PC);
    state->sr = (uint16_t)m68k_get_reg(M68K_REG_SR);
    state->usp = m68k_get_reg(M68K_REG_USP);
    state->ssp = m68k_get_reg(M68K_REG_ISP);
}
static void vector_word(unsigned address, uint32_t value)
{
    program[address / 2] = (uint16_t)(value >> 16);
    program[address / 2 + 1] = (uint16_t)value;
}

int diff_gpgx_step(const DiffState *before, const uint8_t *code, unsigned length, DiffState *after, unsigned *steps,
                   unsigned *cycles, char *error, size_t error_size)
{
    *steps = *cycles = 0;
    cpu_hook = NULL;
    if (length < 2 || length > 6 || (length & 1) || (before->pc & 1) || before->pc < 8 ||
        before->pc > sizeof(program) - length - 4 || (before->sr & ~0x271Fu) ||
        before->a[7] != ((before->sr & 0x2000) ? before->ssp : before->usp))
    {
        snprintf(error, error_size, "invalid or unsupported initial reference state");
        return 1;
    }
    failure[0] = 0;
    instruction_count = 0;
    instruction_pc = before->pc;
    if (setjmp(failed))
    {
        cpu_hook = NULL;
        *steps = instruction_count;
        snprintf(error, error_size, "%s", failure);
        return 1;
    }
    memset(&m68k, 0, sizeof(m68k));
    memset(program, 0, sizeof(program));
    vector_word(0, before->ssp);
    vector_word(4, before->pc);
    for (unsigned i = 0; i < length; i += 2)
        program[(before->pc + i) / 2] = (uint16_t)((code[i] << 8) | code[i + 1]);
    /* A harmless prefetch target, not an instruction we allow to execute. */
    program[(before->pc + length) / 2] = 0x4E71;
    program[(before->pc + length) / 2 + 1] = 0x4E71;
    for (unsigned i = 0; i < 256; i++)
    {
        m68k.memory_map[i].base = (unsigned char *)program;
        m68k.memory_map[i].read8 = unexpected_read;
        m68k.memory_map[i].read16 = unexpected_read;
        m68k.memory_map[i].write8 = unexpected_write;
        m68k.memory_map[i].write16 = unexpected_write;
    }
    m68k_init();
    m68k_pulse_reset(); /* Also resets private IRQ latency and run-mode state. */
    m68k_set_reg(M68K_REG_SR, before->sr);
    m68k_set_reg(M68K_REG_USP, before->usp);
    m68k_set_reg(M68K_REG_ISP, before->ssp);
    for (unsigned i = 0; i < 8; i++)
    {
        m68k_set_reg((m68k_register_t)(M68K_REG_D0 + i), before->d[i]);
        m68k_set_reg((m68k_register_t)(M68K_REG_A0 + i), before->a[i]);
    }
    m68k_set_reg(M68K_REG_PC, before->pc);
    m68k.pref_addr = UINT_MAX; /* Invalidate prefetch after installing input. */
    m68k.pref_data = 0;
    DiffState initial;
    snapshot(&initial);
    if (memcmp(initial.d, before->d, sizeof(initial.d)) || memcmp(initial.a, before->a, sizeof(initial.a)) ||
        initial.pc != before->pc || initial.sr != before->sr || initial.usp != before->usp ||
        initial.ssp != before->ssp)
        reference_error("GPGX initial-state round trip failed");
    m68k.cycles = 0;
    m68k.refresh_cycles = INT_MAX; /* No Genesis refresh delay; timing is not compared. */
    cpu_hook = instruction_hook;
    /* Every admitted arithmetic instruction costs positive cycles. The hook
     * independently rejects a second dispatch BEFORE its opcode is fetched. */
    m68k_run(1);
    cpu_hook = NULL;
    snapshot(after);
    *steps = instruction_count;
    *cycles = (unsigned)m68k.cycles;
    if (*steps != 1 || m68k.cycles <= 0 || after->pc != before->pc + length ||
        m68k.ir != (unsigned)((code[0] << 8) | code[1]) || m68k.stopped)
        reference_error("GPGX did not complete exactly one ordinary instruction");
    return 0;
}
