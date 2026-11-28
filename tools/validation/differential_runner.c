/* Standalone emitted-C backend and line-oriented test driver. No runtime/SDL. */
#include "differential.h"
#include <genrecomp/m68k.h>
#include <genrecomp/bus.h>
#include <genrecomp/func_table.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <setjmp.h>

M68kContext g_m68k;
#include "diff_operations.h" /* Actual translator output, no expected results. */
static jmp_buf native_failed;
static _Noreturn void unexpected_native_access(void)
{
    longjmp(native_failed, 1);
}
uint32_t func_table_logical_pc(uint32_t pc)
{
    return pc;
}
bool m68k_sync_exception(uint8_t vector, uint32_t pc, uint32_t successor)
{
    (void)vector;
    (void)pc;
    (void)successor;
    unexpected_native_access(); /* Divide-by-zero cases are excluded by this driver. */
}
uint8_t bus_read8(uint32_t address)
{
    (void)address;
    unexpected_native_access();
}
uint16_t bus_read16(uint32_t address)
{
    (void)address;
    unexpected_native_access();
}
uint32_t bus_read32(uint32_t address)
{
    (void)address;
    unexpected_native_access();
}
void bus_write8(uint32_t address, uint8_t value)
{
    (void)address;
    (void)value;
    unexpected_native_access();
}
void bus_write16(uint32_t address, uint16_t value)
{
    (void)address;
    (void)value;
    unexpected_native_access();
}
void bus_write32(uint32_t address, uint32_t value)
{
    (void)address;
    (void)value;
    unexpected_native_access();
}

static void native_snapshot(DiffState *state)
{
    memset(state, 0, sizeof(*state));
    memcpy(state->d, g_m68k.d, sizeof(state->d));
    memcpy(state->a, g_m68k.a, sizeof(state->a));
    state->sr = m68k_get_sr();
    state->pc = g_m68k.pc;
    state->usp = g_m68k.flag_S ? g_m68k.usp : g_m68k.a[7];
    state->ssp = g_m68k.flag_S ? g_m68k.a[7] : g_m68k.ssp;
}
static int native_step(unsigned operation, const DiffState *before, DiffState *after)
{
    memset(&g_m68k, 0, sizeof(g_m68k));
    m68k_set_sr(before->sr);
    memcpy(g_m68k.d, before->d, sizeof(g_m68k.d));
    memcpy(g_m68k.a, before->a, sizeof(g_m68k.a));
    g_m68k.pc = before->pc;
    g_m68k.usp = before->usp;
    g_m68k.ssp = before->ssp;
    DiffState initial;
    native_snapshot(&initial);
    if (memcmp(initial.d, before->d, sizeof(initial.d)) || memcmp(initial.a, before->a, sizeof(initial.a)) ||
        initial.pc != before->pc || initial.sr != before->sr || initial.usp != before->usp ||
        initial.ssp != before->ssp)
        return 2;
    if (setjmp(native_failed))
        return 1;
    diff_execute_generated(operation);
    native_snapshot(after);
    return 0;
}
static void print_state(const DiffState *state)
{
    printf("{\"d\":[");
    for (unsigned i = 0; i < 8; i++)
        printf("%s%" PRIu32, i ? "," : "", state->d[i]);
    printf("],\"a\":[");
    for (unsigned i = 0; i < 8; i++)
        printf("%s%" PRIu32, i ? "," : "", state->a[i]);
    printf("],\"pc\":%" PRIu32 ",\"sr\":%u,\"usp\":%" PRIu32 ",\"ssp\":%" PRIu32 "}", state->pc, (unsigned)state->sr,
           state->usp, state->ssp);
}
static void print_error(const char *error, unsigned steps)
{
    printf("{\"reference_dispatch_attempts\":%u,\"error\":\"", steps);
    for (const unsigned char *p = (const unsigned char *)error; *p; p++)
    {
        if (*p == '"' || *p == '\\')
            putchar('\\');
        putchar(*p >= 32 ? *p : '?');
    }
    printf("\"}\n");
}
static int parse_line(char *line, uint32_t fields[21])
{
    char *cursor = line, *end;
    for (unsigned i = 0; i < 21; i++)
    {
        while (isspace((unsigned char)*cursor))
            cursor++;
        if (!isxdigit((unsigned char)*cursor))
            return 0;
        errno = 0;
        unsigned long value = strtoul(cursor, &end, 16);
        if (errno || value > UINT32_MAX || (*end && !isspace((unsigned char)*end)))
            return 0;
        fields[i] = (uint32_t)value;
        cursor = end;
    }
    while (isspace((unsigned char)*cursor))
        cursor++;
    return !*cursor;
}
int main(void)
{
    char line[1024];
    unsigned number = 0;
    while (fgets(line, sizeof(line), stdin))
    {
        uint32_t fields[21];
        number++;
        if (strlen(line) == sizeof(line) - 1 || !parse_line(line, fields) ||
            fields[0] >= sizeof(diff_instructions) / sizeof(diff_instructions[0]) || fields[2] > UINT16_MAX)
        {
            fprintf(stderr, "invalid differential input line %u\n", number);
            return 2;
        }
        unsigned operation = fields[0];
        DiffState before = {0}, reference, actual;
        before.pc = fields[1];
        before.sr = (uint16_t)fields[2];
        before.usp = fields[3];
        before.ssp = fields[4];
        memcpy(before.d, fields + 5, sizeof(before.d));
        memcpy(before.a, fields + 13, sizeof(before.a));
        unsigned steps, cycles;
        char error[160];
        if (diff_gpgx_step(&before, diff_instructions[operation].code, diff_instructions[operation].length, &reference,
                           &steps, &cycles, error, sizeof(error)))
        {
            print_error(error, steps);
            continue;
        }
        int result = native_step(operation, &before, &actual);
        if (result)
        {
            print_error(result == 1 ? "generated C attempted an operand access"
                                    : "generated-C initial-state round trip failed",
                        steps);
            continue;
        }
        printf("{\"reference_steps\":%u,\"reference_cycles\":%u,\"reference\":", steps, cycles);
        print_state(&reference);
        printf(",\"actual\":");
        print_state(&actual);
        printf("}\n");
    }
    if (ferror(stdin) || fflush(stdout) || ferror(stdout))
        return 2;
    return 0;
}
