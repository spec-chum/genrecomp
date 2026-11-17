/* Isolated dispatcher regression tests, no hardware/ROM dependency. */
#include <genrecomp/func_table.h>
#include <genrecomp/m68k.h>
#include <genrecomp/bus.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", #c); exit(2); } } while (0)

M68kContext g_m68k;
static uint32_t stack[1024];
static int continued;

uint32_t bus_read32(uint32_t addr) {
    CHECK((addr & 3) == 0 && addr / 4 < 1024);
    return stack[addr / 4];
}

void bus_write32(uint32_t addr, uint32_t value) {
    CHECK((addr & 3) == 0 && addr / 4 < 1024);
    stack[addr / 4] = value;
}

static void noop(void) {}
static void rts(void) { func_table_rts(); }
static void missing(void) { func_table_call(0xDEAD00); continued++; }
static void tail_missing(void) { func_table_tail(0xDEAD00); }
static void tail_zero(void) { func_table_tail(0); }
static void recurse(void) { func_table_call(0x1000); }
static void bad_return(void) { bus_write32(g_m68k.a[7], 0xDEAD00); func_table_rts(); }
static void continuation(void) { continued++; func_table_rts(); }
static void pushed_return(void) {
    g_m68k.a[7] -= 4;
    bus_write32(g_m68k.a[7], 0x3000);
    func_table_tail(0x2100);
}

int main(int argc, char **argv) {
    func_table_init();
    g_m68k.pc = 0x200;
    g_m68k.a[7] = sizeof(stack);
    if (argc > 1) {
        const char *test = argv[1];
        if (!strcmp(test, "missing")) func_table_call(0xDEAD00);
        else if (!strcmp(test, "nested")) {
            func_table_register(0x1000, missing);
            func_table_call(0x1000);
        } else if (!strcmp(test, "tail")) {
            func_table_register(0x1000, tail_missing);
            func_table_call(0x1000);
        } else if (!strcmp(test, "zero")) {
            func_table_register(0x1000, tail_zero);
            func_table_call(0x1000);
        } else if (!strcmp(test, "null")) func_table_register(0x1000, NULL);
        else if (!strcmp(test, "full")) {
            for (unsigned i = 0; i <= 4096; i++) func_table_register(i * 2, noop);
        } else if (!strcmp(test, "depth")) {
            func_table_register(0x1000, recurse);
            func_table_call(0x1000);
        } else if (!strcmp(test, "rts") || !strcmp(test, "rts_zero_expected")) {
            func_table_register(0x1000, bad_return);
            func_table_jsr(0x1000, !strcmp(test, "rts") ? 0x800 : 0);
        } else return 2;
        fprintf(stderr, "FAIL: execution continued after dispatch failure\n");
        return 0; /* The subprocess checker requires exactly EXIT_FAILURE. */
    }

    CHECK(func_table_lookup(0xDEAD00) == NULL); /* Probing is still nonfatal. */
    func_table_register(0x1000, noop);
    CHECK(func_table_call(0x1000));
    func_table_register(0x1000, rts); /* Replacing an entry remains supported. */
    CHECK(func_table_jsr(0x1000, 0));
    CHECK(g_m68k.a[7] == sizeof(stack));
    func_table_register(0x1000, pushed_return);
    func_table_register(0x2100, rts);
    func_table_register(0x3000, continuation);
    CHECK(func_table_jsr(0x1000, 0x800));
    CHECK(continued == 1 && g_m68k.a[7] == sizeof(stack));
    func_table_register(0, noop);
    func_table_register(0x1000, tail_zero);
    CHECK(func_table_call(0x1000)); /* Registered address zero is not discarded. */
    func_table_init();
    CHECK(func_table_lookup(0x1000) == NULL);
    puts("test_dispatch: ok");
    return 0;
}
