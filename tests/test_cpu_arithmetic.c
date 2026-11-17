/* Directed regressions supplementing the external ABCD/DIVS vectors. */
#include <genrecomp/m68k.h>
#include <stdio.h>
#include <stdlib.h>

M68kContext g_m68k;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

static void divide(int32_t dividend, int16_t divisor, uint32_t expected) {
    g_m68k.d[0] = (uint32_t)dividend;
    g_m68k.d[1] = (uint16_t)divisor;
    g_m68k.flag_X = true;
    g_m68k.flag_C = g_m68k.flag_V = true;
    M68K_DIVS(g_m68k.d[0], g_m68k.d[1]);
    CHECK(g_m68k.d[0] == expected);
    CHECK(!g_m68k.flag_C && !g_m68k.flag_V && g_m68k.flag_X);
    CHECK(g_m68k.flag_N == ((expected & 0x8000u) != 0));
    CHECK(g_m68k.flag_Z == ((expected & 0xFFFFu) == 0));
}

int main(void) {
    /* Invalid BCD digits still have deterministic data/carry behaviour. */
    g_m68k.d[0] = 0xDEAD004A;
    g_m68k.flag_X = true;
    M68K_ABCD(g_m68k.d[0], g_m68k.d[0]);
    CHECK(g_m68k.d[0] == 0xDEAD009B && !g_m68k.flag_C && !g_m68k.flag_X);
    g_m68k.d[0] = 0x12340099;
    g_m68k.flag_X = false;
    g_m68k.flag_Z = true;
    M68K_ABCD(g_m68k.d[0], 1);
    CHECK(g_m68k.d[0] == 0x12340000 && g_m68k.flag_C && g_m68k.flag_X && g_m68k.flag_Z);
    g_m68k.flag_X = false;
    M68K_ABCD(g_m68k.d[0], 2);
    CHECK(g_m68k.d[0] == 0x12340002 && !g_m68k.flag_Z);
    g_m68k.d[0] = 0;
    M68K_ABCD(g_m68k.d[0], 0);
    CHECK(!g_m68k.flag_Z); /* Zero is sticky across a multi-byte chain. */

    divide(-7, 2, 0xFFFFFFFDu);
    divide(7, -2, 0x0001FFFDu);
    divide(-7, -2, 0xFFFF0003u);
    divide(-32768, 1, 0x00008000u);
    divide(32767, 1, 0x00007FFFu);
    divide(0, -1, 0);
    g_m68k.d[0] = 0xFFFFFFFFu;
    M68K_DIVS(g_m68k.d[0], g_m68k.d[0]);
    CHECK(g_m68k.d[0] == 1 && !g_m68k.flag_V);

    /* Do not let the host's signed division overflow before checking the
     * guest's 16-bit quotient. Volatile keeps this a runtime operation. */
    volatile int32_t minimum = INT32_MIN;
    volatile int16_t minus_one = -1;
    g_m68k.d[0] = (uint32_t)minimum;
    g_m68k.flag_C = g_m68k.flag_V = false;
    M68K_DIVS(g_m68k.d[0], minus_one);
    CHECK(g_m68k.d[0] == 0x80000000u && g_m68k.flag_V && !g_m68k.flag_C);
    puts("test_cpu_arithmetic: ok");
    return 0;
}
