/* Independent, closed-form ASL oracle. No ROMs, SDL or external test data. */
#include <genrecomp/m68k.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

M68kContext g_m68k;
static uint64_t checks;

static void verify(unsigned width, uint32_t before, uint32_t raw_count, uint8_t initial_ccr, bool alias_count)
{
    const unsigned count = raw_count & 63;
    const uint64_t mask = (UINT64_C(1) << width) - 1;
    const uint64_t value = before & mask;
    const uint64_t sign = UINT64_C(1) << (width - 1);
    const uint64_t result = count >= width ? 0 : ((value << count) & mask);
    const bool carry = count && count <= width && ((value >> (width - count)) & 1);
    bool overflow = false;
    if (count >= width)
    {
        overflow = value != 0;
    }
    else if (count)
    {
        /* V iff the original top count+1 bits were not all equal. This is
         * deliberately different from the implementation's bit-by-bit loop. */
        const uint64_t prefix = value >> (width - count - 1);
        overflow = prefix != 0 && prefix != ((UINT64_C(1) << (count + 1)) - 1);
    }
    const uint32_t expected = (before & ~(uint32_t)mask) | (uint32_t)result;
    const bool extend = count ? carry : (initial_ccr & 0x10) != 0;
    const uint8_t expected_ccr =
        (uint8_t)((extend ? 0x10 : 0) | ((result & sign) ? 8 : 0) | (result == 0 ? 4 : 0) | (overflow ? 2 : 0) | carry);
    uint32_t actual = before;
    m68k_set_ccr(initial_ccr);
    switch (width)
    {
    case 8:
        if (alias_count)
            M68K_ASL8(actual, actual);
        else
            M68K_ASL8(actual, raw_count);
        break;
    case 16:
        if (alias_count)
            M68K_ASL16(actual, actual);
        else
            M68K_ASL16(actual, raw_count);
        break;
    case 32:
        if (alias_count)
            M68K_ASL32(actual, actual);
        else
            M68K_ASL32(actual, raw_count);
        break;
    default:
        abort();
    }
    if (actual != expected || m68k_get_ccr() != expected_ccr)
    {
        fprintf(stderr,
                "ASL%u value=%08" PRIX32 " count=%08" PRIX32 " alias=%d initialCCR=%02X actual=%08" PRIX32
                "/%02X expected=%08" PRIX32 "/%02X\n",
                width, before, raw_count, alias_count, initial_ccr, actual, m68k_get_ccr(), expected, expected_ccr);
        exit(1);
    }
    ++checks;
}

static void check_value(unsigned width, uint32_t value, unsigned counts)
{
    for (unsigned count = 0; count < counts; ++count)
    {
        verify(width, value, count, 0, false);
        verify(width, value, count, 0x1F, false);
    }
    verify(width, value, value, 0, true);
    verify(width, value, value, 0x1F, true);
}

int main(void)
{
    /* Exhaustive low-byte/word values, including untouched upper D bits.
     * Byte counts also cover the 64..127 mask wrap. */
    for (uint32_t value = 0; value <= UINT8_MAX; ++value)
        check_value(8, UINT32_C(0xA55A0000) | value, 128);
    for (uint32_t value = 0; value <= UINT16_MAX; ++value)
        check_value(16, UINT32_C(0xA55A0000) | value, 64);

    /* Long operand boundaries, every sign-prefix transition, deterministic
     * random values, and full-register (not merely six-bit) shift counts. */
    check_value(32, 0, 128);
    check_value(32, UINT32_MAX, 128);
    for (unsigned bit = 0; bit < 32; ++bit)
    {
        uint32_t value = UINT32_C(1) << bit;
        check_value(32, value, 128);
        check_value(32, ~value, 128);
    }
    uint32_t state = UINT32_C(0x68A5C317);
    for (unsigned i = 0; i < 4096; ++i)
    {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        check_value(32, state, 128);
    }
    const uint32_t edge_counts[] = {UINT32_MAX, UINT32_C(0x80000000), UINT32_C(0x80000001), UINT32_C(0x80000020)};
    for (unsigned i = 0; i < sizeof(edge_counts) / sizeof(edge_counts[0]); ++i)
        for (unsigned width = 8; width <= 32; width *= 2)
        {
            verify(width, UINT32_C(0x89ABCDEF), edge_counts[i], 0, false);
            verify(width, UINT32_C(0x89ABCDEF), edge_counts[i], 0x1F, false);
        }

    /* The memory form passes a word temporary, not a full-width D register. */
    for (uint32_t value = 0; value <= UINT16_MAX; ++value)
    {
        uint16_t memory = (uint16_t)value;
        M68K_ASL16(memory, 1);
        if (memory != (uint16_t)(value * 2))
            return 1;
    }
    printf("test_asl: %" PRIu64 " independent arithmetic/CCR checks passed\n", checks);
    return 0;
}
