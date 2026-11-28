/* Shift/rotate result and CCR oracle, independent of the macro expressions.
 * No ROM, SDL or external vectors required. Also suitable for UBSan builds.
 */
#include <genrecomp/m68k.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

M68kContext g_m68k;
typedef enum
{
    LSL,
    LSR,
    ASR,
    ROL,
    ROR,
    ROXL,
    ROXR,
    OP_COUNT
} Operation;
static const char *names[] = {"LSL", "LSR", "ASR", "ROL", "ROR", "ROXL", "ROXR"};
static uint64_t checks, failures;

static uint32_t oracle(Operation op, unsigned width, uint32_t before, uint32_t raw_count, uint8_t initial_ccr,
                       uint8_t *ccr)
{
    unsigned count = raw_count & 63;
    uint64_t mask = (UINT64_C(1) << width) - 1;
    uint64_t sign = UINT64_C(1) << (width - 1);
    uint64_t value = before & mask, result = value;
    bool carry = false, extend = (initial_ccr & 0x10) != 0;
    if (op == LSL || op == LSR)
    {
        if (count)
        {
            carry = count <= width && ((value >> (op == LSL ? width - count : count - 1)) & 1);
            result = count >= width ? 0 : (op == LSL ? value << count : value >> count);
            extend = carry;
        }
    }
    else if (op == ASR)
    {
        int64_t signed_value = (value & sign) ? (int64_t)value - (INT64_C(1) << width) : (int64_t)value;
        if (count)
        {
            carry = count >= width ? (value & sign) != 0 : ((value >> (count - 1)) & 1) != 0;
            extend = carry;
            if (count >= width)
                result = signed_value < 0 ? mask : 0;
            else
            {
                /* Floor division, without relying on a signed right shift. */
                int64_t divisor = INT64_C(1) << count;
                int64_t quotient = signed_value < 0 ? (signed_value - divisor + 1) / divisor : signed_value / divisor;
                result = (uint64_t)quotient;
            }
        }
    }
    else if (op == ROL || op == ROR)
    {
        unsigned rotate = count % width;
        result = op == ROL ? (value << rotate) | (value >> (width - rotate))
                           : (value >> rotate) | (value << (width - rotate));
        result &= mask;
        carry = count && ((op == ROL ? result & 1 : result & sign) != 0);
    }
    else
    {
        /* Rotate a width+1-bit ring with X at bit zero and data above it.
         * Unlike the implementation, this does not update X one bit at a time. */
        unsigned bits = width + 1, rotate = count % bits;
        uint64_t ring_mask = (UINT64_C(1) << bits) - 1;
        uint64_t ring = (value << 1) | extend;
        ring =
            (op == ROXL ? (ring << rotate) | (ring >> (bits - rotate)) : (ring >> rotate) | (ring << (bits - rotate))) &
            ring_mask;
        result = ring >> 1;
        extend = carry = (ring & 1) != 0;
    }
    result &= mask;
    *ccr = (uint8_t)((extend ? 0x10 : 0) | ((result & sign) ? 8 : 0) | (result == 0 ? 4 : 0) |
                     carry); /* V is clear for these ops. */
    return (before & ~(uint32_t)mask) | (uint32_t)result;
}

#define EXECUTE(name)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        switch (width)                                                                                                 \
        {                                                                                                              \
        case 8:                                                                                                        \
            if (alias)                                                                                                 \
                M68K_##name##8(actual, actual);                                                                        \
            else                                                                                                       \
                M68K_##name##8(actual, raw_count);                                                                     \
            break;                                                                                                     \
        case 16:                                                                                                       \
            if (alias)                                                                                                 \
                M68K_##name##16(actual, actual);                                                                       \
            else                                                                                                       \
                M68K_##name##16(actual, raw_count);                                                                    \
            break;                                                                                                     \
        case 32:                                                                                                       \
            if (alias)                                                                                                 \
                M68K_##name##32(actual, actual);                                                                       \
            else                                                                                                       \
                M68K_##name##32(actual, raw_count);                                                                    \
            break;                                                                                                     \
        default:                                                                                                       \
            abort();                                                                                                   \
        }                                                                                                              \
    } while (0)

static void verify(Operation op, unsigned width, uint32_t before, uint32_t raw_count, uint8_t initial_ccr, bool alias)
{
    uint8_t expected_ccr;
    uint32_t expected = oracle(op, width, before, raw_count, initial_ccr, &expected_ccr);
    uint32_t actual = before;
    m68k_set_ccr(initial_ccr);
    switch (op)
    {
    case LSL:
        EXECUTE(LSL);
        break;
    case LSR:
        EXECUTE(LSR);
        break;
    case ASR:
        EXECUTE(ASR);
        break;
    case ROL:
        EXECUTE(ROL);
        break;
    case ROR:
        EXECUTE(ROR);
        break;
    case ROXL:
        EXECUTE(ROXL);
        break;
    case ROXR:
        EXECUTE(ROXR);
        break;
    default:
        abort();
    }
    if (actual != expected || m68k_get_ccr() != expected_ccr)
    {
        if (failures < 8)
            fprintf(stderr,
                    "%s%u value=%08" PRIX32 " count=%08" PRIX32 " alias=%d initialCCR=%02X actual=%08" PRIX32
                    "/%02X expected=%08" PRIX32 "/%02X\n",
                    names[op], width, before, raw_count, alias, initial_ccr, actual, m68k_get_ccr(), expected,
                    expected_ccr);
        failures++;
    }
    checks++;
}
#undef EXECUTE

static const uint8_t initial_flags[] = {0, 0x1F, 0x01, 0x10};

static void check_value(unsigned width, uint32_t value, unsigned counts)
{
    uint32_t mask = (uint32_t)((UINT64_C(1) << width) - 1);
    uint32_t before = (UINT32_C(0xA55AF000) & ~mask) | (value & mask);
    for (unsigned op = 0; op < OP_COUNT; op++)
        for (unsigned flags = 0; flags < sizeof(initial_flags); flags++)
        {
            for (unsigned count = 0; count < counts; count++)
                verify((Operation)op, width, before, count, initial_flags[flags], false);
            verify((Operation)op, width, before, before, initial_flags[flags], true);
        }
}

static void check_memory_words(void)
{
    const uint16_t values[] = {0, 1, 0x7FFF, 0x8000, 0x8001, 0xFFFF};
    for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); i++)
        for (unsigned op = 0; op < OP_COUNT; op++)
            for (unsigned flags = 0; flags < sizeof(initial_flags); flags++)
            {
                uint8_t expected_ccr;
                uint16_t actual = values[i];
                uint16_t expected = (uint16_t)oracle((Operation)op, 16, actual, 1, initial_flags[flags], &expected_ccr);
                m68k_set_ccr(initial_flags[flags]);
                switch (op)
                {
                case LSL:
                    M68K_LSL16(actual, 1);
                    break;
                case LSR:
                    M68K_LSR16(actual, 1);
                    break;
                case ASR:
                    M68K_ASR16(actual, 1);
                    break;
                case ROL:
                    M68K_ROL16(actual, 1);
                    break;
                case ROR:
                    M68K_ROR16(actual, 1);
                    break;
                case ROXL:
                    M68K_ROXL16(actual, 1);
                    break;
                case ROXR:
                    M68K_ROXR16(actual, 1);
                    break;
                default:
                    abort();
                }
                if (actual != expected || m68k_get_ccr() != expected_ccr)
                    failures++;
                checks++;
            }
}

int main(void)
{
    /* Directed UB triggers first so a sanitised build diagnoses the original
     * full-width shift bugs without needing to run the entire matrix. */
    verify(ROL, 32, UINT32_C(0x80000001), 32, 0x10, false);
    verify(ROR, 32, UINT32_C(0x80000001), 32, 0x10, false);
    verify(LSL, 16, UINT32_C(0x12348000), 16, 0x1F, false);
    verify(ROR, 16, UINT32_C(0x12348000), 16, 0x1F, false);

    for (unsigned value = 0; value <= UINT8_MAX; value++)
        check_value(8, value, 64);
    for (unsigned width = 16; width <= 32; width *= 2)
    {
        check_value(width, 0, 128);
        check_value(width, UINT32_MAX, 128);
        for (unsigned bit = 0; bit < width; bit++)
        {
            check_value(width, UINT32_C(1) << bit, 128);
            check_value(width, ~(UINT32_C(1) << bit), 128);
        }
        uint32_t state = UINT32_C(0x68C0FFEE);
        for (unsigned i = 0; i < 64; i++)
        {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            check_value(width, state, 64);
        }
        const uint32_t counts[] = {UINT32_MAX, UINT32_C(0x80000000), UINT32_C(0x80000020)};
        for (unsigned op = 0; op < OP_COUNT; op++)
            for (unsigned flags = 0; flags < sizeof(initial_flags); flags++)
                for (unsigned n = 0; n < sizeof(counts) / sizeof(counts[0]); n++)
                    verify((Operation)op, width, UINT32_C(0x89ABCDEF), counts[n], initial_flags[flags], false);
    }
    check_memory_words();
    printf("test_shifts: %" PRIu64 " checks, %" PRIu64 " failures\n", checks, failures);
    return failures ? 1 : 0;
}
