#ifndef GENRECOMP_M68K_H
#define GENRECOMP_M68K_H

/*
 * Motorola 68000 CPU register state for recompiled code.
 *
 * This struct is what your recompiled functions read/write directly.
 * It is NOT connected to Genesis Plus GX's M68K emulation — the
 * recompiled native code IS the CPU. This struct just holds the
 * register state that the original 68000 code would have used.
 */

#include <stdint.h>
#include <stdbool.h>

/* Metadata of the instruction being executed, for address-error frames (see
 * address_error.h). It lives in the context so every save/restore of g_m68k
 * (interrupt delivery) preserves it and recomp_m68k_reset clears it. */
typedef struct M68kInsnMeta
{
    uint32_t stacked_pc; /* Raw logical PC the frame will hold for the NEXT access. */
    uint16_t opcode;     /* Faulting instruction's first word. */
} M68kInsnMeta;

typedef struct M68kContext
{
    /* Data registers D0-D7 */
    uint32_t d[8];

    /* Address registers A0-A7 (A7 aliases current stack pointer) */
    uint32_t a[8];

    /* Saved stack banks. A7 is canonical for the active bank; its saved
     * field may be stale until an S transition saves the current A7. */
    uint32_t usp; /* User Stack Pointer */
    uint32_t ssp; /* Supervisor Stack Pointer */

    /* Program counter (for debugging/exceptions — recompiled code uses native flow) */
    uint32_t pc;

    /* Condition Code Register flags (individual bools for fast branching) */
    bool flag_C; /* Carry */
    bool flag_V; /* Overflow */
    bool flag_Z; /* Zero */
    bool flag_N; /* Negative */
    bool flag_X; /* Extend (like carry, but sticky) */

    /* Control state (trace bit storage, not trace-exception delivery) */
    bool flag_T;      /* 68000 trace bit, SR bit 15 */
    bool flag_S;      /* Supervisor mode */
    uint8_t int_mask; /* Interrupt priority mask (3 bits, 0-7) */

    /* Cycle tracking for M68K/Z80/VDP synchronization */
    int64_t cycles;
    int64_t target_cycles;

    M68kInsnMeta insn;
    bool insn_live;                  /* Opt-in interval: deliver guest events at its boundary. */
    bool insn_defer;                 /* Default generated instruction: defer guest delivery until completion. */
    bool irq_deferred;               /* Boundary callback may request, but not immediately take, IRQs. */
    void (*deliver_boundary)(void);  /* Non-NULL when a deferred VBlank/IRQ needs instruction-end delivery. */
    void (*deliver_on_unmask)(void); /* Non-NULL when a masked IRQ is held pending until SR lowers int_mask. */
} M68kContext;

extern M68kContext g_m68k;

/* ================================================================
 * CCR / SR access helpers
 * ================================================================ */

/* CCR = lower 5 bits of SR: X N Z V C */
static inline uint8_t m68k_get_ccr(void)
{
    uint8_t ccr = 0;
    if (g_m68k.flag_C)
        ccr |= 0x01;
    if (g_m68k.flag_V)
        ccr |= 0x02;
    if (g_m68k.flag_Z)
        ccr |= 0x04;
    if (g_m68k.flag_N)
        ccr |= 0x08;
    if (g_m68k.flag_X)
        ccr |= 0x10;
    return ccr;
}

static inline void m68k_set_ccr(uint8_t ccr)
{
    g_m68k.flag_C = (ccr & 0x01) != 0;
    g_m68k.flag_V = (ccr & 0x02) != 0;
    g_m68k.flag_Z = (ccr & 0x04) != 0;
    g_m68k.flag_N = (ccr & 0x08) != 0;
    g_m68k.flag_X = (ccr & 0x10) != 0;
}

/* 68000 SR implements only T/S/I2-I0/XNZVC (mask 0xA71F).
 * Reserved bits read as zero; CCR writes never change control state. */
static inline uint16_t m68k_get_sr(void)
{
    uint16_t sr = (uint16_t)m68k_get_ccr();
    if (g_m68k.flag_T)
        sr |= 0x8000;
    if (g_m68k.flag_S)
        sr |= 0x2000;
    sr |= (uint16_t)(g_m68k.int_mask & 0x07) << 8;
    return sr;
}

static inline void m68k_set_supervisor(bool supervisor)
{
    if (g_m68k.flag_S == supervisor)
        return;
    if (g_m68k.flag_S)
    {
        g_m68k.ssp = g_m68k.a[7];
        g_m68k.a[7] = g_m68k.usp;
    }
    else
    {
        g_m68k.usp = g_m68k.a[7];
        g_m68k.a[7] = g_m68k.ssp;
    }
    g_m68k.flag_S = supervisor;
}

/* Internal state setter: generated privileged instructions must check S first. */
static inline void m68k_set_sr(uint16_t sr)
{
    m68k_set_supervisor((sr & 0x2000) != 0);
    m68k_set_ccr((uint8_t)sr);
    g_m68k.flag_T = (sr & 0x8000) != 0;
    uint8_t new_mask = (uint8_t)((sr >> 8) & 0x07);
    if (new_mask < g_m68k.int_mask && g_m68k.deliver_on_unmask)
        g_m68k.deliver_boundary = g_m68k.deliver_on_unmask;
    g_m68k.int_mask = new_mask;
}

/* ================================================================
 * Flag update helpers (N and Z for each operand size)
 * ================================================================ */

static inline void m68k_update_nz8(uint8_t val)
{
    g_m68k.flag_N = (val & 0x80) != 0;
    g_m68k.flag_Z = (val == 0);
}

static inline void m68k_update_nz16(uint16_t val)
{
    g_m68k.flag_N = (val & 0x8000) != 0;
    g_m68k.flag_Z = (val == 0);
}

static inline void m68k_update_nz32(uint32_t val)
{
    g_m68k.flag_N = (val & 0x80000000u) != 0;
    g_m68k.flag_Z = (val == 0);
}

/* ================================================================
 * Arithmetic macros
 *
 * These update flags exactly as the real M68K does.
 * dst/src are evaluated once via do{} wrapper.
 * Result is stored back into dst.
 * ================================================================ */

/* --- ADD (8/16/32) --- */
#define M68K_ADD8(dst, src)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _s = (uint8_t)(src);                                                                                   \
        uint8_t _d = (uint8_t)(dst);                                                                                   \
        uint16_t _r = (uint16_t)_d + (uint16_t)_s;                                                                     \
        uint8_t _res = (uint8_t)_r;                                                                                    \
        g_m68k.flag_C = g_m68k.flag_X = (_r > 0xFF);                                                                   \
        g_m68k.flag_V = ((_d ^ _res) & (_s ^ _res) & 0x80) != 0;                                                       \
        m68k_update_nz8(_res);                                                                                         \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_res);                                                                    \
    } while (0)

#define M68K_ADD16(dst, src)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        uint16_t _s = (uint16_t)(src);                                                                                 \
        uint16_t _d = (uint16_t)(dst);                                                                                 \
        uint32_t _r = (uint32_t)_d + (uint32_t)_s;                                                                     \
        uint16_t _res = (uint16_t)_r;                                                                                  \
        g_m68k.flag_C = g_m68k.flag_X = (_r > 0xFFFF);                                                                 \
        g_m68k.flag_V = ((_d ^ _res) & (_s ^ _res) & 0x8000) != 0;                                                     \
        m68k_update_nz16(_res);                                                                                        \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_res);                                                                 \
    } while (0)

#define M68K_ADD32(dst, src)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _s = (uint32_t)(src);                                                                                 \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        uint64_t _r = (uint64_t)_d + (uint64_t)_s;                                                                     \
        uint32_t _res = (uint32_t)_r;                                                                                  \
        g_m68k.flag_C = g_m68k.flag_X = (_r > 0xFFFFFFFFu);                                                            \
        g_m68k.flag_V = ((_d ^ _res) & (_s ^ _res) & 0x80000000u) != 0;                                                \
        m68k_update_nz32(_res);                                                                                        \
        (dst) = _res;                                                                                                  \
    } while (0)

/* --- ADDX (add with extend) --- */
#define M68K_ADDX8(dst, src)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _s = (uint8_t)(src);                                                                                   \
        uint8_t _d = (uint8_t)(dst);                                                                                   \
        uint16_t _r = (uint16_t)_d + (uint16_t)_s + (g_m68k.flag_X ? 1u : 0u);                                         \
        uint8_t _res = (uint8_t)_r;                                                                                    \
        g_m68k.flag_C = g_m68k.flag_X = (_r > 0xFF);                                                                   \
        g_m68k.flag_V = ((_d ^ _res) & (_s ^ _res) & 0x80) != 0;                                                       \
        g_m68k.flag_N = (_res & 0x80) != 0;                                                                            \
        if (_res != 0)                                                                                                 \
            g_m68k.flag_Z = false;                                                                                     \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_res);                                                                    \
    } while (0)

#define M68K_ADDX16(dst, src)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        uint16_t _s = (uint16_t)(src);                                                                                 \
        uint16_t _d = (uint16_t)(dst);                                                                                 \
        uint32_t _r = (uint32_t)_d + (uint32_t)_s + (g_m68k.flag_X ? 1u : 0u);                                         \
        uint16_t _res = (uint16_t)_r;                                                                                  \
        g_m68k.flag_C = g_m68k.flag_X = (_r > 0xFFFF);                                                                 \
        g_m68k.flag_V = ((_d ^ _res) & (_s ^ _res) & 0x8000) != 0;                                                     \
        g_m68k.flag_N = (_res & 0x8000) != 0;                                                                          \
        if (_res != 0)                                                                                                 \
            g_m68k.flag_Z = false;                                                                                     \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_res);                                                                 \
    } while (0)

#define M68K_ADDX32(dst, src)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _s = (uint32_t)(src);                                                                                 \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        uint64_t _r = (uint64_t)_d + (uint64_t)_s + (g_m68k.flag_X ? 1u : 0u);                                         \
        uint32_t _res = (uint32_t)_r;                                                                                  \
        g_m68k.flag_C = g_m68k.flag_X = (_r > 0xFFFFFFFFu);                                                            \
        g_m68k.flag_V = ((_d ^ _res) & (_s ^ _res) & 0x80000000u) != 0;                                                \
        g_m68k.flag_N = (_res & 0x80000000u) != 0;                                                                     \
        if (_res != 0)                                                                                                 \
            g_m68k.flag_Z = false;                                                                                     \
        (dst) = _res;                                                                                                  \
    } while (0)

/* --- SUB (8/16/32) --- */
#define M68K_SUB8(dst, src)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _s = (uint8_t)(src);                                                                                   \
        uint8_t _d = (uint8_t)(dst);                                                                                   \
        uint16_t _r = (uint16_t)_d - (uint16_t)_s;                                                                     \
        uint8_t _res = (uint8_t)_r;                                                                                    \
        g_m68k.flag_C = g_m68k.flag_X = (_d < _s);                                                                     \
        g_m68k.flag_V = ((_d ^ _s) & (_d ^ _res) & 0x80) != 0;                                                         \
        m68k_update_nz8(_res);                                                                                         \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_res);                                                                    \
    } while (0)

#define M68K_SUB16(dst, src)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        uint16_t _s = (uint16_t)(src);                                                                                 \
        uint16_t _d = (uint16_t)(dst);                                                                                 \
        uint32_t _r = (uint32_t)_d - (uint32_t)_s;                                                                     \
        uint16_t _res = (uint16_t)_r;                                                                                  \
        g_m68k.flag_C = g_m68k.flag_X = (_d < _s);                                                                     \
        g_m68k.flag_V = ((_d ^ _s) & (_d ^ _res) & 0x8000) != 0;                                                       \
        m68k_update_nz16(_res);                                                                                        \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_res);                                                                 \
    } while (0)

#define M68K_SUB32(dst, src)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _s = (uint32_t)(src);                                                                                 \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        uint64_t _r = (uint64_t)_d - (uint64_t)_s;                                                                     \
        uint32_t _res = (uint32_t)_r;                                                                                  \
        g_m68k.flag_C = g_m68k.flag_X = (_d < _s);                                                                     \
        g_m68k.flag_V = ((_d ^ _s) & (_d ^ _res) & 0x80000000u) != 0;                                                  \
        m68k_update_nz32(_res);                                                                                        \
        (dst) = _res;                                                                                                  \
    } while (0)

/* --- SUBX (subtract with extend) --- */
#define M68K_SUBX8(dst, src)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _s = (uint8_t)(src);                                                                                   \
        uint8_t _d = (uint8_t)(dst);                                                                                   \
        uint16_t _x = (g_m68k.flag_X ? 1u : 0u);                                                                       \
        uint16_t _r = (uint16_t)_d - (uint16_t)_s - _x;                                                                \
        uint8_t _res = (uint8_t)_r;                                                                                    \
        g_m68k.flag_C = g_m68k.flag_X = ((uint16_t)_s + _x > (uint16_t)_d);                                            \
        g_m68k.flag_V = ((_d ^ _s) & (_d ^ _res) & 0x80) != 0;                                                         \
        g_m68k.flag_N = (_res & 0x80) != 0;                                                                            \
        if (_res != 0)                                                                                                 \
            g_m68k.flag_Z = false;                                                                                     \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_res);                                                                    \
    } while (0)

#define M68K_SUBX16(dst, src)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        uint16_t _s = (uint16_t)(src);                                                                                 \
        uint16_t _d = (uint16_t)(dst);                                                                                 \
        uint32_t _x = (g_m68k.flag_X ? 1u : 0u);                                                                       \
        uint32_t _r = (uint32_t)_d - (uint32_t)_s - _x;                                                                \
        uint16_t _res = (uint16_t)_r;                                                                                  \
        g_m68k.flag_C = g_m68k.flag_X = ((uint32_t)_s + _x > (uint32_t)_d);                                            \
        g_m68k.flag_V = ((_d ^ _s) & (_d ^ _res) & 0x8000) != 0;                                                       \
        g_m68k.flag_N = (_res & 0x8000) != 0;                                                                          \
        if (_res != 0)                                                                                                 \
            g_m68k.flag_Z = false;                                                                                     \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_res);                                                                 \
    } while (0)

#define M68K_SUBX32(dst, src)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _s = (uint32_t)(src);                                                                                 \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        uint64_t _x = (g_m68k.flag_X ? 1u : 0u);                                                                       \
        uint64_t _r = (uint64_t)_d - (uint64_t)_s - _x;                                                                \
        uint32_t _res = (uint32_t)_r;                                                                                  \
        g_m68k.flag_C = g_m68k.flag_X = ((uint64_t)_s + _x > (uint64_t)_d);                                            \
        g_m68k.flag_V = ((_d ^ _s) & (_d ^ _res) & 0x80000000u) != 0;                                                  \
        g_m68k.flag_N = (_res & 0x80000000u) != 0;                                                                     \
        if (_res != 0)                                                                                                 \
            g_m68k.flag_Z = false;                                                                                     \
        (dst) = _res;                                                                                                  \
    } while (0)

/* --- CMP (8/16/32) — like SUB but doesn't store result or update X --- */
#define M68K_CMP8(dst, src)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _s = (uint8_t)(src);                                                                                   \
        uint8_t _d = (uint8_t)(dst);                                                                                   \
        uint8_t _res = _d - _s;                                                                                        \
        g_m68k.flag_C = (_d < _s);                                                                                     \
        g_m68k.flag_V = ((_d ^ _s) & (_d ^ _res) & 0x80) != 0;                                                         \
        m68k_update_nz8(_res);                                                                                         \
    } while (0)

#define M68K_CMP16(dst, src)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        uint16_t _s = (uint16_t)(src);                                                                                 \
        uint16_t _d = (uint16_t)(dst);                                                                                 \
        uint16_t _res = _d - _s;                                                                                       \
        g_m68k.flag_C = (_d < _s);                                                                                     \
        g_m68k.flag_V = ((_d ^ _s) & (_d ^ _res) & 0x8000) != 0;                                                       \
        m68k_update_nz16(_res);                                                                                        \
    } while (0)

#define M68K_CMP32(dst, src)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _s = (uint32_t)(src);                                                                                 \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        uint32_t _res = _d - _s;                                                                                       \
        g_m68k.flag_C = (_d < _s);                                                                                     \
        g_m68k.flag_V = ((_d ^ _s) & (_d ^ _res) & 0x80000000u) != 0;                                                  \
        m68k_update_nz32(_res);                                                                                        \
    } while (0)

/* --- NEG (8/16/32) — negate: 0 - dst --- */
#define M68K_NEG8(dst)                                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _d = (uint8_t)(dst);                                                                                   \
        uint8_t _res = (uint8_t)(0 - _d);                                                                              \
        g_m68k.flag_C = g_m68k.flag_X = (_d != 0);                                                                     \
        g_m68k.flag_V = (_d == 0x80);                                                                                  \
        m68k_update_nz8(_res);                                                                                         \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_res);                                                                    \
    } while (0)

#define M68K_NEG16(dst)                                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        uint16_t _d = (uint16_t)(dst);                                                                                 \
        uint16_t _res = (uint16_t)(0 - _d);                                                                            \
        g_m68k.flag_C = g_m68k.flag_X = (_d != 0);                                                                     \
        g_m68k.flag_V = (_d == 0x8000);                                                                                \
        m68k_update_nz16(_res);                                                                                        \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_res);                                                                 \
    } while (0)

#define M68K_NEG32(dst)                                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        uint32_t _res = (uint32_t)(0 - _d);                                                                            \
        g_m68k.flag_C = g_m68k.flag_X = (_d != 0);                                                                     \
        g_m68k.flag_V = (_d == 0x80000000u);                                                                           \
        m68k_update_nz32(_res);                                                                                        \
        (dst) = _res;                                                                                                  \
    } while (0)

/* --- NEGX (negate with extend) --- */
#define M68K_NEGX8(dst)                                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _d = (uint8_t)(dst);                                                                                   \
        uint8_t _x = (g_m68k.flag_X ? 1u : 0u);                                                                        \
        uint8_t _res = (uint8_t)(0 - _d - _x);                                                                         \
        g_m68k.flag_C = g_m68k.flag_X = (_d != 0 || _x != 0);                                                          \
        g_m68k.flag_V = (_res & 0x80) && (_d & 0x80);                                                                  \
        g_m68k.flag_N = (_res & 0x80) != 0;                                                                            \
        if (_res != 0)                                                                                                 \
            g_m68k.flag_Z = false;                                                                                     \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_res);                                                                    \
    } while (0)

#define M68K_NEGX16(dst)                                                                                               \
    do                                                                                                                 \
    {                                                                                                                  \
        uint16_t _d = (uint16_t)(dst);                                                                                 \
        uint16_t _x = (g_m68k.flag_X ? 1u : 0u);                                                                       \
        uint16_t _res = (uint16_t)(0 - _d - _x);                                                                       \
        g_m68k.flag_C = g_m68k.flag_X = (_d != 0 || _x != 0);                                                          \
        g_m68k.flag_V = (_res & 0x8000) && (_d & 0x8000);                                                              \
        g_m68k.flag_N = (_res & 0x8000) != 0;                                                                          \
        if (_res != 0)                                                                                                 \
            g_m68k.flag_Z = false;                                                                                     \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_res);                                                                 \
    } while (0)

#define M68K_NEGX32(dst)                                                                                               \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        uint32_t _x = (g_m68k.flag_X ? 1u : 0u);                                                                       \
        uint32_t _res = (uint32_t)(0 - _d - _x);                                                                       \
        g_m68k.flag_C = g_m68k.flag_X = (_d != 0 || _x != 0);                                                          \
        g_m68k.flag_V = (_res & 0x80000000u) && (_d & 0x80000000u);                                                    \
        g_m68k.flag_N = (_res & 0x80000000u) != 0;                                                                     \
        if (_res != 0)                                                                                                 \
            g_m68k.flag_Z = false;                                                                                     \
        (dst) = _res;                                                                                                  \
    } while (0)

/* --- MULU / MULS (16x16 -> 32) --- */
#define M68K_MULU(dst, src)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        uint16_t _s = (uint16_t)(src);                                                                                 \
        uint16_t _d = (uint16_t)(dst);                                                                                 \
        uint32_t _res = (uint32_t)_d * (uint32_t)_s;                                                                   \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32(_res);                                                                                        \
        (dst) = _res;                                                                                                  \
    } while (0)

#define M68K_MULS(dst, src)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        int16_t _s = (int16_t)(src);                                                                                   \
        int16_t _d = (int16_t)(dst);                                                                                   \
        int32_t _res = (int32_t)_d * (int32_t)_s;                                                                      \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32((uint32_t)_res);                                                                              \
        (dst) = (uint32_t)_res;                                                                                        \
    } while (0)

/* --- DIVU / DIVS (32 / 16 -> 16q:16r) --- */
/* Result: low 16 = quotient, high 16 = remainder */
#define M68K_DIVU(dst, src)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        uint16_t _s = (uint16_t)(src);                                                                                 \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        if (_s == 0)                                                                                                   \
        {                                                                                                              \
            /* Division by zero — would trigger exception in real hardware */                                          \
            g_m68k.flag_C = false;                                                                                     \
            break;                                                                                                     \
        }                                                                                                              \
        uint32_t _q = _d / (uint32_t)_s;                                                                               \
        uint32_t _rem = _d % (uint32_t)_s;                                                                             \
        if (_q > 0xFFFF)                                                                                               \
        {                                                                                                              \
            /* Overflow */                                                                                             \
            g_m68k.flag_V = true;                                                                                      \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            g_m68k.flag_V = false;                                                                                     \
            g_m68k.flag_C = false;                                                                                     \
            uint32_t _res = (_rem << 16) | (_q & 0xFFFF);                                                              \
            m68k_update_nz16((uint16_t)_q);                                                                            \
            (dst) = _res;                                                                                              \
        }                                                                                                              \
    } while (0)

#define M68K_DIVS(dst, src)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        int16_t _s = (int16_t)(src);                                                                                   \
        int32_t _d = (int32_t)(uint32_t)(dst);                                                                         \
        if (_s == 0)                                                                                                   \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
            break;                                                                                                     \
        }                                                                                                              \
        /* Widen before division: INT32_MIN / -1 is valid guest overflow, not C UB. */                                 \
        int64_t _q = (int64_t)_d / (int64_t)_s;                                                                        \
        int64_t _rem = (int64_t)_d % (int64_t)_s;                                                                      \
        if (_q > 32767 || _q < -32768)                                                                                 \
        {                                                                                                              \
            g_m68k.flag_V = true;                                                                                      \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            g_m68k.flag_V = false;                                                                                     \
            g_m68k.flag_C = false;                                                                                     \
            uint32_t _res = ((uint32_t)(uint16_t)_rem << 16) | (uint16_t)_q;                                           \
            m68k_update_nz16((uint16_t)_q);                                                                            \
            (dst) = _res;                                                                                              \
        }                                                                                                              \
    } while (0)

/* --- ABCD / SBCD / NBCD (packed BCD, byte only) ---
 * Decimal add/subtract with extend: binary result, then decimal-adjust
 * the low digit and the byte. X = C = decimal carry/borrow. Z is only
 * cleared (a multi-byte BCD chain stays Z only if every byte was 0). N is
 * undefined on the 68000; set from bit 7 like other byte ops. V likewise. */
#define M68K_ABCD(dst, src)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        unsigned _s = (uint8_t)(src), _d = (uint8_t)(dst), _x = g_m68k.flag_X ? 1u : 0u;                               \
        unsigned _r = _d + _s + _x;                                                                                    \
        if (((_d & 0xF) + (_s & 0xF) + _x) > 9)                                                                        \
            _r += 6;                                                                                                   \
        bool _c = (_r & 0x3F0u) > 0x90u;                                                                               \
        if (_c)                                                                                                        \
            _r += 0x60;                                                                                                \
        g_m68k.flag_C = g_m68k.flag_X = _c;                                                                            \
        g_m68k.flag_V = false;                                                                                         \
        g_m68k.flag_N = (_r & 0x80) != 0;                                                                              \
        if (_r & 0xFF)                                                                                                 \
            g_m68k.flag_Z = false;                                                                                     \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_r);                                                                      \
    } while (0)

#define M68K_SBCD(dst, src)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        int _s = (uint8_t)(src), _d = (uint8_t)(dst), _x = g_m68k.flag_X ? 1 : 0;                                      \
        int _r = _d - _s - _x;                                                                                         \
        bool _hi = _r < 0;                                                                                             \
        if (((_d & 0xF) - (_s & 0xF) - _x) < 0)                                                                        \
            _r -= 6;                                                                                                   \
        bool _c = _hi || (_r < 0);                                                                                     \
        if (_hi)                                                                                                       \
            _r -= 0x60;                                                                                                \
        g_m68k.flag_C = g_m68k.flag_X = _c;                                                                            \
        g_m68k.flag_V = false;                                                                                         \
        g_m68k.flag_N = (_r & 0x80) != 0;                                                                              \
        if (_r & 0xFF)                                                                                                 \
            g_m68k.flag_Z = false;                                                                                     \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_r);                                                                      \
    } while (0)

/* NBCD: 0 - dst - X, decimal */
#define M68K_NBCD(dst)                                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _z = 0;                                                                                                \
        M68K_SBCD(_z, (dst));                                                                                          \
        (dst) = ((dst) & ~0xFFu) | _z;                                                                                 \
    } while (0)

/* ================================================================
 * Condition code macros (all 16 M68K conditions)
 * ================================================================ */

#define M68K_CC_T (1)                                                   /* True (always) */
#define M68K_CC_F (0)                                                   /* False (never) */
#define M68K_CC_HI (!g_m68k.flag_C && !g_m68k.flag_Z)                   /* High (unsigned >) */
#define M68K_CC_LS (g_m68k.flag_C || g_m68k.flag_Z)                     /* Low or Same */
#define M68K_CC_CC (!g_m68k.flag_C)                                     /* Carry Clear */
#define M68K_CC_CS (g_m68k.flag_C)                                      /* Carry Set */
#define M68K_CC_NE (!g_m68k.flag_Z)                                     /* Not Equal */
#define M68K_CC_EQ (g_m68k.flag_Z)                                      /* Equal */
#define M68K_CC_VC (!g_m68k.flag_V)                                     /* Overflow Clear */
#define M68K_CC_VS (g_m68k.flag_V)                                      /* Overflow Set */
#define M68K_CC_PL (!g_m68k.flag_N)                                     /* Plus */
#define M68K_CC_MI (g_m68k.flag_N)                                      /* Minus */
#define M68K_CC_GE (g_m68k.flag_N == g_m68k.flag_V)                     /* Greater or Equal (signed) */
#define M68K_CC_LT (g_m68k.flag_N != g_m68k.flag_V)                     /* Less Than (signed) */
#define M68K_CC_GT (!g_m68k.flag_Z && (g_m68k.flag_N == g_m68k.flag_V)) /* Greater Than (signed) */
#define M68K_CC_LE (g_m68k.flag_Z || (g_m68k.flag_N != g_m68k.flag_V))  /* Less or Equal (signed) */

/* ================================================================
 * Logical operation macros (AND, OR, EOR, NOT)
 * ================================================================ */

#define M68K_AND8(dst, src)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _res = (uint8_t)(dst) & (uint8_t)(src);                                                                \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz8(_res);                                                                                         \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_res);                                                                    \
    } while (0)

#define M68K_AND16(dst, src)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        uint16_t _res = (uint16_t)(dst) & (uint16_t)(src);                                                             \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz16(_res);                                                                                        \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_res);                                                                 \
    } while (0)

#define M68K_AND32(dst, src)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _res = (uint32_t)(dst) & (uint32_t)(src);                                                             \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32(_res);                                                                                        \
        (dst) = _res;                                                                                                  \
    } while (0)

#define M68K_OR8(dst, src)                                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _res = (uint8_t)(dst) | (uint8_t)(src);                                                                \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz8(_res);                                                                                         \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_res);                                                                    \
    } while (0)

#define M68K_OR16(dst, src)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        uint16_t _res = (uint16_t)(dst) | (uint16_t)(src);                                                             \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz16(_res);                                                                                        \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_res);                                                                 \
    } while (0)

#define M68K_OR32(dst, src)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _res = (uint32_t)(dst) | (uint32_t)(src);                                                             \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32(_res);                                                                                        \
        (dst) = _res;                                                                                                  \
    } while (0)

#define M68K_EOR8(dst, src)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _res = (uint8_t)(dst) ^ (uint8_t)(src);                                                                \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz8(_res);                                                                                         \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_res);                                                                    \
    } while (0)

#define M68K_EOR16(dst, src)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        uint16_t _res = (uint16_t)(dst) ^ (uint16_t)(src);                                                             \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz16(_res);                                                                                        \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_res);                                                                 \
    } while (0)

#define M68K_EOR32(dst, src)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _res = (uint32_t)(dst) ^ (uint32_t)(src);                                                             \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32(_res);                                                                                        \
        (dst) = _res;                                                                                                  \
    } while (0)

#define M68K_NOT8(dst)                                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _res = ~(uint8_t)(dst);                                                                                \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz8(_res);                                                                                         \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_res);                                                                    \
    } while (0)

#define M68K_NOT16(dst)                                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        uint16_t _res = ~(uint16_t)(dst);                                                                              \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz16(_res);                                                                                        \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_res);                                                                 \
    } while (0)

#define M68K_NOT32(dst)                                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _res = ~(uint32_t)(dst);                                                                              \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32(_res);                                                                                        \
        (dst) = _res;                                                                                                  \
    } while (0)

/* --- BTST / BSET / BCLR / BCHG --- */
#define M68K_BTST32(val, bit)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        g_m68k.flag_Z = !((uint32_t)(val) & (1u << ((bit) & 31)));                                                     \
    } while (0)

#define M68K_BTST8(val, bit)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        g_m68k.flag_Z = !((uint8_t)(val) & (1u << ((bit) & 7)));                                                       \
    } while (0)

#define M68K_BSET32(dst, bit)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _b = 1u << ((bit) & 31);                                                                              \
        g_m68k.flag_Z = !((uint32_t)(dst) & _b);                                                                       \
        (dst) |= _b;                                                                                                   \
    } while (0)

#define M68K_BCLR32(dst, bit)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _b = 1u << ((bit) & 31);                                                                              \
        g_m68k.flag_Z = !((uint32_t)(dst) & _b);                                                                       \
        (dst) &= ~_b;                                                                                                  \
    } while (0)

#define M68K_BCHG32(dst, bit)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _b = 1u << ((bit) & 31);                                                                              \
        g_m68k.flag_Z = !((uint32_t)(dst) & _b);                                                                       \
        (dst) ^= _b;                                                                                                   \
    } while (0)

/* --- TST (test: update N,Z; clear C,V) --- */
#define M68K_TST8(val)                                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz8((uint8_t)(val));                                                                               \
    } while (0)

#define M68K_TST16(val)                                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz16((uint16_t)(val));                                                                             \
    } while (0)

#define M68K_TST32(val)                                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32((uint32_t)(val));                                                                             \
    } while (0)

/* ================================================================
 * Shift and rotate macros
 *
 * count is masked to 0-63 per M68K spec (shift count from register).
 * For immediate shifts, count is 1-8.
 * ================================================================ */

/* --- LSL (Logical Shift Left) --- */
#define M68K_LSL8(dst, count)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63);                                                                        \
        uint8_t _d = (uint8_t)(dst);                                                                                   \
        if (_cnt == 0)                                                                                                 \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        else if (_cnt <= 8)                                                                                            \
        {                                                                                                              \
            g_m68k.flag_C = g_m68k.flag_X = ((_d >> (8 - _cnt)) & 1) != 0;                                             \
            _d <<= _cnt;                                                                                               \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = g_m68k.flag_X = false;                                                                     \
            _d = 0;                                                                                                    \
        }                                                                                                              \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz8(_d);                                                                                           \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_d);                                                                      \
    } while (0)

#define M68K_LSL16(dst, count)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63);                                                                        \
        uint16_t _d = (uint16_t)(dst);                                                                                 \
        if (_cnt == 0)                                                                                                 \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        else if (_cnt <= 16)                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = g_m68k.flag_X = ((_d >> (16 - _cnt)) & 1) != 0;                                            \
            _d = (uint16_t)((uint32_t)_d << _cnt);                                                                     \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = g_m68k.flag_X = false;                                                                     \
            _d = 0;                                                                                                    \
        }                                                                                                              \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz16(_d);                                                                                          \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_d);                                                                   \
    } while (0)

#define M68K_LSL32(dst, count)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63);                                                                        \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        if (_cnt == 0)                                                                                                 \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        else if (_cnt <= 32)                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = g_m68k.flag_X = ((_d >> (32 - _cnt)) & 1) != 0;                                            \
            _d = (_cnt == 32) ? 0 : (_d << _cnt);                                                                      \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = g_m68k.flag_X = false;                                                                     \
            _d = 0;                                                                                                    \
        }                                                                                                              \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32(_d);                                                                                          \
        (dst) = _d;                                                                                                    \
    } while (0)

/* --- ASL (Arithmetic Shift Left) ---
 * V is set if the sign changes at any point during the shift. Iterate on
 * unsigned values so counts up to 63 never invoke an oversized C shift.
 * A zero count clears C/V, updates N/Z and leaves X unchanged. */
static inline uint32_t m68k_asl(uint32_t value, unsigned count, unsigned width)
{
    const uint32_t mask = width == 32 ? UINT32_MAX : ((UINT32_C(1) << width) - 1);
    const uint32_t sign = UINT32_C(1) << (width - 1);
    uint32_t result = value & mask;
    count &= 63;
    g_m68k.flag_C = false;
    g_m68k.flag_V = false;
    for (unsigned i = 0; i < count; ++i)
    {
        bool old_sign = (result & sign) != 0;
        result = (result << 1) & mask;
        g_m68k.flag_C = old_sign;
        g_m68k.flag_V |= old_sign != ((result & sign) != 0);
    }
    if (count)
        g_m68k.flag_X = g_m68k.flag_C;
    g_m68k.flag_N = (result & sign) != 0;
    g_m68k.flag_Z = result == 0;
    return result;
}

#define M68K_ASL8(dst, count)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _result = m68k_asl((uint8_t)(dst), (count), 8);                                                       \
        (dst) = ((dst) & ~0xFFu) | _result;                                                                            \
    } while (0)

#define M68K_ASL16(dst, count)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _result = m68k_asl((uint16_t)(dst), (count), 16);                                                     \
        (dst) = ((dst) & ~0xFFFFu) | _result;                                                                          \
    } while (0)

#define M68K_ASL32(dst, count)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _result = m68k_asl((uint32_t)(dst), (count), 32);                                                     \
        (dst) = _result;                                                                                               \
    } while (0)

/* --- LSR (Logical Shift Right) --- */
#define M68K_LSR8(dst, count)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63);                                                                        \
        uint8_t _d = (uint8_t)(dst);                                                                                   \
        if (_cnt == 0)                                                                                                 \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        else if (_cnt <= 8)                                                                                            \
        {                                                                                                              \
            g_m68k.flag_C = g_m68k.flag_X = ((_d >> (_cnt - 1)) & 1) != 0;                                             \
            _d >>= _cnt;                                                                                               \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = g_m68k.flag_X = false;                                                                     \
            _d = 0;                                                                                                    \
        }                                                                                                              \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz8(_d);                                                                                           \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_d);                                                                      \
    } while (0)

#define M68K_LSR16(dst, count)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63);                                                                        \
        uint16_t _d = (uint16_t)(dst);                                                                                 \
        if (_cnt == 0)                                                                                                 \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        else if (_cnt <= 16)                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = g_m68k.flag_X = ((_d >> (_cnt - 1)) & 1) != 0;                                             \
            _d >>= _cnt;                                                                                               \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = g_m68k.flag_X = false;                                                                     \
            _d = 0;                                                                                                    \
        }                                                                                                              \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz16(_d);                                                                                          \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_d);                                                                   \
    } while (0)

#define M68K_LSR32(dst, count)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63);                                                                        \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        if (_cnt == 0)                                                                                                 \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        else if (_cnt <= 32)                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = g_m68k.flag_X = ((_d >> (_cnt - 1)) & 1) != 0;                                             \
            _d = (_cnt == 32) ? 0 : (_d >> _cnt);                                                                      \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = g_m68k.flag_X = false;                                                                     \
            _d = 0;                                                                                                    \
        }                                                                                                              \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32(_d);                                                                                          \
        (dst) = _d;                                                                                                    \
    } while (0)

/* --- ASR (Arithmetic Shift Right, unsigned shifts with explicit sign fill) --- */
#define M68K_ASR8(dst, count)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63);                                                                        \
        uint8_t _d = (uint8_t)(dst);                                                                                   \
        if (_cnt == 0)                                                                                                 \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            uint8_t _sc = (_cnt > 8) ? 8 : _cnt;                                                                       \
            bool _negative = (_d & 0x80u) != 0;                                                                        \
            g_m68k.flag_C = g_m68k.flag_X = ((_d >> (_sc - 1)) & 1) != 0;                                              \
            _d = (uint8_t)(((uint32_t)_d >> _sc) | (_negative ? (UINT32_C(0xFF) << (8 - _sc)) : 0));                   \
        }                                                                                                              \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz8((uint8_t)_d);                                                                                  \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)((uint8_t)_d);                                                             \
    } while (0)

#define M68K_ASR16(dst, count)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63);                                                                        \
        uint16_t _d = (uint16_t)(dst);                                                                                 \
        if (_cnt == 0)                                                                                                 \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            uint8_t _sc = (_cnt > 16) ? 16 : _cnt;                                                                     \
            bool _negative = (_d & 0x8000u) != 0;                                                                      \
            g_m68k.flag_C = g_m68k.flag_X = ((_d >> (_sc - 1)) & 1) != 0;                                              \
            _d = (uint16_t)(((uint32_t)_d >> _sc) | (_negative ? (UINT32_C(0xFFFF) << (16 - _sc)) : 0));               \
        }                                                                                                              \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz16((uint16_t)_d);                                                                                \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)((uint16_t)_d);                                                         \
    } while (0)

#define M68K_ASR32(dst, count)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63);                                                                        \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        if (_cnt == 0)                                                                                                 \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            uint8_t _sc = (_cnt > 32) ? 32 : _cnt;                                                                     \
            bool _negative = (_d & UINT32_C(0x80000000)) != 0;                                                         \
            g_m68k.flag_C = g_m68k.flag_X = ((_d >> (_sc - 1)) & 1) != 0;                                              \
            _d = (_sc == 32) ? (_negative ? UINT32_MAX : 0)                                                            \
                             : ((_d >> _sc) | (_negative ? (UINT32_MAX << (32 - _sc)) : 0));                           \
        }                                                                                                              \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32((uint32_t)_d);                                                                                \
        (dst) = (uint32_t)_d;                                                                                          \
    } while (0)

/* --- ROL (Rotate Left) --- */
#define M68K_ROL8(dst, count)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63) % 8;                                                                    \
        uint8_t _d = (uint8_t)(dst);                                                                                   \
        if ((count) & 63)                                                                                              \
        {                                                                                                              \
            if (_cnt)                                                                                                  \
                _d = ((uint32_t)_d << _cnt) | ((uint32_t)_d >> (8 - _cnt));                                            \
            g_m68k.flag_C = (_d & 1) != 0;                                                                             \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz8(_d);                                                                                           \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_d);                                                                      \
    } while (0)

#define M68K_ROL16(dst, count)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63) % 16;                                                                   \
        uint16_t _d = (uint16_t)(dst);                                                                                 \
        if ((count) & 63)                                                                                              \
        {                                                                                                              \
            if (_cnt)                                                                                                  \
                _d = ((uint32_t)_d << _cnt) | ((uint32_t)_d >> (16 - _cnt));                                           \
            g_m68k.flag_C = (_d & 1) != 0;                                                                             \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz16(_d);                                                                                          \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_d);                                                                   \
    } while (0)

#define M68K_ROL32(dst, count)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63) % 32;                                                                   \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        if ((count) & 63)                                                                                              \
        {                                                                                                              \
            if (_cnt)                                                                                                  \
                _d = (_d << _cnt) | (_d >> (32 - _cnt));                                                               \
            g_m68k.flag_C = (_d & 1) != 0;                                                                             \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32(_d);                                                                                          \
        (dst) = _d;                                                                                                    \
    } while (0)

/* --- ROR (Rotate Right) --- */
#define M68K_ROR8(dst, count)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63) % 8;                                                                    \
        uint8_t _d = (uint8_t)(dst);                                                                                   \
        if ((count) & 63)                                                                                              \
        {                                                                                                              \
            if (_cnt)                                                                                                  \
                _d = ((uint32_t)_d >> _cnt) | ((uint32_t)_d << (8 - _cnt));                                            \
            g_m68k.flag_C = (_d & 0x80) != 0;                                                                          \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz8(_d);                                                                                           \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_d);                                                                      \
    } while (0)

#define M68K_ROR16(dst, count)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63) % 16;                                                                   \
        uint16_t _d = (uint16_t)(dst);                                                                                 \
        if ((count) & 63)                                                                                              \
        {                                                                                                              \
            if (_cnt)                                                                                                  \
                _d = ((uint32_t)_d >> _cnt) | ((uint32_t)_d << (16 - _cnt));                                           \
            g_m68k.flag_C = (_d & 0x8000) != 0;                                                                        \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz16(_d);                                                                                          \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_d);                                                                   \
    } while (0)

#define M68K_ROR32(dst, count)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63) % 32;                                                                   \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        if ((count) & 63)                                                                                              \
        {                                                                                                              \
            if (_cnt)                                                                                                  \
                _d = (_d >> _cnt) | (_d << (32 - _cnt));                                                               \
            g_m68k.flag_C = (_d & 0x80000000u) != 0;                                                                   \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            g_m68k.flag_C = false;                                                                                     \
        }                                                                                                              \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32(_d);                                                                                          \
        (dst) = _d;                                                                                                    \
    } while (0)

/* --- ROXL (Rotate Left through eXtend) ---
 * C always equals the final X, including zero counts and whole width+1 cycles. */
#define M68K_ROXL8(dst, count)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63) % 9;                                                                    \
        uint8_t _d = (uint8_t)(dst);                                                                                   \
        for (uint8_t _i = 0; _i < _cnt; _i++)                                                                          \
        {                                                                                                              \
            bool _old_x = g_m68k.flag_X;                                                                               \
            g_m68k.flag_X = g_m68k.flag_C = (_d & 0x80) != 0;                                                          \
            _d = (_d << 1) | (_old_x ? 1u : 0u);                                                                       \
        }                                                                                                              \
        g_m68k.flag_C = g_m68k.flag_X;                                                                                 \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz8(_d);                                                                                           \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_d);                                                                      \
    } while (0)

#define M68K_ROXL16(dst, count)                                                                                        \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63) % 17;                                                                   \
        uint16_t _d = (uint16_t)(dst);                                                                                 \
        for (uint8_t _i = 0; _i < _cnt; _i++)                                                                          \
        {                                                                                                              \
            bool _old_x = g_m68k.flag_X;                                                                               \
            g_m68k.flag_X = g_m68k.flag_C = (_d & 0x8000) != 0;                                                        \
            _d = (_d << 1) | (_old_x ? 1u : 0u);                                                                       \
        }                                                                                                              \
        g_m68k.flag_C = g_m68k.flag_X;                                                                                 \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz16(_d);                                                                                          \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_d);                                                                   \
    } while (0)

#define M68K_ROXL32(dst, count)                                                                                        \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63) % 33;                                                                   \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        for (uint8_t _i = 0; _i < _cnt; _i++)                                                                          \
        {                                                                                                              \
            bool _old_x = g_m68k.flag_X;                                                                               \
            g_m68k.flag_X = g_m68k.flag_C = (_d & 0x80000000u) != 0;                                                   \
            _d = (_d << 1) | (_old_x ? 1u : 0u);                                                                       \
        }                                                                                                              \
        g_m68k.flag_C = g_m68k.flag_X;                                                                                 \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32(_d);                                                                                          \
        (dst) = _d;                                                                                                    \
    } while (0)

/* --- ROXR (Rotate Right through eXtend) --- */
#define M68K_ROXR8(dst, count)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63) % 9;                                                                    \
        uint8_t _d = (uint8_t)(dst);                                                                                   \
        for (uint8_t _i = 0; _i < _cnt; _i++)                                                                          \
        {                                                                                                              \
            bool _old_x = g_m68k.flag_X;                                                                               \
            g_m68k.flag_X = g_m68k.flag_C = (_d & 1) != 0;                                                             \
            _d = (_d >> 1) | (_old_x ? 0x80u : 0u);                                                                    \
        }                                                                                                              \
        g_m68k.flag_C = g_m68k.flag_X;                                                                                 \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz8(_d);                                                                                           \
        (dst) = ((dst) & ~0xFFu) | (uint8_t)(_d);                                                                      \
    } while (0)

#define M68K_ROXR16(dst, count)                                                                                        \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63) % 17;                                                                   \
        uint16_t _d = (uint16_t)(dst);                                                                                 \
        for (uint8_t _i = 0; _i < _cnt; _i++)                                                                          \
        {                                                                                                              \
            bool _old_x = g_m68k.flag_X;                                                                               \
            g_m68k.flag_X = g_m68k.flag_C = (_d & 1) != 0;                                                             \
            _d = (_d >> 1) | (_old_x ? 0x8000u : 0u);                                                                  \
        }                                                                                                              \
        g_m68k.flag_C = g_m68k.flag_X;                                                                                 \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz16(_d);                                                                                          \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)(_d);                                                                   \
    } while (0)

#define M68K_ROXR32(dst, count)                                                                                        \
    do                                                                                                                 \
    {                                                                                                                  \
        uint8_t _cnt = (uint8_t)((count) & 63) % 33;                                                                   \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        for (uint8_t _i = 0; _i < _cnt; _i++)                                                                          \
        {                                                                                                              \
            bool _old_x = g_m68k.flag_X;                                                                               \
            g_m68k.flag_X = g_m68k.flag_C = (_d & 1) != 0;                                                             \
            _d = (_d >> 1) | (_old_x ? 0x80000000u : 0u);                                                              \
        }                                                                                                              \
        g_m68k.flag_C = g_m68k.flag_X;                                                                                 \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32(_d);                                                                                          \
        (dst) = _d;                                                                                                    \
    } while (0)

/* --- SWAP (swap halves of data register) --- */
#define M68K_SWAP(dst)                                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        uint32_t _d = (uint32_t)(dst);                                                                                 \
        _d = (_d >> 16) | (_d << 16);                                                                                  \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32(_d);                                                                                          \
        (dst) = _d;                                                                                                    \
    } while (0)

/* --- EXT (sign extend) --- */
#define M68K_EXT16(dst)                                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        int16_t _res = (int8_t)(uint8_t)(dst);                                                                         \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz16((uint16_t)_res);                                                                              \
        (dst) = ((dst) & ~0xFFFFu) | (uint16_t)((uint16_t)_res);                                                       \
    } while (0)

#define M68K_EXT32(dst)                                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        int32_t _res = (int16_t)(uint16_t)(dst);                                                                       \
        g_m68k.flag_C = false;                                                                                         \
        g_m68k.flag_V = false;                                                                                         \
        m68k_update_nz32((uint32_t)_res);                                                                              \
        (dst) = (uint32_t)_res;                                                                                        \
    } while (0)

/* ================================================================
 * CPU lifecycle
 * ================================================================ */

/* Reset CPU to power-on state */
void recomp_m68k_reset(void);
void recomp_m68k_reset_from_vectors(uint32_t ssp, uint32_t pc);

/* Fail-closed fallback only. Generated privileged instructions now enter vector 8
 * through m68k_sync_privilege(); this helper is no longer emitted. */
void recomp_m68k_privilege_violation(uint32_t address);

/* Handle exceptions (interrupts, traps, etc.) */
void recomp_m68k_exception(uint8_t vector);
/* Enter a six-byte synchronous exception. True means the caller must return
 * to dispatch the guest-edited continuation; false allows inline resumption. */
bool m68k_sync_exception(uint8_t vector, uint32_t stacked_pc, uint32_t inline_pc);
/* Vector 8 also allows an inline retry at stacked_pc. On false, inspect g_m68k.pc
 * to distinguish retry from advancing to inline_pc. */
bool m68k_sync_privilege(uint32_t stacked_pc, uint32_t inline_pc);

/* Run an interrupt handler (e.g. the level-6 VBlank vector) from inside
 * the main thread's execution, the way the hardware does: the interrupted
 * code's entire context, SR and flags included, is restored afterwards.
 * Call this from a VBlank callback rather than func_table_call. If SR
 * masks the level it is held pending and taken by the bus clock once the
 * mask drops. A call made while an exception frame is being built or popped
 * (g_m68k_bus_critical, see address_error.h) is likewise queued, keeping the highest
 * level, instead of running the handler against a half-built frame. */
void recomp_m68k_interrupt(uint8_t level);
/* Bus-only path for an already asserted request, not a new IRQ assertion. */
void recomp_m68k_deliver_irq(uint8_t level);
extern uint8_t g_m68k_irq_pending;

/* Observation seam for the opt-in timing trace (timing_trace.h). NULL by default; when set it is told of every
 * recomp_m68k_interrupt() request and of the point where a request is actually taken. It must not touch CPU or
 * bus state. A function pointer keeps m68k.c free of a link dependency for standalone harnesses. */
typedef enum
{
    M68K_IRQ_TRACE_REQUEST,
    M68K_IRQ_TRACE_ACCEPT
} m68k_irq_trace_t;
typedef void (*m68k_irq_trace_fn_t)(m68k_irq_trace_t kind, uint8_t level);
extern m68k_irq_trace_fn_t g_m68k_irq_trace;
bool recomp_m68k_irq_eligible(uint8_t level); /* 1-6: level > SR mask; 7: always; 0: never */

/* Default instruction-boundary deferral: fast-path inline flag with slow-path delivery hook.
 * Lives in M68kContext so standalone harnesses that define only g_m68k need no extra symbols.
 * Macros avoid two real call frames per bus instruction in -O0 builds. */
typedef void (*m68k_delivery_fn_t)(void);
extern m68k_delivery_fn_t g_m68k_deliver_boundary;
void recomp_m68k_deliver_boundary(void);

#define m68k_insn_defer_begin() (g_m68k.insn_defer = true)
#define m68k_insn_defer_end()                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        g_m68k.insn_defer = false;                                                                                     \
        if (g_m68k.deliver_boundary)                                                                                   \
            g_m68k.deliver_boundary();                                                                                 \
    } while (0)

#endif /* GENRECOMP_M68K_H */
