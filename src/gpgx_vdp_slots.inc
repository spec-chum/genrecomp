/* Compiled in the generated GPGX VDP translation unit to use the backend's
 * own access tables and private DMA state without exporting that state. */
bool (*genrecomp_gpgx_dma_hook)(unsigned cycles, int fill_start);
bool genrecomp_gpgx_fifo_port;
void (*genrecomp_gpgx_fifo_observer)(unsigned cycles, unsigned code, unsigned target, unsigned data);

/* One extra staging entry covers the write that stalled on a full queue.
 * The bus catches up to its post-stall clock as soon as the port call returns. */
#define FIFO_STAGING_CAPACITY 5u
static struct
{
    unsigned due;
    uint16 target, data;
    uint8 command;
} s_fifo_queue[FIFO_STAGING_CAPACITY];
static unsigned s_fifo_head, s_fifo_count;

static void fifo_commit_head(unsigned cycles, bool scheduled)
{
    int saved_cycles = m68k.cycles;
    m68k.cycles = cycles;
    unsigned i = s_fifo_head;
    genrecomp_gpgx_vdp_commit_word(s_fifo_queue[i].data, s_fifo_queue[i].target, s_fifo_queue[i].command);
    m68k.cycles = saved_cycles;
    if (scheduled && genrecomp_gpgx_fifo_observer)
        genrecomp_gpgx_fifo_observer(cycles, s_fifo_queue[i].command & 0x0F, s_fifo_queue[i].target,
                                     s_fifo_queue[i].data);
    s_fifo_head = (i + 1) % FIFO_STAGING_CAPACITY;
    --s_fifo_count;
}

void genrecomp_gpgx_fifo_service(unsigned cycles)
{
    while (s_fifo_count && s_fifo_queue[s_fifo_head].due <= cycles)
        fifo_commit_head(s_fifo_queue[s_fifo_head].due, true);
}

void genrecomp_gpgx_fifo_flush(void)
{
    while (s_fifo_count)
        fifo_commit_head(m68k.cycles, false);
}

void genrecomp_gpgx_fifo_reset(void)
{
    s_fifo_head = s_fifo_count = 0;
    genrecomp_gpgx_fifo_port = false;
}

void genrecomp_gpgx_fifo_rebase(unsigned cycles)
{
    for (unsigned n = 0; n < s_fifo_count; ++n)
    {
        unsigned i = (s_fifo_head + n) % FIFO_STAGING_CAPACITY;
        s_fifo_queue[i].due -= cycles; /* deadlines up to the wrap were serviced already */
    }
    for (unsigned i = 0; i < 4; ++i)
        fifo_cycles[i] = fifo_cycles[i] > cycles ? fifo_cycles[i] - cycles : 0;
}

bool genrecomp_gpgx_fifo_capture(unsigned data)
{
    /* The existing Mode 5 handler computes the slot and any CPU stall first.
     * Fill triggers, DMA overlap and blanking keep the stock write path. */
    unsigned due = fifo_cycles[fifo_idx];
    if (!genrecomp_gpgx_fifo_port || (status & 8) || !(reg[1] & 0x40) || dmafill || dma_length ||
        due <= (unsigned)m68k.cycles || s_fifo_count == FIFO_STAGING_CAPACITY)
    {
        genrecomp_gpgx_fifo_flush();
        return false;
    }
    unsigned i = (s_fifo_head + s_fifo_count++) % FIFO_STAGING_CAPACITY;
    s_fifo_queue[i].due = due;
    s_fifo_queue[i].target = addr;
    s_fifo_queue[i].command = code;
    s_fifo_queue[i].data = data;
    fifo[fifo_idx] = data;
    fifo_idx = (fifo_idx + 1) & 3;
    addr += reg[15];
    return true;
}

static bool s_z80_dma_known;
static unsigned s_z80_dma_start;
void (*genrecomp_gpgx_z80_dma_observer)(unsigned start, unsigned until);

void genrecomp_gpgx_z80_dma_start(unsigned cycles)
{
    s_z80_dma_known = true;
    s_z80_dma_start = cycles;
}

void genrecomp_gpgx_z80_dma_reset(void)
{
    s_z80_dma_known = false;
}

void genrecomp_gpgx_z80_dma_rebase(unsigned cycles)
{
    s_z80_dma_start = s_z80_dma_start > cycles ? s_z80_dma_start - cycles : 0;
}

bool genrecomp_gpgx_z80_dma_contains(unsigned cycles)
{
    return !s_z80_dma_known || cycles >= s_z80_dma_start;
}

void genrecomp_gpgx_z80_dma_wait(unsigned start, unsigned until)
{
    if (s_z80_dma_known && genrecomp_gpgx_z80_dma_observer)
        genrecomp_gpgx_z80_dma_observer(start, until);
}

bool genrecomp_gpgx_dma_vram_supported(bool fill)
{
    return fill ? dma_type == 2 && (code & 0x0F) == 1 : dma_type == 3 && (code & 0x10) != 0;
}

void genrecomp_gpgx_dma_slots_begin(unsigned cycles)
{
    status |= 0x02;
    dma_endCycles = cycles; /* dma_length keeps busy set; fill is no longer armed */
}

bool genrecomp_gpgx_dma_68k_supported(void)
{
    return system_hw == SYSTEM_MD && !svp && (reg[23] >> 4) != 5 &&
           (dma_type == 1 ? (code & 0x0F) == 1 : (code & 0x0F) == 3 || (code & 0x0F) == 5);
}

unsigned genrecomp_gpgx_dma_fifo_deadline(void)
{
    return fifo_cycles[(fifo_idx + 3) & 3];
}

unsigned genrecomp_gpgx_dma_slot_after(unsigned phase, bool blank, bool cpu_word)
{
    unsigned width = reg[12] & 1;
    unsigned count = dma_timing[blank][width];
    if (blank)
    {
        if (cpu_word)
            count -= width ? 6 : 5; /* GPGX's CRAM/VSRAM word budget excludes refresh slots */
        /* No blanking slot table upstream. Use its per-line budget spread evenly. */
        unsigned slot = (phase * count) / MCYCLES_PER_LINE + 1;
        return (slot * MCYCLES_PER_LINE + count - 1) / count;
    }
    const int *slots = width ? fifo_timing_h40 : fifo_timing_h32;
    for (unsigned i = 0; i < count; ++i)
    {
        if ((unsigned)slots[i] > phase)
            return (unsigned)slots[i];
    }
    return MCYCLES_PER_LINE + 1; /* no access left on this line */
}

uint8_t genrecomp_gpgx_dma_copy_read(void)
{
    return READ_BYTE(vram, dma_src ^ 1);
}

static void finish_slot_dma(unsigned cycles)
{
    uint16 end = reg[21] + (reg[22] << 8) + reg[19] + (reg[20] << 8);
    reg[21] = end & 0xff;
    reg[22] = end >> 8;
    reg[19] = reg[20] = 0;
    dma_endCycles = cycles;
}

void genrecomp_gpgx_dma_68k_word(unsigned cycles)
{
    int saved_cycles = m68k.cycles;
    m68k.cycles = cycles;
    --dma_length; /* same ordering as vdp_dma_update */
    dma_func[reg[23] >> 4](1);
    if (!dma_length)
    {
        finish_slot_dma(cycles);
        if ((zstate & 4) && Z80.cycles < cycles)
            Z80.cycles = cycles;
        zstate &= ~4;
        if (cached_write >= 0)
        {
            vdp_68k_ctrl_w(cached_write);
            cached_write = -1;
        }
    }
    m68k.cycles = saved_cycles;
}

void genrecomp_gpgx_dma_slot_write(bool fill, uint8_t copy_byte, unsigned cycles)
{
    if (fill)
    {
        /* Reuse the VDP's normal VRAM write, including sprite and tile-cache effects. */
        vdp_dma_fill(1);
    }
    else if (code & 0x10)
    {
        /* vdp_dma_copy normally reads and writes in one call; the read here was
         * latched by the previous slot, before this destination write. */
        int name;
        if ((addr & sat_base_mask) == satb)
            WRITE_BYTE(sat, (addr & sat_addr_mask) ^ 1, copy_byte);
        WRITE_BYTE(vram, addr ^ 1, copy_byte);
        MARK_BG_DIRTY(addr);
        ++dma_src;
        addr += reg[15];
    }

    if (!--dma_length)
        finish_slot_dma(cycles);
}
