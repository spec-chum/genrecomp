/* Compiled in the generated GPGX VDP translation unit to use the backend's
 * own access tables and private DMA state without exporting that state. */
bool (*genrecomp_gpgx_dma_hook)(unsigned cycles, int fill_start);

bool genrecomp_gpgx_dma_vram_supported(bool fill)
{
    return fill ? dma_type == 2 && (code & 0x0F) == 1 : dma_type == 3 && (code & 0x10) != 0;
}

void genrecomp_gpgx_dma_slots_begin(unsigned cycles)
{
    status |= 0x02;
    dma_endCycles = cycles; /* dma_length keeps busy set; fill is no longer armed */
}

unsigned genrecomp_gpgx_dma_slot_after(unsigned phase, bool blank)
{
    unsigned width = reg[12] & 1;
    unsigned count = dma_timing[blank][width];
    if (blank)
    {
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
    {
        uint16 end = reg[21] + (reg[22] << 8) + reg[19] + (reg[20] << 8);
        reg[21] = end & 0xff;
        reg[22] = end >> 8;
        reg[19] = reg[20] = 0;
        dma_endCycles = cycles;
    }
}
