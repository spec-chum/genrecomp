#include "shared.h"
#include "gpgx_vdp_slots.h"
#include "vdp_dma_slots.h"

static struct
{
    unsigned phase;
    unsigned startup;
    bool active;
    unsigned kind; /* GPGX dma_type: CRAM/VSRAM, VRAM, fill, copy */
    bool read_latched;
    uint8_t source;
} s_slots;

void vdp_dma_slots_reset(void)
{
    s_slots.active = false;
}

bool vdp_dma_slots_pending(void)
{
    /* Another VDP command can replace the transfer, or arm a fill before
     * its first data write. Do not service the previous operation then. */
    if (s_slots.active && (!dma_length || dma_type != s_slots.kind || dma_endCycles == 0xFFFFFFFFu))
        s_slots.active = false;
    return s_slots.active;
}

bool vdp_dma_slots_stalling(void)
{
    return vdp_dma_slots_pending() && s_slots.kind < 2;
}

void vdp_dma_slots_publish_window(void)
{
    if (vdp_dma_slots_stalling())
        dma_endCycles = mcycles_vdp + MCYCLES_PER_LINE;
}

static unsigned next_slot(void)
{
    /* GPGX clears VBlank at the start of the last physical line. */
    const bool blank = !(reg[1] & 0x40) || ((status & 8) && v_counter < lines_per_frame - 1);
    if (s_slots.phase >= MCYCLES_PER_LINE)
        return MCYCLES_PER_LINE + 1;
    return genrecomp_gpgx_dma_slot_after(s_slots.phase, blank, s_slots.kind == 0);
}

unsigned vdp_dma_slots_next_phase(void)
{
    unsigned slot = next_slot();
    return slot < MCYCLES_PER_LINE ? slot : MCYCLES_PER_LINE;
}

static bool start(unsigned cycles, int fill_start)
{
    bool cpu = dma_type < 2;
    bool fill = fill_start != 0;
    if (cpu ? !genrecomp_gpgx_dma_68k_supported() : !genrecomp_gpgx_dma_vram_supported(fill))
    {
        vdp_dma_slots_reset();
        return false;
    }
    s_slots.active = true;
    s_slots.kind = dma_type;
    s_slots.startup = fill ? 2 : 0;
    s_slots.read_latched = false;
    if (cpu)
    {
        unsigned fifo_deadline = genrecomp_gpgx_dma_fifo_deadline();
        if (fifo_deadline > cycles)
            cycles = fifo_deadline;
        dma_endCycles = mcycles_vdp + MCYCLES_PER_LINE;
    }
    else
    {
        genrecomp_gpgx_fifo_flush();
        genrecomp_gpgx_dma_slots_begin(cycles);
    }
    s_slots.phase = cycles - mcycles_vdp;
    return true;
}

void vdp_dma_slots_port_begin(void)
{
    genrecomp_gpgx_dma_hook = start;
}

void vdp_dma_slots_port_end(void)
{
    genrecomp_gpgx_dma_hook = NULL;
}

void vdp_dma_slots_service(unsigned phase)
{
    if (!vdp_dma_slots_pending() || phase <= s_slots.phase)
        return;
    while (dma_length)
    {
        unsigned next = next_slot();
        if (next > phase)
            break;
        s_slots.phase = next;
        if (s_slots.startup)
            --s_slots.startup;
        else if ((s_slots.kind == 1 || s_slots.kind == 3) && !s_slots.read_latched)
        {
            if (s_slots.kind == 3)
                s_slots.source = genrecomp_gpgx_dma_copy_read();
            s_slots.read_latched = true;
        }
        else
        {
            unsigned cycles = mcycles_vdp + next;
            if (s_slots.kind < 2)
                genrecomp_gpgx_dma_68k_word(cycles);
            else
                genrecomp_gpgx_dma_slot_write(s_slots.kind == 2, s_slots.source, cycles);
            s_slots.read_latched = false;
        }
    }
    s_slots.phase = phase;
    if (!dma_length)
        vdp_dma_slots_reset();
}

void vdp_dma_slots_next_line(void)
{
    if (s_slots.active)
        s_slots.phase = s_slots.phase > MCYCLES_PER_LINE ? s_slots.phase - MCYCLES_PER_LINE : 0;
}
