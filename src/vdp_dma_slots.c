#include "shared.h"
#include "gpgx_vdp_slots.h"
#include "vdp_dma_slots.h"

static struct
{
    unsigned phase;
    unsigned startup;
    bool active;
    bool fill;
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
    if (s_slots.active && (!dma_length || dma_type != (s_slots.fill ? 2 : 3) || dma_endCycles == 0xFFFFFFFFu))
        s_slots.active = false;
    return s_slots.active;
}

static bool start(unsigned cycles, int fill_start)
{
    bool fill = fill_start != 0;
    if (!genrecomp_gpgx_dma_vram_supported(fill))
    {
        vdp_dma_slots_reset();
        return false;
    }
    s_slots.active = true;
    s_slots.fill = fill;
    s_slots.phase = cycles - mcycles_vdp;
    s_slots.startup = fill ? 2 : 0;
    s_slots.read_latched = false;
    genrecomp_gpgx_dma_slots_begin(cycles);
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
    /* GPGX clears VBlank at the start of the last physical line. */
    const bool use_blank = !(reg[1] & 0x40) || ((status & 8) && v_counter < lines_per_frame - 1);
    while (dma_length)
    {
        unsigned next = genrecomp_gpgx_dma_slot_after(s_slots.phase, use_blank);
        if (next > phase)
            break;
        s_slots.phase = next;
        if (s_slots.startup)
            --s_slots.startup;
        else if (!s_slots.fill && !s_slots.read_latched)
        {
            s_slots.source = genrecomp_gpgx_dma_copy_read();
            s_slots.read_latched = true;
        }
        else
        {
            genrecomp_gpgx_dma_slot_write(s_slots.fill, s_slots.source, mcycles_vdp + next);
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
