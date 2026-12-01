#ifndef GENRECOMP_GPGX_VDP_SLOTS_H
#define GENRECOMP_GPGX_VDP_SLOTS_H

#include <stdbool.h>
#include <stdint.h>

/* The runtime installs the hook only around its own port writes. An accepted
 * start leaves the backend's DMA length/source/destination live but does not
 * apply an eager batch. The stock GPGX reference doesn't install this hook. */
extern bool (*genrecomp_gpgx_dma_hook)(unsigned cycles, int fill_start);
bool genrecomp_gpgx_dma_vram_supported(bool fill);
void genrecomp_gpgx_dma_slots_begin(unsigned cycles);
unsigned genrecomp_gpgx_dma_slot_after(unsigned phase, bool blank);
uint8_t genrecomp_gpgx_dma_copy_read(void);
void genrecomp_gpgx_dma_slot_write(bool fill, uint8_t copy_byte, unsigned cycles);

#endif
