#ifndef GENRECOMP_VDP_DMA_SLOTS_H
#define GENRECOMP_VDP_DMA_SLOTS_H

#include <stdbool.h>

/* Internal runtime seam. All phases are relative to mcycles_vdp. The bus
 * services the current line before changing its counters or calling the VDP. */
void vdp_dma_slots_reset(void);
bool vdp_dma_slots_pending(void);
bool vdp_dma_slots_stalling(void);
unsigned vdp_dma_slots_next_phase(void);
void vdp_dma_slots_publish_window(void);
void vdp_dma_slots_service(unsigned phase);
void vdp_dma_slots_next_line(void);

/* Temporarily wrap a 68000 port write. Normal interpreter and Z80 calls use
 * upstream DMA behavior. The caller has already synchronized to this beat. */
void vdp_dma_slots_port_begin(void);
void vdp_dma_slots_port_end(void);

#endif
