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
bool genrecomp_gpgx_dma_68k_supported(void);
unsigned genrecomp_gpgx_dma_fifo_deadline(void);
unsigned genrecomp_gpgx_dma_slot_after(unsigned phase, bool blank, bool cpu_word);
void genrecomp_gpgx_dma_68k_word(unsigned cycles);
uint8_t genrecomp_gpgx_dma_copy_read(void);
void genrecomp_gpgx_dma_slot_write(bool fill, uint8_t copy_byte, unsigned cycles);

extern bool genrecomp_gpgx_fifo_port;
extern void (*genrecomp_gpgx_fifo_observer)(unsigned cycles, unsigned code, unsigned target, unsigned data);
bool genrecomp_gpgx_fifo_capture(unsigned data);
void genrecomp_gpgx_fifo_flush(void);
void genrecomp_gpgx_fifo_service(unsigned cycles);
void genrecomp_gpgx_fifo_reset(void);
void genrecomp_gpgx_fifo_rebase(unsigned cycles);

extern void (*genrecomp_gpgx_z80_dma_observer)(unsigned start, unsigned until);
void genrecomp_gpgx_z80_dma_start(unsigned cycles);
void genrecomp_gpgx_z80_dma_reset(void);
void genrecomp_gpgx_z80_dma_rebase(unsigned cycles);
bool genrecomp_gpgx_z80_dma_contains(unsigned cycles);
void genrecomp_gpgx_z80_dma_wait(unsigned start, unsigned until);

#endif
