/* Neutral test-only state shared by the two separately compiled backends. */
#ifndef GENRECOMP_DIFFERENTIAL_H
#define GENRECOMP_DIFFERENTIAL_H
#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint32_t d[8], a[8];
    uint32_t pc, usp, ssp;
    uint16_t sr;
} DiffState;

/* Ordinary, non-trapping, register-only instructions for this proof of concept.
 * Nonzero means a harness/reference error, not a CPU-result disagreement. */
int diff_gpgx_step(const DiffState *before, const uint8_t *code, unsigned length,
                   DiffState *after, unsigned *steps, unsigned *cycles,
                   char *error, size_t error_size);
#endif
