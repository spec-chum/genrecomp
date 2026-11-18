/*
 * Test seam for test_bus_timing: the REAL src/bus.c compiled into the test executable, with its frame-end
 * audio_update() call routed to a counter. The audio hardware is not initialised in that test, so the real
 * flush cannot run there; the production bus still decides when it is called.
 *
 * shared.h is included first so the real audio_update stays declared as GPGX declares it. The rename below
 * applies only to this translation unit. The test executable's own bus symbols come from this object, so the
 * archive's bus.o is not pulled in. Portable C: no linker options.
 */
#include "shared.h"

unsigned g_bus_test_audio_flushes;
int bus_test_audio_update(int16 *buffer);

#define audio_update bus_test_audio_update
#include "../src/bus.c"

int bus_test_audio_update(int16 *buffer) {
    (void)buffer;
    g_bus_test_audio_flushes++;
    return 0;
}
