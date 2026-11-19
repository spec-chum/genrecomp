/*
 * Test seam for test_viewport_height: the REAL src/genrecomp.c (genrecomp_end_frame renders the frame and builds the
 * 320x224 present buffer) compiled into the test executable, with its two platform calls routed to a recorder. The SDL
 * window is never created; the production code still decides what is rendered, copied and handed to presentation.
 * Same technique as bus_with_audio_probe.c: the renames apply only to this translation unit.
 */
#include <stdint.h>
#include <string.h>

#include "genrecomp/platform.h"   /* GEN_RENDER_WIDTH/HEIGHT; declarations are renamed below */

uint8_t g_present_copy[GEN_RENDER_WIDTH * GEN_RENDER_HEIGHT * 4];
unsigned g_present_calls;
void test_present_frame(const uint8_t *framebuffer);
void test_frame_sync(void);

#define platform_present_frame test_present_frame
#define platform_frame_sync test_frame_sync
#include "../src/genrecomp.c"

void test_present_frame(const uint8_t *framebuffer) {
    memcpy(g_present_copy, framebuffer, sizeof g_present_copy);
    g_present_calls++;
}
void test_frame_sync(void) {}
