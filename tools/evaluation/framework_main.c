/* Disposable execution probe for our original Framework ROM, not a game port. */
#include <genrecomp/genrecomp.h>
#include "recomp_funcs.h"
#include <stdio.h>
#include <stdlib.h>

static unsigned frames;
static void on_vblank(void) {
    if (!genrecomp_begin_frame()) exit(0);
    genrecomp_vblank_irq();
    if (++frames % 30 == 0)
        fprintf(stderr, "probe: frame=%u Framework counter=%u\n", frames, bus_read32(0xFF0000));
    genrecomp_end_frame();
}

int main(int argc, char **argv) {
    argc = platform_parse_args(argc, argv);
    if (argc < 2) return 2;
    if (!genrecomp_init("Framework static recompilation probe", 2)) return 1;
    if (!genrecomp_load_rom(argv[1])) return 1;
    recomp_register_all();
    bus_set_vblank_callback(on_vblank);
    if (!func_table_call(g_m68k.pc)) return 1;
    fprintf(stderr, "probe: reset handler unexpectedly returned\n");
    return 1;
}
