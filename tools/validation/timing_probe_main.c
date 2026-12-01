#include <stdio.h>
#include <stdlib.h>

#include "recomp_funcs.h"

static void on_vblank(void)
{
    if (!genrecomp_begin_frame())
    {
        genrecomp_shutdown();
        exit(0);
    }
    genrecomp_end_frame();
}

int main(int argc, char **argv)
{
    argc = platform_parse_args(argc, argv);
    if (argc != 2)
    {
        fprintf(stderr, "usage: genrecomp_timing_probe [--headless] [--frames N] timing-hv.bin\n");
        return 1;
    }
    if (!genrecomp_init("genrecomp timing probe", 3))
        return 1;
    if (!genrecomp_load_rom(argv[1]))
    {
        genrecomp_shutdown();
        return 1;
    }
    // Avoid the full-frame renderer changing live VDP state during the probe.
    genrecomp_set_line_render(1);
    bus_set_vblank_callback(on_vblank);
    func_table_init();
    recomp_register_all();
    func_table_enter(g_m68k.pc);
}
