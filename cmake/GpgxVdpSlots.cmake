# GPGX has no hook between starting a DMA and applying its first batch. Add
# that seam to a build-directory copy, leaving the submodule and stock path
# alone. Check the insertion point so a backend update cannot silently drop it.
set(_vdp_input "${GPGX_DIR}/vdp_ctrl.c")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_vdp_input}")
file(READ "${_vdp_input}" _vdp_source)
string(REPLACE "\r\n" "\n" _vdp_source "${_vdp_source}")
function(_vdp_replace anchor replacement)
    string(FIND "${_vdp_source}" "${anchor}" _index)
    if(_index EQUAL -1)
        message(FATAL_ERROR "GPGX VDP source changed; review the slot adapter at: ${anchor}")
    endif()
    string(REPLACE "${anchor}" "${replacement}" _result "${_vdp_source}")
    set(_vdp_source "${_result}" PARENT_SCOPE)
endfunction()

set(_vdp_entry "void vdp_dma_update(unsigned int cycles)\n{\n  int dma_cycles, dma_bytes;")
_vdp_replace("${_vdp_entry}" "${_vdp_entry}

  if (dma_length && genrecomp_gpgx_dma_hook && genrecomp_gpgx_dma_hook(cycles, dmafill))
    return;
  if (dma_length)
  {
    if (dma_type < 2)
      genrecomp_gpgx_z80_dma_reset();
    genrecomp_gpgx_fifo_flush();
  }")

_vdp_replace("void vdp_reset(void)\n{\n  int i;" "void vdp_reset(void)\n{\n  int i;\n  genrecomp_gpgx_fifo_reset();\n  genrecomp_gpgx_z80_dma_reset();")

# Split Mode 5 writes into queue/address side effects and the reusable mutation.
set(_vdp_fifo_sink "  /* increment FIFO write pointer */\n  fifo_idx = (fifo_idx + 1) & 3;\n\n  /* Check destination code (CD0-CD3) */")
_vdp_replace("${_vdp_fifo_sink}" "  fifo_idx = (fifo_idx + 1) & 3;
  genrecomp_gpgx_vdp_commit_word(data, addr, code);
  addr += reg[15];
}

static void genrecomp_gpgx_vdp_commit_word(unsigned int data, uint16 addr, uint8 code)
{
  /* Check destination code (CD0-CD3) */")
set(_vdp_fifo_sink_end "}\n\n\n/*--------------------------------------------------------------------------*/\n/* 68k bus interface (Mega Drive VDP only)                                     */")
_vdp_replace("\n  /* Increment address register */\n  addr += reg[15];\n${_vdp_fifo_sink_end}" "${_vdp_fifo_sink_end}")
_vdp_replace("  /* Write data */\n  vdp_bus_w(data);\n\n  /* Check if DMA Fill is pending */" "  if (!genrecomp_gpgx_fifo_capture(data))
    vdp_bus_w(data);

  /* Check if DMA Fill is pending */")
set(GPGX_VDP_SOURCE "${CMAKE_CURRENT_BINARY_DIR}/gpgx_vdp_ctrl.c")
file(GENERATE OUTPUT "${GPGX_VDP_SOURCE}" CONTENT
    "#include \"gpgx_vdp_slots.h\"\nstatic void genrecomp_gpgx_vdp_commit_word(unsigned data, uint16_t addr, uint8_t code);\n${_vdp_source}\n#include \"gpgx_vdp_slots.inc\"\n")

# Preserve the Z80's backend penalty and park/release behavior, but do not
# charge a Z80 access that occurred before the runtime issued the DMA command.
set(_z80_input "${GPGX_DIR}/memz80.c")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_z80_input}")
file(READ "${_z80_input}" _vdp_source)
string(REPLACE "\r\n" "\n" _vdp_source "${_vdp_source}")
_vdp_replace("  if ((Z80.cycles < dma_endCycles) && (dma_type < 2))\n  {"
    "  if ((Z80.cycles < dma_endCycles) && (dma_type < 2) && genrecomp_gpgx_z80_dma_contains(Z80.cycles))\n  {\n    genrecomp_gpgx_z80_dma_wait(Z80.cycles, dma_endCycles);")
set(GPGX_MEMZ80_SOURCE "${CMAKE_CURRENT_BINARY_DIR}/gpgx_memz80.c")
file(GENERATE OUTPUT "${GPGX_MEMZ80_SOURCE}" CONTENT "#include \"gpgx_vdp_slots.h\"\n${_vdp_source}")
