# GPGX has no hook between starting a DMA and applying its first batch. Add
# that seam to a build-directory copy, leaving the submodule and stock path
# alone. Check the insertion point so a backend update cannot silently drop it.
set(_vdp_input "${GPGX_DIR}/vdp_ctrl.c")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_vdp_input}")
file(READ "${_vdp_input}" _vdp_source)
string(REPLACE "\r\n" "\n" _vdp_source "${_vdp_source}")
set(_vdp_entry "void vdp_dma_update(unsigned int cycles)\n{\n  int dma_cycles, dma_bytes;")
string(FIND "${_vdp_source}" "${_vdp_entry}" _vdp_entry_index)
if(_vdp_entry_index EQUAL -1)
    message(FATAL_ERROR "GPGX vdp_dma_update() changed; review the DMA slot adapter")
endif()
string(REPLACE "${_vdp_entry}" "${_vdp_entry}

  if (dma_length && dma_type >= 2 && genrecomp_gpgx_dma_hook && genrecomp_gpgx_dma_hook(cycles, dmafill))
    return;" _vdp_source "${_vdp_source}")
set(GPGX_VDP_SOURCE "${CMAKE_CURRENT_BINARY_DIR}/gpgx_vdp_ctrl.c")
file(GENERATE OUTPUT "${GPGX_VDP_SOURCE}" CONTENT
    "#include \"gpgx_vdp_slots.h\"\n${_vdp_source}\n#include \"gpgx_vdp_slots.inc\"\n")
