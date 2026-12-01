cmake_minimum_required(VERSION 3.16)
project(genrecomp C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Options
option(GENRECOMP_BUILD_EXAMPLES "Build example programs" ON)
option(GENRECOMP_BUILD_DMA_SLOTS "Build the experimental GPGX DMA slot adapter" OFF)

# SDL2
find_package(SDL2 REQUIRED)

# --- Genesis Plus GX hardware backend (static lib) ---
set(GPGX_DIR ${CMAKE_CURRENT_SOURCE_DIR}/ext/Genesis-Plus-GX/core)
set(GPGX_VDP_SOURCE "${GPGX_DIR}/vdp_ctrl.c")
set(GPGX_MEMZ80_SOURCE "${GPGX_DIR}/memz80.c")
if(GENRECOMP_BUILD_DMA_SLOTS)
    include(cmake/GpgxVdpSlots.cmake)
endif()

add_library(genplusgx_hw STATIC
    # Core
    ${GPGX_DIR}/genesis.c
    ${GPGX_DIR}/system.c
    ${GPGX_DIR}/io_ctrl.c
    ${GPGX_DIR}/loadrom.c
    ${GPGX_DIR}/mem68k.c
    ${GPGX_DIR}/membnk.c
    ${GPGX_MEMZ80_SOURCE}
    ${GPGX_DIR}/state.c
    ${GPGX_VDP_SOURCE}
    ${GPGX_DIR}/vdp_render.c

    # M68K CPU (Musashi — needed for memory map infrastructure)
    ${GPGX_DIR}/m68k/m68kcpu.c
    ${GPGX_DIR}/m68k/s68kcpu.c

    # Z80 CPU
    ${GPGX_DIR}/z80/z80.c

    # Sound
    ${GPGX_DIR}/sound/blip_buf.c
    ${GPGX_DIR}/sound/eq.c
    ${GPGX_DIR}/sound/psg.c
    ${GPGX_DIR}/sound/sound.c
    ${GPGX_DIR}/sound/ym2612.c
    ${GPGX_DIR}/sound/ym2413.c
    ${GPGX_DIR}/sound/ym3438.c
    ${GPGX_DIR}/sound/opll.c

    # Cartridge hardware
    ${GPGX_DIR}/cart_hw/md_cart.c
    ${GPGX_DIR}/cart_hw/sms_cart.c
    ${GPGX_DIR}/cart_hw/sram.c
    ${GPGX_DIR}/cart_hw/eeprom_93c.c
    ${GPGX_DIR}/cart_hw/eeprom_i2c.c
    ${GPGX_DIR}/cart_hw/eeprom_spi.c
    ${GPGX_DIR}/cart_hw/flash_cfi.c
    ${GPGX_DIR}/cart_hw/ggenie.c
    ${GPGX_DIR}/cart_hw/areplay.c
    ${GPGX_DIR}/cart_hw/megasd.c
    ${GPGX_DIR}/cart_hw/yx5200.c
    ${GPGX_DIR}/cart_hw/svp/svp.c
    ${GPGX_DIR}/cart_hw/svp/ssp16.c

    # Input hardware
    ${GPGX_DIR}/input_hw/input.c
    ${GPGX_DIR}/input_hw/gamepad.c
    ${GPGX_DIR}/input_hw/activator.c
    ${GPGX_DIR}/input_hw/graphic_board.c
    ${GPGX_DIR}/input_hw/lightgun.c
    ${GPGX_DIR}/input_hw/mouse.c
    ${GPGX_DIR}/input_hw/paddle.c
    ${GPGX_DIR}/input_hw/smash.c
    ${GPGX_DIR}/input_hw/sportspad.c
    ${GPGX_DIR}/input_hw/teamplayer.c
    ${GPGX_DIR}/input_hw/terebi_oekaki.c
    ${GPGX_DIR}/input_hw/xe_1ap.c

    # Mega CD stubs (required by genesis.h include chain)
    ${GPGX_DIR}/cd_hw/cdc.c
    ${GPGX_DIR}/cd_hw/cdd.c
    ${GPGX_DIR}/cd_hw/gfx.c
    ${GPGX_DIR}/cd_hw/pcm.c
    ${GPGX_DIR}/cd_hw/scd.c
    ${GPGX_DIR}/cd_hw/cd_cart.c

    # Our OSD implementation
    ${CMAKE_CURRENT_SOURCE_DIR}/src/osd.c
)

target_include_directories(genplusgx_hw
    PUBLIC  ${GPGX_DIR}
    PUBLIC  ${GPGX_DIR}/m68k
    PUBLIC  ${GPGX_DIR}/z80
    PUBLIC  ${GPGX_DIR}/sound
    PUBLIC  ${GPGX_DIR}/cart_hw
    PUBLIC  ${GPGX_DIR}/cart_hw/svp
    PUBLIC  ${GPGX_DIR}/cd_hw
    PUBLIC  ${GPGX_DIR}/input_hw
    PUBLIC  ${GPGX_DIR}/ntsc
    PUBLIC  ${GPGX_DIR}/sound/minimp3
    # Our osd.h lives in src/
    PUBLIC  ${CMAKE_CURRENT_SOURCE_DIR}/src
    # genrecomp public headers (for osd.c -> input.h)
    PUBLIC  ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if(GENRECOMP_BUILD_DMA_SLOTS)
    target_compile_definitions(genplusgx_hw INTERFACE GENRECOMP_GPGX_DMA_SLOTS)
endif()
target_compile_definitions(genplusgx_hw PRIVATE
    USE_32BPP_RENDERING
    LSB_FIRST
    HAVE_NO_SPRITE_LIMIT
)

# Reference timing trace (tools/ref_runner): GPGX's own opt-in execute/read/write hook (debug/cpuhook.h), compiled
# into the 68K core only. cpu_hook stays NULL unless the reference runner installs it. cpuhook.h declares the pointer
# without extern, so the including units need common-symbol linkage under GCC 10+/Clang's -fno-common default.
set_source_files_properties(${GPGX_DIR}/m68k/m68kcpu.c PROPERTIES COMPILE_DEFINITIONS HOOK_CPU)
if(NOT MSVC)
    set_source_files_properties(${GPGX_DIR}/m68k/m68kcpu.c PROPERTIES COMPILE_OPTIONS -fcommon)
endif()
target_include_directories(genplusgx_hw PRIVATE ${GPGX_DIR}/debug)

# GPGX uses libm (sin, pow, ...); MSVC's CRT has it built in
if(NOT WIN32)
    target_link_libraries(genplusgx_hw PUBLIC m)
endif()

# Suppress warnings in third-party code and fix MSVC compatibility
if(MSVC)
    target_compile_options(genplusgx_hw PRIVATE /W0)
    # MSVC doesn't support __inline__ (GCC keyword) — remap to __inline
    target_compile_definitions(genplusgx_hw PRIVATE __inline__=__inline)
else()
    target_compile_options(genplusgx_hw PRIVATE -w)
endif()

# --- genrecomp adapter library (static lib) ---
add_library(genrecomp STATIC
    src/genrecomp.c
    src/m68k.c
    src/bus.c
    src/func_table.c
    src/address_error.c
    src/io.c
    src/platform_sdl.c
    src/input.c
    src/timing_trace.c
)
if(GENRECOMP_BUILD_DMA_SLOTS)
    target_sources(genrecomp PRIVATE src/vdp_dma_slots.c)
endif()
target_include_directories(genrecomp
    PUBLIC  ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
    PRIVATE ${GPGX_DIR}
    PRIVATE ${GPGX_DIR}/m68k
    PRIVATE ${GPGX_DIR}/z80
    PRIVATE ${GPGX_DIR}/sound
    PRIVATE ${GPGX_DIR}/cart_hw
    PRIVATE ${GPGX_DIR}/cart_hw/svp
    PRIVATE ${GPGX_DIR}/cd_hw
    PRIVATE ${GPGX_DIR}/input_hw
    PRIVATE ${GPGX_DIR}/ntsc
)
target_compile_definitions(genrecomp PRIVATE
    USE_32BPP_RENDERING
    LSB_FIRST
    HAVE_NO_SPRITE_LIMIT
)
target_link_libraries(genrecomp
    PUBLIC  genplusgx_hw
    PUBLIC  SDL2::SDL2
)

# --- Example: minimal recomp ---
if(GENRECOMP_BUILD_EXAMPLES)
    add_executable(genrecomp_minimal examples/minimal/main.c)
    target_link_libraries(genrecomp_minimal PRIVATE genrecomp)
endif()

# --- Runtime self-check (ctest) ---
enable_testing()
add_executable(genrecomp_test_runtime tests/test_runtime.c)
target_link_libraries(genrecomp_test_runtime PRIVATE genrecomp)
target_include_directories(genrecomp_test_runtime PRIVATE ${GPGX_DIR} ${GPGX_DIR}/m68k ${GPGX_DIR}/z80
    ${GPGX_DIR}/sound ${GPGX_DIR}/cart_hw ${GPGX_DIR}/cart_hw/svp ${GPGX_DIR}/cd_hw
    ${GPGX_DIR}/input_hw ${GPGX_DIR}/ntsc ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(genrecomp_test_runtime PRIVATE USE_32BPP_RENDERING LSB_FIRST HAVE_NO_SPRITE_LIMIT)
add_test(NAME runtime COMMAND genrecomp_test_runtime)

# SDL gamepad mapping / hot-plug / headless, through SDL's virtual game controller (no hardware, no window).
add_executable(genrecomp_test_input_gamepad tests/test_input_gamepad.c)
target_link_libraries(genrecomp_test_input_gamepad PRIVATE genrecomp)
add_test(NAME input_gamepad COMMAND genrecomp_test_input_gamepad)

# Production bus address selection (low 24 bits) with synthetic handlers.
add_executable(genrecomp_test_bus_address tests/test_bus_address.c)
target_link_libraries(genrecomp_test_bus_address PRIVATE genrecomp)
target_include_directories(genrecomp_test_bus_address PRIVATE ${GPGX_DIR} ${GPGX_DIR}/m68k ${GPGX_DIR}/z80
    ${GPGX_DIR}/sound ${GPGX_DIR}/cart_hw ${GPGX_DIR}/cart_hw/svp ${GPGX_DIR}/cd_hw
    ${GPGX_DIR}/input_hw ${GPGX_DIR}/ntsc ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(genrecomp_test_bus_address PRIVATE USE_32BPP_RENDERING LSB_FIRST HAVE_NO_SPRITE_LIMIT)
add_test(NAME bus_address COMMAND genrecomp_test_bus_address)

# Standalone closed-form arithmetic oracle: independent of GPGX and SDL.
add_executable(genrecomp_test_asl tests/test_asl.c)
target_include_directories(genrecomp_test_asl PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
add_test(NAME asl_arithmetic COMMAND genrecomp_test_asl)

# Standalone shift/rotate result and CCR oracle (also runnable with UBSan).
add_executable(genrecomp_test_shifts tests/test_shifts.c)
target_include_directories(genrecomp_test_shifts PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
add_test(NAME shift_rotate_arithmetic COMMAND genrecomp_test_shifts)

# Directed arithmetic regressions supplement the external instruction vectors.
add_executable(genrecomp_test_cpu_arithmetic tests/test_cpu_arithmetic.c)
target_include_directories(genrecomp_test_cpu_arithmetic PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
add_test(NAME cpu_arithmetic COMMAND genrecomp_test_cpu_arithmetic)

# Status/control regressions use the production CPU adapter with a stub bus.
add_executable(genrecomp_test_status tests/test_status.c src/m68k.c)
target_include_directories(genrecomp_test_status PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
add_test(NAME cpu_status COMMAND genrecomp_test_status)
add_test(NAME cpu_privilege_guard COMMAND ${CMAKE_COMMAND}
    "-DPROGRAM=$<TARGET_FILE:genrecomp_test_status>"
    -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_privilege_failure.cmake)

# Dispatcher success paths and fatal errors, without a hardware dependency.
add_executable(genrecomp_test_dispatch tests/test_dispatch.c src/func_table.c)
target_include_directories(genrecomp_test_dispatch PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
add_test(NAME dispatch COMMAND genrecomp_test_dispatch)
function(add_dispatch_failure name expected)
    add_test(NAME dispatch_${name} COMMAND ${CMAKE_COMMAND}
        "-DPROGRAM=$<TARGET_FILE:genrecomp_test_dispatch>" "-DCASE=${name}"
        "-DEXPECTED=${expected}" -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_dispatch_failure.cmake)
endfunction()
add_dispatch_failure(missing "no function at $DEAD00")
add_dispatch_failure(alias_missing "no function at $DEAD00")
add_dispatch_failure(nested "no function at $DEAD00")
add_dispatch_failure(tail "no function at $DEAD00")
add_dispatch_failure(zero "no function at $000000")
add_dispatch_failure(null "null function registration at $001000")
add_dispatch_failure(full "function table full")
add_dispatch_failure(depth "call depth limit exceeded")
add_dispatch_failure(rts "unresolved RTS continuation at $DEAD00")
add_dispatch_failure(rts_zero_expected "unresolved RTS continuation at $DEAD00")

# Older-frame RTS unwind (LEA 4(A7),A7 ; RTS): repeated skips, identical return words, aliases, timed boundary.
add_executable(genrecomp_test_rts_unwind tests/test_rts_unwind.c src/func_table.c)
target_include_directories(genrecomp_test_rts_unwind PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
add_test(NAME rts_unwind COMMAND genrecomp_test_rts_unwind)
function(add_rts_unwind_failure name expected)
    add_test(NAME rts_unwind_${name} COMMAND ${CMAKE_COMMAND}
        "-DPROGRAM=$<TARGET_FILE:genrecomp_test_rts_unwind>" "-DCASE=${name}"
        "-DEXPECTED=${expected}" -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_dispatch_failure.cmake)
endfunction()
# A blocked unwind must fail even when the older continuation address is ALSO a registered entry.
add_rts_unwind_failure(barrier_unregistered "RTS would unwind across a native barrier at $0004C2")
add_rts_unwind_failure(barrier_registered "RTS would unwind across a native barrier at $0004C2")
add_rts_unwind_failure(owner_unregistered "RTS would unwind across a pending vector-3 frame at $0004C2")
add_rts_unwind_failure(owner_registered "RTS would unwind across a pending vector-3 frame at $0004C2")
# A same-valued word pushed in a different slot is not an older return: no unwind, unresolved as before.
add_rts_unwind_failure(pea_other_slot_unregistered "unresolved RTS continuation at $0004C2")

# Address-error stage 2: production CPU adapter, dispatcher and vector-3 runtime with
# a stub raw bus (no hardware backend). Failure scenarios must fail closed.
add_executable(genrecomp_test_address_error tests/test_address_error.c
    src/m68k.c src/func_table.c src/address_error.c)
target_include_directories(genrecomp_test_address_error PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
add_test(NAME address_error COMMAND genrecomp_test_address_error)
function(add_address_error_failure name expected report)
    if("${ARGN}" STREQUAL "")
        set(prefix "genrecomp: fatal address error:")
    else()
        set(prefix "${ARGN}")
    endif()
    add_test(NAME address_error_${name} COMMAND ${CMAKE_COMMAND}
        "-DPROGRAM=$<TARGET_FILE:genrecomp_test_address_error>" "-DCASE=${name}"
        "-DEXPECTED=${expected}" "-DREPORT=${report}" "-DPREFIX=${prefix}"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_address_error_failure.cmake)
endfunction()
add_address_error_failure(outside "no unwindable dispatch frame" "raw_writes=0 raw_reads=0")
add_address_error_failure(barrier "no unwindable dispatch frame" "raw_writes=0 raw_reads=0")
add_address_error_failure(odd_ssp "double fault: odd SSP" "raw_writes=0 raw_reads=0")
add_address_error_failure(odd_ssp_user "double fault: odd SSP" "raw_writes=0 raw_reads=0")
add_address_error_failure(odd_vector "double fault: odd vector-3" "raw_writes=5 raw_reads=1 handler_entries=0")
add_address_error_failure(odd_ssp_in_handler "double fault: odd SSP" "raw_writes=5 raw_reads=1 handler_entries=1")
add_address_error_failure(rte_outside "RTE outside dispatch" "raw_writes=0")
add_address_error_failure(rte_sub "unresolved RTE continuation" "raw_writes=1 raw_reads=2" "genrecomp: fatal dispatch error:")
add_address_error_failure(too_many "too many pending vector-3 frames" "handler_entries=32")
add_address_error_failure(abandon_return "vector-3 handler activation returned without RTE" "raw_writes=5" "genrecomp: fatal dispatch error:")
add_address_error_failure(rte_unskipped "RTE stack does not match" "raw_writes=5")
add_address_error_failure(rte_unresolved "no registered entry" "raw_writes=5")
add_address_error_failure(rte_odd "odd address-error RTE continuation" "raw_writes=5")
add_address_error_failure(rte_wrong_frame "unresolved RTE continuation" "raw_writes=6 raw_reads=3" "genrecomp: fatal dispatch error:")
add_address_error_failure(rte_v3_from_sub "vector-3 RTE outside the activation that owns the frame" "raw_writes=6 raw_reads=1")

# Fail-closed synchronous-exception scenarios (m68k_sync_exception and its RTE contract).
function(add_sync_exception_failure name prefix expected report)
    add_test(NAME sync_exception_${name} COMMAND ${CMAKE_COMMAND}
        "-DPROGRAM=$<TARGET_FILE:genrecomp_test_address_error>" "-DCASE=sync_${name}"
        "-DEXPECTED=${expected}" "-DREPORT=${report}" "-DPREFIX=${prefix}"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_sync_exception_failure.cmake)
endfunction()
set(SYNC_P "genrecomp: synchronous exception:")
set(DISP_P "genrecomp: fatal dispatch error:")
add_sync_exception_failure(outside "${SYNC_P}" "no dispatch activation" "raw_writes=0 raw_reads=0")
add_sync_exception_failure(odd_ssp "${SYNC_P}" "odd SSP during exception entry" "raw_writes=0 raw_reads=0")
add_sync_exception_failure(odd_vector "${SYNC_P}" "odd exception handler" "raw_writes=2 raw_reads=1")
add_sync_exception_failure(unregistered_vector "${DISP_P}" "no function" "raw_writes=2 raw_reads=1")
add_sync_exception_failure(no_rte "${DISP_P}" "synchronous exception handler returned without RTE" "raw_writes=2 raw_reads=1")
add_sync_exception_failure(rte_unresolved "${DISP_P}" "unresolved synchronous RTE continuation" "raw_writes=2 raw_reads=3")
add_sync_exception_failure(rte_odd "${SYNC_P}" "odd RTE continuation" "raw_writes=2 raw_reads=3")
add_sync_exception_failure(rte_in_subroutine "${DISP_P}" "unresolved RTE continuation" "raw_writes=3 raw_reads=3")

# Return ownership: activation anchors, guest transfers, older-frame unwinds and RTE (runtime only, flat stub bus).
add_executable(genrecomp_test_return_ownership tests/test_return_ownership.c
    src/m68k.c src/func_table.c src/address_error.c)
target_include_directories(genrecomp_test_return_ownership PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
add_test(NAME return_ownership COMMAND genrecomp_test_return_ownership)
function(add_return_ownership_failure name expected)
    add_test(NAME return_ownership_${name} COMMAND ${CMAKE_COMMAND}
        "-DPROGRAM=$<TARGET_FILE:genrecomp_test_return_ownership>" "-DCASE=${name}"
        "-DEXPECTED=${expected}" -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_dispatch_failure.cmake)
endfunction()
add_return_ownership_failure(enter_returns "top-level activation returned to the host")
add_return_ownership_failure(enter_bare_rts "unresolved RTS continuation")
add_return_ownership_failure(host_push_unregistered "unresolved RTS continuation")
add_return_ownership_failure(host_straddle_rts "RTS return word straddles the host call's entry stack")
add_return_ownership_failure(host_straddle_rte "RTE frame straddles the host call's entry stack")
add_return_ownership_failure(irq_bare_rts "RTS popped the interrupt/exception entry stack")
add_return_ownership_failure(exception_bare_rts "RTS popped the interrupt/exception entry stack")
add_return_ownership_failure(irq_nested_rts "RTS popped an interrupt/exception entry stack")
add_return_ownership_failure(irq_rte_skewed "RTE does not match the interrupt entry stack")
add_return_ownership_failure(irq_rte_unregistered "unresolved RTE continuation")
add_return_ownership_failure(exception_straddle_rte "RTE frame straddles the exception entry stack")
add_return_ownership_failure(host_call_unwind_across "RTS would unwind across a native barrier")
add_return_ownership_failure(rte_unwind_across_barrier "RTE would unwind across a native barrier")
add_return_ownership_failure(rte_unwind_across_vector3 "RTE would unwind across a pending vector-3 frame")
# Refusals raised by the RTE seam itself use the address-error diagnostic.
function(add_return_ownership_rte_failure name expected)
    add_test(NAME return_ownership_${name} COMMAND ${CMAKE_COMMAND}
        "-DPROGRAM=$<TARGET_FILE:genrecomp_test_return_ownership>" "-DCASE=${name}"
        "-DEXPECTED=${expected}" "-DREPORT=" "-DPREFIX=genrecomp: fatal address error:"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_address_error_failure.cmake)
endfunction()
add_return_ownership_rte_failure(vector3_rte_from_irq "vector-3 RTE outside the activation that owns the frame")
add_return_ownership_rte_failure(rte_user_mode "RTE executed in user mode")
add_return_ownership_rte_failure(rte_odd_stack "odd RTE stack")
add_return_ownership_rte_failure(rte_odd_continuation "odd RTE continuation")

# VBlank callback vs vector-3 frame build / RTE pops through the production bus clock.
add_executable(genrecomp_test_address_error_bus tests/test_address_error_bus.c)
target_link_libraries(genrecomp_test_address_error_bus PRIVATE genrecomp)
target_include_directories(genrecomp_test_address_error_bus PRIVATE ${GPGX_DIR} ${GPGX_DIR}/m68k ${GPGX_DIR}/z80
    ${GPGX_DIR}/sound ${GPGX_DIR}/cart_hw ${GPGX_DIR}/cart_hw/svp ${GPGX_DIR}/cd_hw
    ${GPGX_DIR}/input_hw ${GPGX_DIR}/ntsc ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(genrecomp_test_address_error_bus PRIVATE USE_32BPP_RENDERING LSB_FIRST HAVE_NO_SPRITE_LIMIT)
add_test(NAME address_error_bus COMMAND genrecomp_test_address_error_bus)

# Opt-in instruction intervals (bus_insn_begin/end) through the production bus clock.
add_executable(genrecomp_test_bus_timing tests/test_bus_timing.c tests/bus_with_audio_probe.c)
target_link_libraries(genrecomp_test_bus_timing PRIVATE genrecomp)
target_include_directories(genrecomp_test_bus_timing PRIVATE ${GPGX_DIR} ${GPGX_DIR}/m68k ${GPGX_DIR}/z80
    ${GPGX_DIR}/sound ${GPGX_DIR}/cart_hw ${GPGX_DIR}/cart_hw/svp ${GPGX_DIR}/cd_hw
    ${GPGX_DIR}/input_hw ${GPGX_DIR}/ntsc ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(genrecomp_test_bus_timing PRIVATE USE_32BPP_RENDERING LSB_FIRST HAVE_NO_SPRITE_LIMIT)
add_test(NAME bus_timing COMMAND genrecomp_test_bus_timing)

# Active display height: pending Mode 5 change applied at the frame boundary (render + VBlank use the same value).
add_executable(genrecomp_test_viewport_height tests/test_viewport_height.c tests/bus_with_audio_probe.c
    tests/genrecomp_with_present_probe.c)
target_link_libraries(genrecomp_test_viewport_height PRIVATE genrecomp)
target_include_directories(genrecomp_test_viewport_height PRIVATE ${GPGX_DIR} ${GPGX_DIR}/m68k ${GPGX_DIR}/z80
    ${GPGX_DIR}/sound ${GPGX_DIR}/cart_hw ${GPGX_DIR}/cart_hw/svp ${GPGX_DIR}/cd_hw
    ${GPGX_DIR}/input_hw ${GPGX_DIR}/ntsc ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(genrecomp_test_viewport_height PRIVATE USE_32BPP_RENDERING LSB_FIRST HAVE_NO_SPRITE_LIMIT)
add_test(NAME viewport_height COMMAND genrecomp_test_viewport_height)

# Opt-in scanline renderer: VBlank snapshot ownership, deferred presentation, live-viewport and stale-row regressions.
add_executable(genrecomp_test_scanline_render tests/test_scanline_render.c)
target_link_libraries(genrecomp_test_scanline_render PRIVATE genrecomp)
target_include_directories(genrecomp_test_scanline_render PRIVATE ${GPGX_DIR} ${GPGX_DIR}/m68k ${GPGX_DIR}/z80
    ${GPGX_DIR}/sound ${GPGX_DIR}/cart_hw ${GPGX_DIR}/cart_hw/svp ${GPGX_DIR}/cd_hw
    ${GPGX_DIR}/input_hw ${GPGX_DIR}/ntsc ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(genrecomp_test_scanline_render PRIVATE USE_32BPP_RENDERING LSB_FIRST HAVE_NO_SPRITE_LIMIT)
add_test(NAME scanline_render COMMAND genrecomp_test_scanline_render)

# Bus-driven scanline regression: real bus across VBlank and frame wrap, deferred delivery at the instruction boundary,
# snapshot invalidation at shutdown and ROM-load boundaries.
add_executable(genrecomp_test_scanline_bus tests/test_scanline_bus.c tests/bus_with_audio_probe.c)
target_link_libraries(genrecomp_test_scanline_bus PRIVATE genrecomp)
target_include_directories(genrecomp_test_scanline_bus PRIVATE ${GPGX_DIR} ${GPGX_DIR}/m68k ${GPGX_DIR}/z80
    ${GPGX_DIR}/sound ${GPGX_DIR}/cart_hw ${GPGX_DIR}/cart_hw/svp ${GPGX_DIR}/cd_hw
    ${GPGX_DIR}/input_hw ${GPGX_DIR}/ntsc ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(genrecomp_test_scanline_bus PRIVATE USE_32BPP_RENDERING LSB_FIRST HAVE_NO_SPRITE_LIMIT)
add_test(NAME scanline_bus COMMAND genrecomp_test_scanline_bus)
set_tests_properties(scanline_bus PROPERTIES TIMEOUT 60)

# Level-4 autovectors, register timing and a bus-driven CRAM split.
add_executable(genrecomp_test_hint tests/test_hint.c tests/bus_with_audio_probe.c)
target_link_libraries(genrecomp_test_hint PRIVATE genrecomp)
target_include_directories(genrecomp_test_hint PRIVATE ${GPGX_DIR} ${GPGX_DIR}/m68k ${GPGX_DIR}/z80
    ${GPGX_DIR}/sound ${GPGX_DIR}/cart_hw ${GPGX_DIR}/cart_hw/svp ${GPGX_DIR}/cd_hw
    ${GPGX_DIR}/input_hw ${GPGX_DIR}/ntsc ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(genrecomp_test_hint PRIVATE USE_32BPP_RENDERING LSB_FIRST HAVE_NO_SPRITE_LIMIT)
add_test(NAME hint COMMAND genrecomp_test_hint)
set_tests_properties(hint PROPERTIES TIMEOUT 60)
add_test(NAME hint_trace COMMAND genrecomp_test_hint trace)
set_tests_properties(hint_trace PROPERTIES TIMEOUT 60
    ENVIRONMENT "GENRECOMP_TIMING_TRACE=hint_trace.jsonl;GENRECOMP_TIMING_TRACE_LIMIT=100")

# 68K-bus DMA: instant default and opt-in line batches through the real bus and VDP port handlers.
add_executable(genrecomp_test_dma_timing tests/test_dma_timing.c tests/bus_with_audio_probe.c)
target_link_libraries(genrecomp_test_dma_timing PRIVATE genrecomp)
target_include_directories(genrecomp_test_dma_timing PRIVATE ${GPGX_DIR} ${GPGX_DIR}/m68k ${GPGX_DIR}/z80
    ${GPGX_DIR}/sound ${GPGX_DIR}/cart_hw ${GPGX_DIR}/cart_hw/svp ${GPGX_DIR}/cd_hw
    ${GPGX_DIR}/input_hw ${GPGX_DIR}/ntsc ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(genrecomp_test_dma_timing PRIVATE USE_32BPP_RENDERING LSB_FIRST HAVE_NO_SPRITE_LIMIT)
add_test(NAME dma_timing COMMAND genrecomp_test_dma_timing)
set_tests_properties(dma_timing PROPERTIES TIMEOUT 60)

# Opt-in timing trace: JSONL schema, limit/termination records and fatal configuration (standalone, fake clock).
add_executable(genrecomp_test_timing_trace tests/test_timing_trace.c src/timing_trace.c)
target_include_directories(genrecomp_test_timing_trace PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
add_test(NAME timing_trace COMMAND genrecomp_test_timing_trace)
add_test(NAME timing_trace_env_exit COMMAND genrecomp_test_timing_trace env_exit)
add_test(NAME timing_trace_off COMMAND genrecomp_test_timing_trace off)
function(add_timing_trace_failure name expected)
    add_test(NAME timing_trace_${name} COMMAND genrecomp_test_timing_trace ${name})
    set_tests_properties(timing_trace_${name} PROPERTIES WILL_FAIL TRUE)
    add_test(NAME timing_trace_${name}_message COMMAND genrecomp_test_timing_trace ${name})
    set_tests_properties(timing_trace_${name}_message PROPERTIES
        PASS_REGULAR_EXPRESSION "genrecomp: timing trace: ${expected}")
endfunction()
add_timing_trace_failure(bad_limit "invalid GENRECOMP_TIMING_TRACE_LIMIT")
add_timing_trace_failure(zero_limit "invalid GENRECOMP_TIMING_TRACE_LIMIT")
add_timing_trace_failure(bad_path "cannot open")

# --- Reference runner (GPGX interpreter, ground truth for diffing) ---
add_executable(genrecomp_ref tools/ref_runner/main.c)
target_link_libraries(genrecomp_ref PRIVATE genrecomp)
target_include_directories(genrecomp_ref PRIVATE ${GPGX_DIR} ${GPGX_DIR}/m68k ${GPGX_DIR}/z80
    ${GPGX_DIR}/sound ${GPGX_DIR}/cart_hw ${GPGX_DIR}/cart_hw/svp ${GPGX_DIR}/cd_hw
    ${GPGX_DIR}/input_hw ${GPGX_DIR}/ntsc ${GPGX_DIR}/debug ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(genrecomp_ref PRIVATE USE_32BPP_RENDERING LSB_FIRST HAVE_NO_SPRITE_LIMIT HOOK_CPU)
if(NOT MSVC)
    target_compile_options(genrecomp_ref PRIVATE -fcommon)
endif()
# Timing-trace IRQ observation wraps GPGX's cross-object IRQ calls at link time. GNU ld and lld only; elsewhere the
# trace header lists irq_assert/irq_clear/irq_accept as unavailable.
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE AND NOT MSVC)
    target_compile_definitions(genrecomp_ref PRIVATE GENRECOMP_REF_IRQ_WRAP)
    target_link_options(genrecomp_ref PRIVATE -Wl,--wrap=m68k_set_irq -Wl,--wrap=m68k_update_irq
        -Wl,--wrap=m68k_set_irq_delay -Wl,--wrap=vdp_68k_irq_ack)
endif()

# Optional end-to-end fixture, pre-generated with the trace flag and timing on/off.
set(GENRECOMP_TIMING_PROBE_DIR "" CACHE PATH "Directory with generated legacy/ and timed/ timing probe code")
if(GENRECOMP_TIMING_PROBE_DIR)
    foreach(mode legacy timed)
        set(probe_dir "${GENRECOMP_TIMING_PROBE_DIR}/${mode}")
        file(GLOB probe_sources CONFIGURE_DEPENDS "${probe_dir}/recomp_*.c")
        if(NOT probe_sources OR NOT EXISTS "${probe_dir}/recomp_funcs.h")
            message(FATAL_ERROR "Missing generated timing probe sources in ${probe_dir}; see docs/timing.md")
        endif()
        add_executable(genrecomp_timing_${mode} tools/validation/timing_probe_main.c ${probe_sources})
        target_include_directories(genrecomp_timing_${mode} PRIVATE "${probe_dir}")
        target_link_libraries(genrecomp_timing_${mode} PRIVATE genrecomp)
    endforeach()
endif()
