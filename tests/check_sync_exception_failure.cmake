# Runs one fail-closed synchronous-exception scenario of test_address_error: it must terminate
# (bounded) with EXIT_FAILURE, a diagnostic with the expected prefix and cause, and the exit-time
# report proving how much was written/read before termination. Unlike the vector-3 checker it does
# not require the register dump, because m68k_sync_exception's own failures print one line.
execute_process(COMMAND "${PROGRAM}" "${CASE}" TIMEOUT 20
    RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE diagnostics)
if(NOT "${result}" STREQUAL "1")
    message(FATAL_ERROR "Expected EXIT_FAILURE (1), got ${result}:\n${output}\n${diagnostics}")
endif()
foreach(required "${PREFIX}" "${EXPECTED}" "${REPORT}")
    string(FIND "${diagnostics}" "${required}" position)
    if(position EQUAL -1)
        message(FATAL_ERROR "Missing diagnostic '${required}':\n${diagnostics}")
    endif()
endforeach()
