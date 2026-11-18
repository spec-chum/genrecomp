# Runs one fail-closed address-error scenario: it must terminate (bounded) with
# EXIT_FAILURE, a diagnostic naming the cause, and the exit-time state report
# proving how much was written before termination.
execute_process(COMMAND "${PROGRAM}" "${CASE}" TIMEOUT 20
    RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE diagnostics)
if(NOT "${result}" STREQUAL "1")
    message(FATAL_ERROR "Expected EXIT_FAILURE (1), got ${result}:\n${output}\n${diagnostics}")
endif()
foreach(required "${PREFIX}" "${EXPECTED}" "${REPORT}" "context PC=" "SP=" "SR=" "D0=" "A7=" "call stack (")
    string(FIND "${diagnostics}" "${required}" position)
    if(position EQUAL -1)
        message(FATAL_ERROR "Missing diagnostic '${required}':\n${diagnostics}")
    endif()
endforeach()
