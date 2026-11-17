execute_process(COMMAND "${PROGRAM}" privilege
    RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE diagnostics)
if(NOT "${result}" STREQUAL "1")
    message(FATAL_ERROR "Expected EXIT_FAILURE (1), got ${result}:\n${output}\n${diagnostics}")
endif()
foreach(required "genrecomp: privilege violation at $000200" "SR=$8115"
        "architectural privilege exceptions are not implemented")
    string(FIND "${diagnostics}" "${required}" position)
    if(position EQUAL -1)
        message(FATAL_ERROR "Missing diagnostic '${required}':\n${diagnostics}")
    endif()
endforeach()
