execute_process(
    COMMAND "${TEST_EXECUTABLE}" "${TEST_FILTER}" --no-colors=true
    RESULT_VARIABLE result
    OUTPUT_VARIABLE output
    ERROR_VARIABLE output)
message("${output}")

if(NOT result STREQUAL "0")
    message(FATAL_ERROR "Test runner exited with ${result}.")
endif()

# A sanitizer can exit zero when the descriptor table is full.
string(FIND "${output}" "[erikslund-http-tests] completed\n" completion)
if(completion EQUAL -1)
    message(FATAL_ERROR "Test runner exited without completing the suite.")
endif()
