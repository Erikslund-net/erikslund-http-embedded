
set(ERIKSLUND_HTTP_TEST_EMBED_HIGHEST_BYTE_VALUE 255)

# Generate the fixture because CMake strings cannot hold NUL.
function(erikslund_http_add_embed_fixture target)
    set(fixture_directory ${CMAKE_CURRENT_BINARY_DIR}/embed-fixture)
    file(MAKE_DIRECTORY ${fixture_directory}/nested)

    file(CONFIGURE OUTPUT ${fixture_directory}/hello.txt
         CONTENT "hello from the embedded fixture" @ONLY)
    file(CONFIGURE OUTPUT ${fixture_directory}/script.js.gz
         CONTENT "bytes the generator treats as already compressed" @ONLY)

    string(REPEAT "x" ${ERIKSLUND_HTTP_EMBED_MAX_DIRECTIVE_BYTES} at_limit_content)
    file(CONFIGURE OUTPUT ${fixture_directory}/at_directive_limit.bin
         CONTENT "${at_limit_content}" @ONLY)
    file(CONFIGURE OUTPUT ${fixture_directory}/over_directive_limit.bin
         CONTENT "${at_limit_content}y" @ONLY)

    if(NOT EXISTS ${fixture_directory}/empty.txt)
        file(TOUCH ${fixture_directory}/empty.txt)
    endif()

    if(NOT EXISTS ${fixture_directory}/nested/every_byte.bin)
        set(every_byte_format "")
        foreach(byte_value RANGE ${ERIKSLUND_HTTP_TEST_EMBED_HIGHEST_BYTE_VALUE})
            math(EXPR byte_hex "${byte_value}" OUTPUT_FORMAT HEXADECIMAL)
            string(REPLACE "0x" "\\x" byte_escape "${byte_hex}")
            string(APPEND every_byte_format "${byte_escape}")
        endforeach()
        execute_process(COMMAND printf "${every_byte_format}"
                        OUTPUT_FILE ${fixture_directory}/nested/every_byte.bin
                        COMMAND_ERROR_IS_FATAL ANY)
    endif()

    erikslund_http_embed_assets(TARGET ${target} DIR ${fixture_directory}
                                VARIABLE embed_fixture_assets PREFIX /fixture)

    set(generated_directory ${CMAKE_CURRENT_BINARY_DIR}/erikslund_http_embed/${target}/generated)
    set(generated_source ${generated_directory}/embed_fixture_assets.cpp)
    target_compile_definitions(
        ${target} PRIVATE
        ERIKSLUND_HTTP_TEST_EMBED_FIXTURE_DIR="${fixture_directory}"
        ERIKSLUND_HTTP_TEST_EMBED_GENERATED_SOURCE="${generated_source}"
        ERIKSLUND_HTTP_TEST_EMBED_MAX_DIRECTIVE_BYTES=${ERIKSLUND_HTTP_EMBED_MAX_DIRECTIVE_BYTES})
endfunction()
