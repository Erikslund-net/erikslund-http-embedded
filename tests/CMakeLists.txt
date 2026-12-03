
set(ERIKSLUND_HTTP_TEST_TIMEOUT_SECONDS 600)

# CONFIGURE_DEPENDS prevents a new test file from being silently omitted.
file(GLOB ERIKSLUND_HTTP_TEST_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/*.cpp)
if(NOT ERIKSLUND_HTTP_TEST_SOURCES)
    message(FATAL_ERROR
        "No test sources found under tests/. An executable with no doctest translation unit links "
        "and then reports zero assertions, which is indistinguishable from a suite that passed.")
endif()

find_path(ERIKSLUND_HTTP_DOCTEST_INCLUDE_DIR NAMES doctest/doctest.h)
if(NOT ERIKSLUND_HTTP_DOCTEST_INCLUDE_DIR)
    message(FATAL_ERROR
        "doctest/doctest.h was not found. Install it (Debian: apt-get install doctest-dev), or "
        "configure with -DERIKSLUND_HTTP_BUILD_TESTS=OFF.")
endif()

add_executable(erikslund_http_tests ${ERIKSLUND_HTTP_TEST_SOURCES})
target_link_libraries(erikslund_http_tests PRIVATE erikslund_http)

target_include_directories(erikslund_http_tests SYSTEM PRIVATE
                           ${ERIKSLUND_HTTP_DOCTEST_INCLUDE_DIR})

target_include_directories(
    erikslund_http_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    # Tests intentionally exercise private state-machine components.
    ${PROJECT_SOURCE_DIR}/src)

# Fixtures live in the read-only source mount, outside the build tree.
target_compile_definitions(erikslund_http_tests PRIVATE
                           ERIKSLUND_HTTP_TEST_SOURCE_DIR="${PROJECT_SOURCE_DIR}")

include(${CMAKE_CURRENT_SOURCE_DIR}/support/embed_fixture.cmake)
erikslund_http_add_embed_fixture(erikslund_http_tests)

target_compile_options(erikslund_http_tests PRIVATE -Wall -Wextra -Wno-maybe-uninitialized)

# doctest macros legitimately shadow their enclosing case's locals.
target_compile_options(erikslund_http_tests PRIVATE -Wno-shadow)

# GCC warns about the test allocator's malloc/free replacements.
set_source_files_properties(${CMAKE_CURRENT_SOURCE_DIR}/test_reactor_adversarial.cpp PROPERTIES
                            COMPILE_OPTIONS -Wno-mismatched-new-delete)

if(ERIKSLUND_HTTP_CONTRACTS)
    # Record a violated test contract without terminating the remaining suites.
    target_compile_options(erikslund_http_tests PRIVATE -fcontract-evaluation-semantic=observe)

    target_compile_definitions(erikslund_http_tests PRIVATE
                               ERIKSLUND_HTTP_TEST_CONTRACTS_OBSERVED=1)
endif()

if(ERIKSLUND_HTTP_TLS_01)
    if(NOT TARGET OpenSSL::SSL)
        find_package(OpenSSL ${ERIKSLUND_HTTP_MIN_OPENSSL_VERSION} REQUIRED COMPONENTS SSL Crypto)
    endif()
    target_link_libraries(erikslund_http_tests PRIVATE OpenSSL::SSL OpenSSL::Crypto)

    include(${CMAKE_CURRENT_SOURCE_DIR}/support/test_certificates.cmake)
    erikslund_http_add_test_certificates(erikslund_http_tests)
endif()

target_link_options(erikslund_http_tests PRIVATE -rdynamic)

function(erikslund_http_add_test_run name filter)
    add_test(NAME ${name}
        COMMAND ${CMAKE_COMMAND}
            "-DTEST_EXECUTABLE=$<TARGET_FILE:erikslund_http_tests>"
            "-DTEST_FILTER=${filter}"
            -P "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/support/run_doctest.cmake")
    set_tests_properties(${name} PROPERTIES TIMEOUT ${ERIKSLUND_HTTP_TEST_TIMEOUT_SECONDS})
endfunction()

erikslund_http_add_test_run(unit "--test-suite-exclude=descriptor pressure,resident memory")
erikslund_http_add_test_run(descriptor_pressure "--test-suite=descriptor pressure")
erikslund_http_add_test_run(resident_memory "--test-suite=resident memory")
set_tests_properties(descriptor_pressure resident_memory PROPERTIES
                     LABELS resource-pressure RUN_SERIAL TRUE)
