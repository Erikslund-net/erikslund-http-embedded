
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

# Two test files include <zlib.h>, which the library's PRIVATE link does not pass on.
if(ERIKSLUND_HTTP_ZLIB_01)
    target_link_libraries(erikslund_http_tests PRIVATE ZLIB::ZLIB)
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

# Runs one test case under an openssl.cnf whose system_default section is `settings`, for policy
# the listener must hold although OpenSSL's own default already would.
function(erikslund_http_add_weakened_openssl_run name test_case settings)
    set(openssl_conf ${CMAKE_CURRENT_BINARY_DIR}/${name}.cnf)
    file(WRITE ${openssl_conf}
        "openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_module\n"
        "[ssl_module]\nsystem_default = system_default_section\n"
        "[system_default_section]\n${settings}\n")
    erikslund_http_add_test_run(${name} "--test-case=${test_case}")

    # Fail a run that matches no case: doctest reports an empty run as a success.
    set_tests_properties(${name} PROPERTIES
                         ENVIRONMENT "OPENSSL_CONF=${openssl_conf}"
                         FAIL_REGULAR_EXPRESSION "test cases: +0 \\|")
endfunction()

if(ERIKSLUND_HTTP_TLS_01)
    # Resumption MUST still exchange keys although openssl.cnf allows psk_ke, which OpenSSL leaves
    # off by default; only this run notices if the listener stops clearing it.
    erikslund_http_add_weakened_openssl_run(resumption_with_psk_ke_allowed
        a_resumed_session_still_runs_a_post_quantum_key_exchange
        "Options = AllowNoDHEKEX,PreferNoDHEKEX")

    # CertificateRequest MUST offer only CNSA schemes although openssl.cnf allows SHA-256. Unset, it
    # falls back to the server's list, so only this run notices if the listener stops setting it.
    erikslund_http_add_weakened_openssl_run(client_signatures_with_sha_256_allowed
        refuses_a_client_that_can_sign_its_certificate_only_with_a_sha_256_scheme
        "ClientSignatureAlgorithms = rsa_pss_rsae_sha256:rsa_pss_rsae_sha384")
endif()
