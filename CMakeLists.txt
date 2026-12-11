cmake_minimum_required(VERSION 3.16)
project(pcap_sentry VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(PS_SANITIZE "Build with AddressSanitizer and UBSan" OFF)
option(PS_FUZZ "Build the libFuzzer target (clang only)" OFF)

add_compile_options(-Wall -Wextra -Wpedantic -Wshadow)
if(PS_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

add_library(pscore src/pcap.cpp src/decode.cpp src/analyzer.cpp)
target_include_directories(pscore PUBLIC include)

add_executable(pcap-sentry src/main.cpp)
target_link_libraries(pcap-sentry PRIVATE pscore)

add_executable(ps_make_samples tools/make_samples.cpp)
target_link_libraries(ps_make_samples PRIVATE pscore)

enable_testing()
add_executable(ps_tests tests/test_main.cpp)
target_link_libraries(ps_tests PRIVATE pscore)
add_test(NAME unit COMMAND ps_tests)

if(PS_FUZZ)
  add_executable(ps_fuzz tests/fuzz_decode.cpp)
  target_compile_options(ps_fuzz PRIVATE -fsanitize=fuzzer,address,undefined)
  target_link_options(ps_fuzz PRIVATE -fsanitize=fuzzer,address,undefined)
  target_link_libraries(ps_fuzz PRIVATE pscore)
endif()

install(TARGETS pcap-sentry RUNTIME DESTINATION bin)
