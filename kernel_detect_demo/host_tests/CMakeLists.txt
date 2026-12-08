cmake_minimum_required(VERSION 3.22)
project(kernel_detect_host_tests CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(parser_tests
    parser_tests.cpp
    ../app/src/main/cpp/parsers.cpp
    ../app/src/main/cpp/model.cpp
    ../app/src/main/cpp/rules.cpp
    ../app/src/main/cpp/json_writer.cpp
)

target_include_directories(parser_tests PRIVATE ../app/src/main/cpp)
