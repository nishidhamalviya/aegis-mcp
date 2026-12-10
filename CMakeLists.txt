cmake_minimum_required(VERSION 3.22)
project(cpp_sandbox LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SECCOMP REQUIRED IMPORTED_TARGET libseccomp>=2.5)

add_executable(sandbox src/main.cpp src/policy.cpp)
target_include_directories(sandbox PRIVATE include)
target_compile_options(sandbox PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(sandbox PRIVATE PkgConfig::SECCOMP)

enable_testing()
add_test(NAME sandbox_behaviour
         COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_sandbox.sh $<TARGET_FILE:sandbox>)
