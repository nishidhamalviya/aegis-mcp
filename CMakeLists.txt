cmake_minimum_required(VERSION 3.22)
project(cpp_sandbox LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SECCOMP REQUIRED IMPORTED_TARGET libseccomp>=2.5)

add_executable(sandbox src/main.cpp src/policy.cpp src/namespaces.cpp
                       src/filesystem.cpp src/limits.cpp)
target_include_directories(sandbox PRIVATE include)
add_executable(deny_features tests/deny_features.cpp)
foreach(t sandbox deny_features)
  target_compile_options(${t} PRIVATE -Wall -Wextra)
  target_link_libraries(${t} PRIVATE PkgConfig::SECCOMP)
endforeach()

enable_testing()
set(check sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/check.sh)
set(app $<TARGET_FILE:sandbox>)
add_test(NAME strict COMMAND ${check} 0 "landlock ACTIVE" ${app})
add_test(NAME seccomp COMMAND ${check} 0 "BLOCKED clone" ${app} --best-effort)
add_test(NAME cpu_limit_pidns COMMAND ${check} 137 "pid ACTIVE" ${app} --best-effort --cpu-burn)
add_test(NAME cpu_limit_no_pidns COMMAND ${check} 137 "pid UNAVAILABLE"
         $<TARGET_FILE:deny_features> ${app} --best-effort --cpu-burn)
add_test(NAME fails_closed COMMAND ${check} 3 "UNAVAILABLE" $<TARGET_FILE:deny_features> ${app})
add_test(NAME degraded COMMAND ${check} 0 "landlock UNAVAILABLE"
         $<TARGET_FILE:deny_features> ${app} --best-effort)
set_tests_properties(strict cpu_limit_pidns PROPERTIES SKIP_RETURN_CODE 3)
set_tests_properties(strict seccomp cpu_limit_pidns cpu_limit_no_pidns fails_closed degraded PROPERTIES TIMEOUT 20)
