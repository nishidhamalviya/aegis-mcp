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

add_executable(net_check tests/net_check.cpp src/namespaces.cpp)
target_include_directories(net_check PRIVATE include)
target_compile_options(net_check PRIVATE -Wall -Wextra)
add_executable(parent_death tests/parent_death.cpp)
target_include_directories(parent_death PRIVATE include)
target_compile_options(parent_death PRIVATE -Wall -Wextra)
find_package(Python3 REQUIRED COMPONENTS Interpreter)

enable_testing()
set(check sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/check.sh)
set(app $<TARGET_FILE:sandbox>)
set(deny $<TARGET_FILE:deny_features>)
add_test(NAME strict COMMAND ${check} 0 "landlock ACTIVE" ${app})
add_test(NAME seccomp COMMAND ${check} 0 "BLOCKED clone" ${app} --best-effort)
add_test(NAME cpu_limit_pidns COMMAND ${check} 137 "pid ACTIVE" ${app} --best-effort --cpu-burn)
add_test(NAME cpu_limit_no_pidns COMMAND ${check} 137 "pid UNAVAILABLE"
         ${deny} pidns ${app} --best-effort --cpu-burn)
add_test(NAME fails_closed COMMAND ${check} 3 "UNAVAILABLE" ${deny} all ${app})
add_test(NAME degraded COMMAND ${check} 0 "landlock UNAVAILABLE+[net] ACTIVE (verified in worker)"
         ${deny} landlock ${app} --best-effort)

# Mandatory network isolation (simulated failures).
add_test(NAME net_fail_strict COMMAND ${check} 3 "[net] REJECTED" ${deny} netns ${app})
add_test(NAME net_fail_best_effort COMMAND ${check} 3 "[net] REJECTED" ${deny} netns ${app} --best-effort)
add_test(NAME net_fake_strict COMMAND ${check} 3 "net UNVERIFIED+[net] REJECTED" ${deny} netns-fake ${app})
add_test(NAME net_fake_best_effort COMMAND ${check} 3 "net UNVERIFIED+[net] REJECTED"
         ${deny} netns-fake ${app} --best-effort)
add_test(NAME userns_fail_best_effort COMMAND ${check} 3 "[ns] REJECTED: non-root user namespace" ${deny} userns ${app} --best-effort)
add_test(NAME strict_no_landlock COMMAND ${check} 3 "[fs] REJECTED" ${deny} landlock ${app})
add_test(NAME seccomp_unverified COMMAND ${check} 2 "[seccomp] REJECTED"
         ${deny} seccomp-fake ${app} --best-effort)
add_test(NAME stdio_and_fds COMMAND ${Python3_EXECUTABLE}
         ${CMAKE_CURRENT_SOURCE_DIR}/tests/stdio_fds.py ${app})
add_test(NAME net_check COMMAND net_check)
add_test(NAME parent_death COMMAND parent_death)

# Lifecycle: kill a real process at each boundary.
set(life ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/lifecycle.py)
foreach(target top supervisor)
  add_test(NAME lifecycle_${target}_pidns COMMAND ${life} ${target} ${app} --best-effort --cpu-burn)
  add_test(NAME lifecycle_${target}_no_pidns
           COMMAND ${life} ${target} ${deny} pidns ${app} --best-effort --cpu-burn)
  set_tests_properties(lifecycle_${target}_pidns PROPERTIES SKIP_RETURN_CODE 3)
  set_tests_properties(lifecycle_${target}_pidns lifecycle_${target}_no_pidns PROPERTIES TIMEOUT 30)
endforeach()
add_test(NAME pidfd_unavailable COMMAND ${check} 2 "[lifecycle] REJECTED" ${deny} pidfd ${app} --best-effort)
add_test(NAME pdeathsig_unavailable COMMAND ${check} 2 "[lifecycle] REJECTED"
         ${deny} pdeathsig ${app} --best-effort)
set_tests_properties(pidfd_unavailable pdeathsig_unavailable PROPERTIES TIMEOUT 30)
set_tests_properties(strict cpu_limit_pidns userns_fail_best_effort net_check parent_death
                     PROPERTIES SKIP_RETURN_CODE 3)
set_tests_properties(strict seccomp cpu_limit_pidns cpu_limit_no_pidns fails_closed degraded
                     net_fail_strict net_fail_best_effort net_fake_strict net_fake_best_effort
                     userns_fail_best_effort strict_no_landlock seccomp_unverified
                     stdio_and_fds net_check parent_death PROPERTIES TIMEOUT 30)
