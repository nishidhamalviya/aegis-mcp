cmake_minimum_required(VERSION 3.22)
project(cpp_sandbox LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SECCOMP REQUIRED IMPORTED_TARGET libseccomp>=2.5)

find_package(nlohmann_json 3.10.5 REQUIRED)

add_executable(sandbox src/main.cpp src/policy.cpp src/namespaces.cpp
                       src/filesystem.cpp src/limits.cpp src/config.cpp)
target_include_directories(sandbox PRIVATE include)
target_link_libraries(sandbox PRIVATE nlohmann_json::nlohmann_json)
add_executable(deny_features tests/deny_features.cpp)
foreach(t sandbox deny_features)
  target_compile_options(${t} PRIVATE -Wall -Wextra)
  target_link_libraries(${t} PRIVATE PkgConfig::SECCOMP)
endforeach()

add_executable(net_check tests/net_check.cpp src/namespaces.cpp)
target_include_directories(net_check PRIVATE include)
target_compile_options(net_check PRIVATE -Wall -Wextra)
add_executable(ns_check tests/ns_check.cpp src/namespaces.cpp)
target_include_directories(ns_check PRIVATE include)
target_compile_options(ns_check PRIVATE -Wall -Wextra)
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

# Namespace setup: PID identity, mount propagation, ID mapping.
foreach(mode best_effort strict)
  set(flag "")
  if(mode STREQUAL "best_effort")
    set(flag --best-effort)
  endif()
  add_test(NAME mount_private_fail_${mode} COMMAND ${check} 3 "[ns] REJECTED: cannot make mounts private"
           ${deny} mount-private ${app} ${flag})
  add_test(NAME idmap_fail_${mode} COMMAND ${check} 3 "[ns] REJECTED: UID/GID mapping failed"
           ${deny} idmap ${app} ${flag})
  set_tests_properties(mount_private_fail_${mode} idmap_fail_${mode} PROPERTIES TIMEOUT 30)
endforeach()
# The worker checks its PID namespace before Landlock, so both modes reach it.
add_test(NAME pid_fake_best_effort COMMAND ${check} 2 "[ns] REJECTED: pid namespace"
         ${deny} pidns-fake ${app} --best-effort)
add_test(NAME pid_fake_strict COMMAND ${check} 2 "[ns] REJECTED: pid namespace" ${deny} pidns-fake ${app})
set_tests_properties(pid_fake_best_effort pid_fake_strict PROPERTIES TIMEOUT 30)
foreach(which id-maps mount-private pid-identity read-link put)
  string(REPLACE "-" "_" name ${which})
  add_test(NAME ns_${name} COMMAND ns_check ${which})
  set_tests_properties(ns_${name} PROPERTIES SKIP_RETURN_CODE 3 TIMEOUT 30)
endforeach()

# Unverified namespaces are rejected; genuine creation failure is tolerated.
foreach(kind userns mntns)
  add_test(NAME ${kind}_fake_strict COMMAND ${check} 3 "UNVERIFIED+[ns] REJECTED: user or mount"
           ${deny} ${kind}-fake ${app})
  add_test(NAME ${kind}_fake_best_effort COMMAND ${check} 3 "UNVERIFIED+[ns] REJECTED: user or mount"
           ${deny} ${kind}-fake ${app} --best-effort)
  set_tests_properties(${kind}_fake_strict ${kind}_fake_best_effort PROPERTIES TIMEOUT 30)
endforeach()
add_test(NAME mntns_fail_strict COMMAND ${check} 3 "[ns] REJECTED: strict mode" ${deny} mntns ${app})
add_test(NAME mntns_fail_best_effort COMMAND ${check} 0 "mnt UNAVAILABLE+ALLOWED getpid"
         ${deny} mntns ${app} --best-effort)
set_tests_properties(mntns_fail_strict mntns_fail_best_effort PROPERTIES TIMEOUT 30)

# Each network layer on its own: real connection attempts, then raw syscalls.
add_executable(net_access tests/net_access.cpp src/namespaces.cpp src/policy.cpp)
target_include_directories(net_access PRIVATE include)
target_compile_options(net_access PRIVATE -Wall -Wextra)
target_link_libraries(net_access PRIVATE PkgConfig::SECCOMP)
foreach(layer namespace seccomp)
  add_test(NAME net_access_${layer} COMMAND net_access ${layer})
  set_tests_properties(net_access_${layer} PROPERTIES SKIP_RETURN_CODE 3 TIMEOUT 30)
endforeach()

# Verification failures at each boundary, in both modes.
foreach(mode best_effort strict)
  set(flag "")
  if(mode STREQUAL "best_effort")
    set(flag --best-effort)
  endif()
  add_test(NAME net_id_unreadable_${mode}
           COMMAND ${check} 3 "[net] REJECTED: cannot read the original" ${deny} netns-id ${app} ${flag})
  add_test(NAME stdin_unverified_${mode}
           COMMAND ${check} 3 "[io] REJECTED: unsafe standard stream"
           sh -c "exec \"$@\" </dev/zero" sh ${deny} stdin-fake ${app} ${flag})
  set_tests_properties(net_id_unreadable_${mode} stdin_unverified_${mode} PROPERTIES TIMEOUT 30)
endforeach()
# Strict mode on a host without Landlock stops later, so this boundary needs best effort.
add_test(NAME net_worker_unverified
         COMMAND ${check} 3 "[net] REJECTED: worker is not network-isolated"
         ${deny} netns-inspect ${app} --best-effort)
set_tests_properties(net_worker_unverified PROPERTIES TIMEOUT 30)

# JSON policy: validation, enforcement of directories and limits, and whole runs.
add_executable(test_config tests/test_config.cpp src/config.cpp src/filesystem.cpp)
target_include_directories(test_config PRIVATE include)
target_compile_options(test_config PRIVATE -Wall -Wextra)
target_link_libraries(test_config PRIVATE nlohmann_json::nlohmann_json)
add_executable(limits_check tests/limits_check.cpp src/limits.cpp)
target_include_directories(limits_check PRIVATE include)
target_compile_options(limits_check PRIVATE -Wall -Wextra)
foreach(name parse directories landlock owner-file owner-directory)
  add_test(NAME config_${name} COMMAND test_config ${name})
  set_tests_properties(config_${name} PROPERTIES SKIP_RETURN_CODE 3 TIMEOUT 30)
endforeach()
foreach(name defaults cpu memory processes files file_size hard_limit)
  add_test(NAME limit_${name} COMMAND limits_check ${name})
  set_tests_properties(limit_${name} PROPERTIES SKIP_RETURN_CODE 3 TIMEOUT 30)
endforeach()
foreach(name limits filesystem rejected isolation)
  add_test(NAME config_run_${name}
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/config_run.py
                   ${name} ${app} ${deny} ${CMAKE_CURRENT_SOURCE_DIR}/config/policy.example.json)
  set_tests_properties(config_run_${name} PROPERTIES SKIP_RETURN_CODE 3 TIMEOUT 60)
endforeach()

# ---------------------------------------------------------------------------
# Milestone 4 components: tool request parser, authorizer, event recorder.
# They are tested here and are NOT linked into `sandbox` (execution is not integrated).
#
# Optional sanitizers, applied only to the targets below (never to `sandbox`):
#   cmake -S . -B build-asan -DAEGIS_SANITIZE=address   # AddressSanitizer + UBSan
#   cmake -S . -B build-tsan -DAEGIS_SANITIZE=thread    # ThreadSanitizer
# Release check: cmake -S . -B build-rel -DCMAKE_BUILD_TYPE=Release. The tests use
# CHECK() from tests/test_check.hpp, which does not depend on NDEBUG.
# ---------------------------------------------------------------------------
set(AEGIS_SANITIZE "" CACHE STRING
    "Sanitizer for the Milestone 4 test targets only: address (ASan+UBSan), thread, or empty")
set_property(CACHE AEGIS_SANITIZE PROPERTY STRINGS "" address thread)
if(NOT AEGIS_SANITIZE STREQUAL "" AND NOT AEGIS_SANITIZE STREQUAL "address"
   AND NOT AEGIS_SANITIZE STREQUAL "thread")
  message(FATAL_ERROR "AEGIS_SANITIZE must be empty, address or thread")
endif()

find_package(Threads REQUIRED)

# aegis_m4_test(<ctest name> <target> <timeout seconds> <sources...>)
function(aegis_m4_test test_name target timeout)
  add_executable(${target} ${ARGN})
  target_include_directories(${target} PRIVATE include tests)
  target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
  # Turns misuse of standard containers (for example dereferencing an empty optional)
  # into an abort instead of undefined behavior that might happen to pass.
  target_compile_definitions(${target} PRIVATE _GLIBCXX_ASSERTIONS)
  target_link_libraries(${target} PRIVATE nlohmann_json::nlohmann_json Threads::Threads
                                          ${CMAKE_DL_LIBS})
  if(AEGIS_SANITIZE STREQUAL "address")
    target_compile_options(${target} PRIVATE -fsanitize=address,undefined
                                             -fno-sanitize-recover=undefined -fno-omit-frame-pointer)
    target_link_options(${target} PRIVATE -fsanitize=address,undefined)
  elseif(AEGIS_SANITIZE STREQUAL "thread")
    target_compile_options(${target} PRIVATE -fsanitize=thread -fno-omit-frame-pointer)
    target_link_options(${target} PRIVATE -fsanitize=thread)
  endif()
  add_test(NAME ${test_name} COMMAND ${target})
  set_tests_properties(${test_name} PROPERTIES TIMEOUT ${timeout})
endfunction()

# Security event model, timestamps and serialization.
aegis_m4_test(security_event test_security_event 60
    tests/test_security_event.cpp)

# Security event recorder (safe open, serialized appends, rollback of partial writes).
aegis_m4_test(event_recorder test_event_recorder 240
    tests/test_event_recorder.cpp
    events/event_recorder.cpp
    src/filesystem.cpp)

# Tool request schema validation.
aegis_m4_test(tool_request test_tool_request 60
    tests/test_tool_request.cpp
    src/tool_request.cpp)

# Tool authorization and descriptor-based filesystem capabilities.
aegis_m4_test(tool_authorizer test_tool_authorizer 120
    tests/test_tool_authorizer.cpp
    src/tool_authorizer.cpp
    src/read_capability.cpp
    src/read_executor.cpp
    src/filesystem.cpp)
target_include_directories(test_tool_authorizer PRIVATE src)

# Bounded file-read executor (pread() on a retained ReadGrant descriptor).
aegis_m4_test(read_executor test_read_executor 120
    tests/test_read_executor.cpp
    src/read_executor.cpp
    src/tool_authorizer.cpp
    src/read_capability.cpp
    src/filesystem.cpp)
target_include_directories(test_read_executor PRIVATE src)

# Gateway: the sources shared by the executable and its test.
set(AEGIS_GATEWAY_SOURCES
    src/gateway.cpp
    src/request_registry.cpp
    src/tool_request.cpp
    src/tool_authorizer.cpp
    src/read_capability.cpp
    src/read_executor.cpp
    src/config.cpp
    src/filesystem.cpp
    events/event_recorder.cpp)

# Separate executable: nothing here is linked into `sandbox`.
add_executable(aegis_gateway
    src/gateway_main.cpp
    src/isolated_read_executor.cpp
    src/namespaces.cpp
    src/limits.cpp
    ${AEGIS_GATEWAY_SOURCES})
target_include_directories(aegis_gateway PRIVATE include)
target_compile_options(aegis_gateway PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(aegis_gateway PRIVATE _GLIBCXX_ASSERTIONS)
target_link_libraries(aegis_gateway PRIVATE
    nlohmann_json::nlohmann_json
    Threads::Threads
    PkgConfig::SECCOMP)

# Gateway dispatch, audit ordering and duplicate protection, with injected executors.
aegis_m4_test(gateway test_gateway 90
    tests/test_gateway.cpp
    ${AEGIS_GATEWAY_SOURCES})
target_include_directories(test_gateway PRIVATE src)

add_test(NAME gateway_cli COMMAND ${Python3_EXECUTABLE}
         ${CMAKE_CURRENT_SOURCE_DIR}/tests/gateway_cli.py $<TARGET_FILE:aegis_gateway>)
set_tests_properties(gateway_cli PROPERTIES TIMEOUT 90)

# Kernel-level RESOLVE_NO_XDEV bind-mount boundary test.
aegis_m4_test(mount_boundary test_mount_boundary 30
    tests/test_mount_boundary.cpp)
set_tests_properties(mount_boundary PROPERTIES SKIP_RETURN_CODE 3)

# Empty Landlock ruleset: pathname opens are denied, already-open descriptors still work.
aegis_m4_test(empty_landlock test_empty_landlock 60
    tests/test_empty_landlock.cpp
    src/filesystem.cpp)
set_tests_properties(empty_landlock PROPERTIES SKIP_RETURN_CODE 3)

# CHECK() must stay active under NDEBUG. Always built with -DNDEBUG, in every build type.
aegis_m4_test(check_macro test_check_selftest 30
    tests/test_check_selftest.cpp)
target_compile_definitions(test_check_selftest PRIVATE NDEBUG)
