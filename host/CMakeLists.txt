# Host build of the portable modules and their tests. Picks files up by glob, so adding a source or a test needs no
# edit here:
#   components/*/include/   public headers
#   components/*/src/*.c    module sources
#   host/tests/*_test.c     one executable and one ctest entry each (helpers: host/tests/*.h)
#   sim/test_*.py           one ctest entry each (Python 3, standard library only)
#   e2e/                    the gateway as a shared library and the end-to-end test that drives it from Python
# Set the environment variable POCKET_CELL_ASAN=1 before configuring to build with AddressSanitizer.
cmake_minimum_required(VERSION 3.20)
project(pocket_cell_host C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
enable_testing()

get_filename_component(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)

add_library(cell_options INTERFACE)
if(MSVC)
    target_compile_options(cell_options INTERFACE /W4 /WX /utf-8)
    target_compile_definitions(cell_options INTERFACE _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(cell_options INTERFACE
        -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wstrict-prototypes -Werror)
endif()

if("$ENV{POCKET_CELL_ASAN}" STREQUAL "1")
    if(MSVC)
        target_compile_options(cell_options INTERFACE /fsanitize=address)
    else()
        target_compile_options(cell_options INTERFACE -fsanitize=address,undefined -fno-sanitize-recover=all)
        target_link_options(cell_options INTERFACE -fsanitize=address,undefined)
    endif()
endif()

file(GLOB MODULE_INCLUDES CONFIGURE_DEPENDS LIST_DIRECTORIES true "${REPO_ROOT}/components/*/include")
file(GLOB MODULE_SOURCES CONFIGURE_DEPENDS "${REPO_ROOT}/components/*/src/*.c")
target_include_directories(cell_options INTERFACE ${MODULE_INCLUDES})

if(MODULE_SOURCES)
    add_library(cell_modules STATIC ${MODULE_SOURCES})
    target_link_libraries(cell_modules PUBLIC cell_options)
    set(MODULE_TARGET cell_modules)
else()
    set(MODULE_TARGET cell_options)
endif()

file(GLOB HOST_TESTS CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/tests/*_test.c")
foreach(test_source IN LISTS HOST_TESTS)
    get_filename_component(test_name "${test_source}" NAME_WE)
    add_executable(${test_name} "${test_source}")
    target_include_directories(${test_name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tests")
    target_link_libraries(${test_name} PRIVATE ${MODULE_TARGET})
    add_test(NAME ${test_name} COMMAND ${test_name})
    set_tests_properties(${test_name} PROPERTIES TIMEOUT 300)
endforeach()

file(GLOB SIM_TESTS CONFIGURE_DEPENDS "${REPO_ROOT}/sim/test_*.py")
if(SIM_TESTS)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    foreach(sim_test IN LISTS SIM_TESTS)
        get_filename_component(sim_name "${sim_test}" NAME_WE)
        add_test(NAME sim_${sim_name} COMMAND Python3::Interpreter -B "${sim_test}" WORKING_DIRECTORY "${REPO_ROOT}/sim")
        set_tests_properties(sim_${sim_name} PROPERTIES TIMEOUT 300)
    endforeach()
endif()

# End to end. Not under AddressSanitizer: an unsanitized Python cannot load a sanitized library without preloading the
# runtime. The C tests cover the gateway there.
if("$ENV{POCKET_CELL_ASAN}" STREQUAL "1")
    message(STATUS "AddressSanitizer build: the end-to-end test is not registered")
else()
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_library(cg_e2e_shim SHARED e2e/cg_e2e_shim.c)
    target_link_libraries(cg_e2e_shim PRIVATE cell_modules)
    add_test(NAME e2e_call COMMAND Python3::Interpreter -B "${CMAKE_CURRENT_SOURCE_DIR}/e2e/test_e2e.py"
             "$<TARGET_FILE:cg_e2e_shim>")
    set_tests_properties(e2e_call PROPERTIES TIMEOUT 300)
endif()
