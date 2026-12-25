cmake_minimum_required(VERSION 3.16)
project(leanroot VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

include(GNUInstallDirs)
enable_testing()

option(LEANROOT_BUILD_CLI "Build leanroot CLI and static loader (Linux only)" ON)
option(LEANROOT_BUILD_TESTS "Build unit tests" ON)

set(LEANROOT_WARN_FLAGS -Wall -Wextra -Werror)

# Host-neutral core library (builds on Linux and macOS)
file(GLOB LEANROOT_CORE_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/core/*.c")
add_library(leanrootcore STATIC ${LEANROOT_CORE_SOURCES})
target_include_directories(leanrootcore
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_compile_options(leanrootcore PRIVATE ${LEANROOT_WARN_FLAGS})

if(LEANROOT_BUILD_TESTS)
  add_executable(test_fakeid tests/unit/test_fakeid.c)
  target_link_libraries(test_fakeid PRIVATE leanrootcore)
  target_compile_options(test_fakeid PRIVATE ${LEANROOT_WARN_FLAGS})
  add_test(NAME test_fakeid COMMAND test_fakeid)

  add_executable(test_ipctab tests/unit/test_ipctab.c)
  target_link_libraries(test_ipctab PRIVATE leanrootcore)
  target_compile_options(test_ipctab PRIVATE ${LEANROOT_WARN_FLAGS})
  add_test(NAME test_ipctab COMMAND test_ipctab)

  find_package(Threads REQUIRED)
  add_executable(test_rtnl tests/unit/test_rtnl.c)
  target_link_libraries(test_rtnl PRIVATE leanrootcore Threads::Threads)
  target_compile_options(test_rtnl PRIVATE ${LEANROOT_WARN_FLAGS})
  add_test(NAME test_rtnl COMMAND test_rtnl)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  file(GLOB LEANROOT_ENGINE_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/*.c")
  add_library(leanroot STATIC ${LEANROOT_ENGINE_SOURCES} src/cli/cli.c)
  target_include_directories(leanroot
    PUBLIC
      $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
      $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/src/engine
  )
  target_link_libraries(leanroot PUBLIC leanrootcore)
  target_compile_options(leanroot PRIVATE ${LEANROOT_WARN_FLAGS})

  if(LEANROOT_BUILD_CLI)
    add_executable(leanroot-cli src/cli/main.c)
    set_target_properties(leanroot-cli PROPERTIES OUTPUT_NAME leanroot)
    target_include_directories(leanroot-cli PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/engine)
    target_link_libraries(leanroot-cli PRIVATE leanroot)
    target_compile_options(leanroot-cli PRIVATE ${LEANROOT_WARN_FLAGS})

    add_custom_command(
      OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/leanroot-loader"
      COMMAND ${CMAKE_C_COMPILER} -static -nostdlib -fno-builtin -O2 -Wall -Wextra -Werror
              -Wl,-Ttext-segment=0x2000000000 -Wl,-z,max-page-size=16384
              -o "${CMAKE_CURRENT_BINARY_DIR}/leanroot-loader"
              "${CMAKE_CURRENT_SOURCE_DIR}/src/loader/loader.c"
      DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/loader/loader.c"
      COMMENT "Building static nostdlib leanroot-loader"
    )
    add_custom_target(leanroot-loader-bin ALL DEPENDS "${CMAKE_CURRENT_BINARY_DIR}/leanroot-loader")
    install(TARGETS leanroot-cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(PROGRAMS "${CMAKE_CURRENT_BINARY_DIR}/leanroot-loader" DESTINATION ${CMAKE_INSTALL_BINDIR})
  endif()

  if(LEANROOT_BUILD_TESTS)
    foreach(t
      test_path
      test_cli_procstat
      test_l2s
      test_cow
      test_mounts
      test_scratch
      test_unixsock
      test_procfd
      test_qemu
      test_ipcd
      test_gptrace
      test_api
    )
      add_executable(${t} "tests/unit/${t}.c")
      target_include_directories(${t} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/engine)
      target_link_libraries(${t} PRIVATE leanroot)
      target_compile_options(${t} PRIVATE ${LEANROOT_WARN_FLAGS})
      add_test(NAME ${t} COMMAND ${t})
    endforeach()
  endif()

  configure_file(leanroot.pc.in "${CMAKE_CURRENT_BINARY_DIR}/leanroot.pc" @ONLY)
  install(TARGETS leanroot leanrootcore ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES "${CMAKE_CURRENT_BINARY_DIR}/leanroot.pc" DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig")
else()
  install(TARGETS leanrootcore ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()

install(DIRECTORY include/leanroot DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
