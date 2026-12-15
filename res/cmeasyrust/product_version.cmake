# CMEasyRust: the CM product version for the CMake side of the build
# (owner 2026-12-13).
#
# res/cmeasyrust/version.txt is the single source of the version CMEasyRust is
# distributed under; src/cm_bridge/product_version.rs describes it. This file
# gives it to the Flutter runner: flutter/windows/runner/CMakeLists.txt calls
# cm_product_version_for_runner(), which defines the CM_* macros Runner.rc
# takes its file version and its Comments from. The product version of the
# runner is not touched: FLUTTER_VERSION* stay what the Flutter tool made of
# pubspec.yaml, because the Flutter side reads the product version back at
# run time.
#
# A text that is not a canonical CM version of this upstream release stops
# the configuration. The grammar is the one of product_version.rs and
# check-version.py: four decimal parts 0..65535 without leading zeros, joined
# by dots, with at most one LF or CRLF at the end and nothing else. The
# fourth part is 1000 + the CM revision, so above 1000.

set(CM_PRODUCT_VERSION_FILE "${CMAKE_CURRENT_LIST_DIR}/version.txt")

# Reads the version of <file> into <prefix> (the text) and <prefix>_MAJOR,
# <prefix>_MINOR, <prefix>_PATCH, <prefix>_REVISION of the caller.
function(cm_read_product_version file prefix)
  if(NOT EXISTS "${file}")
    message(FATAL_ERROR "CMEasyRust: ${file} is missing")
  endif()
  # The bytes as they are: a text read would hide a line end, a NUL or a BOM.
  file(READ "${file}" hex HEX)
  if(NOT "${hex}" MATCHES "^(3[0-9])+(2e(3[0-9])+)*(0d0a|0a)?$")
    message(FATAL_ERROR "CMEasyRust: ${file}: only digits and dots make a version")
  endif()
  string(REGEX REPLACE "(0d0a|0a)$" "" hex "${hex}")
  set(text "")
  string(LENGTH "${hex}" length)
  set(at 0)
  while(at LESS length)
    string(SUBSTRING "${hex}" ${at} 2 byte)
    if("${byte}" STREQUAL "2e")
      string(APPEND text ".")
    else()
      string(SUBSTRING "${byte}" 1 1 digit)
      string(APPEND text "${digit}")
    endif()
    math(EXPR at "${at} + 2")
  endwhile()
  if(NOT "${text}" MATCHES "^([0-9]+)\\.([0-9]+)\\.([0-9]+)\\.([0-9]+)$")
    message(FATAL_ERROR "CMEasyRust: ${file}: '${text}' does not have four parts")
  endif()
  set(parts "${CMAKE_MATCH_1}" "${CMAKE_MATCH_2}" "${CMAKE_MATCH_3}" "${CMAKE_MATCH_4}")
  foreach(part IN LISTS parts)
    string(LENGTH "${part}" digits)
    if("${part}" MATCHES "^0[0-9]")
      message(FATAL_ERROR "CMEasyRust: ${file}: '${text}' has a part with a leading zero")
    endif()
    if("${digits}" GREATER 5 OR "${part}" GREATER 65535)
      message(FATAL_ERROR "CMEasyRust: ${file}: '${text}' has a part above 65535")
    endif()
  endforeach()
  list(GET parts 0 major)
  list(GET parts 1 minor)
  list(GET parts 2 patch)
  list(GET parts 3 revision)
  set(${prefix} "${text}" PARENT_SCOPE)
  set(${prefix}_MAJOR "${major}" PARENT_SCOPE)
  set(${prefix}_MINOR "${minor}" PARENT_SCOPE)
  set(${prefix}_PATCH "${patch}" PARENT_SCOPE)
  set(${prefix}_REVISION "${revision}" PARENT_SCOPE)
endfunction()

# For flutter/windows/runner/CMakeLists.txt: gives <target> the macros of
# Runner.rc
#   CM_FILE_VERSION and CM_FILE_VERSION_MAJOR, _MINOR, _PATCH, _REVISION
#     the CM product version, for the file version;
#   CM_UPSTREAM_VERSION and CM_UPSTREAM_BUILD
#     the upstream release and its Flutter build number, for Comments,
# the latter two from the version the Flutter tool hands over (X.Y.Z+N of
# pubspec.yaml), the same one that stays the product version. A Flutter
# version of another shape, or a product version of another upstream release,
# stops the configuration, and a change of version.txt runs it again.
function(cm_product_version_for_runner target)
  cm_read_product_version("${CM_PRODUCT_VERSION_FILE}" product)
  if(NOT product_REVISION GREATER 1000)
    message(FATAL_ERROR
      "CMEasyRust: ${CM_PRODUCT_VERSION_FILE}: '${product}': the fourth part is "
      "1000 + the CM revision, which starts at 1")
  endif()
  if(NOT "${FLUTTER_VERSION}" MATCHES "^([0-9]+)\\.([0-9]+)\\.([0-9]+)\\+([0-9]+)$")
    message(FATAL_ERROR
      "CMEasyRust: the Flutter version '${FLUTTER_VERSION}' is not X.Y.Z+N, "
      "the version of flutter/pubspec.yaml")
  endif()
  set(numbers "${CMAKE_MATCH_1}" "${CMAKE_MATCH_2}" "${CMAKE_MATCH_3}" "${CMAKE_MATCH_4}")
  set(upstream "${CMAKE_MATCH_1}.${CMAKE_MATCH_2}.${CMAKE_MATCH_3}")
  set(build "${CMAKE_MATCH_4}")
  foreach(number IN LISTS numbers)
    string(LENGTH "${number}" digits)
    if("${number}" MATCHES "^0[0-9]" OR "${digits}" GREATER 5 OR "${number}" GREATER 65535)
      message(FATAL_ERROR
        "CMEasyRust: the Flutter version '${FLUTTER_VERSION}' has a number that "
        "is not 0..65535 without a leading zero")
    endif()
  endforeach()
  set(parts "${FLUTTER_VERSION_MAJOR}.${FLUTTER_VERSION_MINOR}.${FLUTTER_VERSION_PATCH}+${FLUTTER_VERSION_BUILD}")
  if(NOT "${parts}" STREQUAL "${FLUTTER_VERSION}")
    message(FATAL_ERROR
      "CMEasyRust: the Flutter version '${FLUTTER_VERSION}' and its parts "
      "'${parts}' differ")
  endif()
  if(NOT "${upstream}" STREQUAL "${product_MAJOR}.${product_MINOR}.${product_PATCH}")
    message(FATAL_ERROR
      "CMEasyRust: ${CM_PRODUCT_VERSION_FILE}: '${product}' is not a revision of "
      "the upstream version '${upstream}' of pubspec.yaml ('${FLUTTER_VERSION}')")
  endif()
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CM_PRODUCT_VERSION_FILE}")
  message(STATUS "CMEasyRust: file version ${product}, product version ${FLUTTER_VERSION} (upstream)")
  target_compile_definitions(${target} PRIVATE
    "CM_FILE_VERSION=\"${product}\""
    "CM_FILE_VERSION_MAJOR=${product_MAJOR}"
    "CM_FILE_VERSION_MINOR=${product_MINOR}"
    "CM_FILE_VERSION_PATCH=${product_PATCH}"
    "CM_FILE_VERSION_REVISION=${product_REVISION}"
    "CM_UPSTREAM_VERSION=\"${upstream}\""
    "CM_UPSTREAM_BUILD=\"${build}\"")
endfunction()
