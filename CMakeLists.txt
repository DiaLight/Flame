cmake_minimum_required(VERSION 3.25)
project(flame)

set(CMAKE_CXX_STANDARD 23)

option(NO_VCRUNTIME "Will remove dependency on VCRUNTIME*.dll")
if(NO_VCRUNTIME)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

option(USE_CONFIGURE_DATE "Add configure date marker in output build")
set(DK2_DIR "" CACHE PATH "Dungeon Keeper 2 directory (original game files for the build, comfortable development)")
option(DK2_OPENGL "Experimental try to replace render engine from directx6 to opengl" OFF)

message(STATUS "CMAKE_SYSTEM_VERSION: ${CMAKE_SYSTEM_VERSION}")
message(STATUS "CMAKE_RC_COMPILER: ${CMAKE_RC_COMPILER}")
message(STATUS "CMAKE_CXX_COMPILER: ${CMAKE_CXX_COMPILER}")

# force using python through venv
if(EXISTS ${CMAKE_CURRENT_LIST_DIR}/.venv/Scripts/python.exe)
  set(Python3_EXECUTABLE "${CMAKE_CURRENT_LIST_DIR}/.venv/Scripts/python.exe")
  # test for capstone package installed
  execute_process(COMMAND ${Python3_EXECUTABLE} -c "import capstone" RESULT_VARIABLE EXIT_CODE OUTPUT_QUIET)
else ()
  # create venv
  find_package(Python3 COMPONENTS Interpreter REQUIRED)
  execute_process(COMMAND_ECHO STDOUT COMMAND ${Python3_EXECUTABLE} -m venv ${CMAKE_CURRENT_LIST_DIR}/.venv )
  set(Python3_EXECUTABLE "${CMAKE_CURRENT_LIST_DIR}/.venv/Scripts/python.exe")
  set(EXIT_CODE 1)
endif ()
if(${EXIT_CODE} EQUAL 1)  # not installed
  execute_process(COMMAND_ECHO STDOUT COMMAND ${Python3_EXECUTABLE} -m pip install -U pip wheel )
  execute_process(COMMAND_ECHO STDOUT COMMAND ${Python3_EXECUTABLE} -m pip install -r ${CMAKE_CURRENT_LIST_DIR}/requirements.txt )
endif ()
message(STATUS "Python3 found: ${Python3_EXECUTABLE}")

find_package(Python3 COMPONENTS Interpreter REQUIRED)

find_package(Git REQUIRED)
message(STATUS "Git found: ${GIT_EXECUTABLE}")

# the commit's SHA1, and whether the building workspace was dirty or not
execute_process(COMMAND
        "${GIT_EXECUTABLE}" describe --match=NeVeRmAtCh --always --abbrev=40 --dirty
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        OUTPUT_VARIABLE GIT_SHA1
        ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)
execute_process(COMMAND
        "${GIT_EXECUTABLE}" describe --match=NeVeRmAtCh --always --abbrev=7 --dirty
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        OUTPUT_VARIABLE GIT_SHORT_SHA1
        ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)

# the date of the commit
execute_process(COMMAND
        "${GIT_EXECUTABLE}" log -1 --format=%ad --date=local
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        OUTPUT_VARIABLE GIT_DATE
        ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)

# the subject of the commit
execute_process(COMMAND
        "${GIT_EXECUTABLE}" log -1 --format=%s
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        OUTPUT_VARIABLE GIT_COMMIT_SUBJECT
        ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)

message(STATUS "GIT_SHA1: ${GIT_SHA1}")
message(STATUS "GIT_DATE: ${GIT_DATE}")
message(STATUS "GIT_COMMIT_SUBJECT: ${GIT_COMMIT_SUBJECT}")

if(USE_CONFIGURE_DATE)
  string(TIMESTAMP CONFIGURE_DATE "%y%m%d")
endif ()

include(resources/CMakeLists.txt)

set(OUTPUT_VERSION "${VER_PRODUCT_NUMBER}.${VER_PRODUCT_VERSION}.${VER_BUILD_NUMBER}")
if(CONFIGURE_DATE)
  string(APPEND OUTPUT_VERSION "-${CONFIGURE_DATE}")
endif ()

# Original game file needed by the build: from the local installation (DK2_DIR) or from the source tree
function(find_dk2_file OUT_VAR FILE_NAME SOURCE_TREE_FILE)
  if(DK2_DIR AND EXISTS "${DK2_DIR}/${FILE_NAME}")
    file(TO_CMAKE_PATH "${DK2_DIR}/${FILE_NAME}" FOUND_FILE)
  elseif(EXISTS "${SOURCE_TREE_FILE}")
    set(FOUND_FILE "${SOURCE_TREE_FILE}")
  else()
    message(FATAL_ERROR "The build needs ${FILE_NAME} of the original game. It is not found in:\n"
            "  DK2_DIR=\"${DK2_DIR}\"\n"
            "  \"${SOURCE_TREE_FILE}\"\n"
            "Pass the directory of the installed game: -DDK2_DIR=\"<Dungeon Keeper2 dir>\"")
  endif()
  message(STATUS "${FILE_NAME}: ${FOUND_FILE}")
  set(${OUT_VAR} "${FOUND_FILE}" PARENT_SCOPE)
endfunction()

add_subdirectory(mapping)
add_subdirectory(tools)
add_subdirectory(libs)
add_subdirectory(src)

if(DK2_DIR)
  message(STATUS "Dungeon Keeper 2 directory: ${DK2_DIR}")
  if(NOT EXISTS "${DK2_DIR}/DKII-DX.EXE")
    message(FATAL_ERROR "\"${DK2_DIR}/DKII-DX.EXE\" is not found")
  endif()
  set(PDB_COPY_COMMANDS)
  if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    set(PDB_COPY_COMMANDS
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
            $<TARGET_PDB_FILE:flame> "${DK2_DIR}/flame/Flame.pdb"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
            $<TARGET_PDB_FILE:dkii_dll_stub> "${DK2_DIR}/flame/DKII.pdb"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
            $<TARGET_PDB_FILE:flame_loader> "${DK2_DIR}/flame/PATCH.pdb"
    )
  endif()
  add_custom_target(flame_dev
          DEPENDS flame dkii_dll_stub flame_loader
          COMMAND ${CMAKE_COMMAND} -E copy_if_different
          $<TARGET_FILE:flame> "${DK2_DIR}/flame/Flame.dll"
          COMMAND ${CMAKE_COMMAND} -E copy_if_different
          $<TARGET_FILE:dkii_dll_stub> "${DK2_DIR}/flame/DKII.dll"
          COMMAND ${CMAKE_COMMAND} -E copy_if_different
          $<TARGET_FILE:flame_loader> "${DK2_DIR}/PATCH.dll"
          ${PDB_COPY_COMMANDS}
  )
endif()

set(OUTPUT_SUFFIX)
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
  set(OUTPUT_SUFFIX "-debug")
endif ()
add_custom_target(get_artifact_name
        COMMAND ${CMAKE_COMMAND} -E echo "Flame-${OUTPUT_VERSION}${OUTPUT_SUFFIX}" >> ${CMAKE_CURRENT_BINARY_DIR}/artifact_name.txt
        WORKING_DIRECTORY ${CMAKE_INSTALL_PREFIX}
)

set(Python_EXECUTABLE "")  # disable warning: Manually-specified variables were not used by the project
