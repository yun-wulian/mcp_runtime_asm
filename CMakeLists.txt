cmake_minimum_required(VERSION 3.20)
project(mcp_runtime_asm LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(MCP_SOURCES
  src/main.cpp
  src/json.cpp
)

add_executable(mcp_runtime_asm ${MCP_SOURCES})
add_executable(mcp_runtime_asm_next ${MCP_SOURCES})

foreach(target mcp_runtime_asm mcp_runtime_asm_next)
  target_include_directories(${target} PRIVATE src)
  target_compile_definitions(${target} PRIVATE NOMINMAX)
  target_link_libraries(${target} PRIVATE Advapi32)
endforeach()

find_path(CAPSTONE_INCLUDE_DIR capstone/capstone.h PATHS ENV CAPSTONE_DIR PATH_SUFFIXES include)
find_library(CAPSTONE_LIBRARY NAMES capstone PATHS ENV CAPSTONE_DIR PATH_SUFFIXES lib)

if (CAPSTONE_INCLUDE_DIR AND CAPSTONE_LIBRARY)
  foreach(target mcp_runtime_asm mcp_runtime_asm_next)
    target_include_directories(${target} PRIVATE ${CAPSTONE_INCLUDE_DIR})
    target_link_libraries(${target} PRIVATE ${CAPSTONE_LIBRARY})
    target_compile_definitions(${target} PRIVATE HAVE_CAPSTONE=1)
  endforeach()
else()
  foreach(target mcp_runtime_asm mcp_runtime_asm_next)
    target_compile_definitions(${target} PRIVATE HAVE_CAPSTONE=0)
  endforeach()
endif()
