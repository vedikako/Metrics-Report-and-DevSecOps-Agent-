cmake_minimum_required(VERSION 3.16)
project(incedo LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(MSVC)
  add_compile_options(/W3 /utf-8)
else()
  add_compile_options(-Wall -Wextra)
endif()

find_package(CURL REQUIRED)

add_library(cjson STATIC third_party/cJSON/cJSON.c)
target_include_directories(cjson PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/third_party/cJSON")
target_compile_definitions(cjson PUBLIC CJSON_HIDE_SYMBOLS)
if(NOT MSVC)
  target_link_libraries(cjson PUBLIC m)
endif()

add_library(shared STATIC
  shared/src/config.c
  shared/src/json_util.c
  shared/src/log.c
  shared/src/llm.c
  shared/src/llm_mock.c
  shared/src/llm_openai_compat.c
)
target_include_directories(shared
  PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/shared/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/cJSON"
  PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/shared/src"
)
target_link_libraries(shared PUBLIC cjson CURL::libcurl)

add_executable(metricsctl modules/metrics/src/cli.c)
target_link_libraries(metricsctl PRIVATE shared)

add_executable(secagent modules/secagent/src/main.c)
target_link_libraries(secagent PRIVATE shared)

enable_testing()

add_executable(test_llm_retry tests/test_llm_retry.c)
target_include_directories(test_llm_retry PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/tests"
  "${CMAKE_CURRENT_SOURCE_DIR}/shared/include"
  "${CMAKE_CURRENT_SOURCE_DIR}/third_party/cJSON"
)
target_link_libraries(test_llm_retry PRIVATE shared)

add_test(
  NAME llm_retry
  COMMAND test_llm_retry "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/llm"
)
