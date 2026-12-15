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

set(METRICS_CORE_SOURCES
  modules/metrics/src/os_util.c
  modules/metrics/src/rate.c
  modules/metrics/src/csv_store.c
  modules/metrics/src/proc_parse.c
  modules/metrics/src/process_match.c
  modules/metrics/src/chart_svg.c
  modules/metrics/src/report_html.c
  modules/metrics/src/report_md.c
  modules/metrics/src/anomaly.c
  modules/metrics/src/summary.c
  modules/metrics/src/explain.c
  modules/metrics/src/analyze.c
  modules/metrics/src/session.c
  modules/metrics/src/probe.c
  modules/metrics/src/meta_units.c
  modules/metrics/src/collector_replay.c
)
if(WIN32)
  list(APPEND METRICS_CORE_SOURCES modules/metrics/src/collector_windows.c)
else()
  list(APPEND METRICS_CORE_SOURCES modules/metrics/src/collector_linux.c)
endif()

add_library(metrics_core STATIC ${METRICS_CORE_SOURCES})
target_include_directories(metrics_core PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/modules/metrics/include"
  "${CMAKE_CURRENT_SOURCE_DIR}/shared/include"
  "${CMAKE_CURRENT_SOURCE_DIR}/third_party/cJSON")
if(WIN32)
  target_compile_definitions(metrics_core PRIVATE _WIN32_WINNT=0x0601)
  target_link_libraries(metrics_core PUBLIC shared iphlpapi ws2_32 psapi pdh)
  if(NOT MSVC)
    target_link_libraries(metrics_core PUBLIC m)
  endif()
else()
  find_package(Threads REQUIRED)
  target_compile_definitions(metrics_core PRIVATE _POSIX_C_SOURCE=200809L)
  target_link_libraries(metrics_core PUBLIC shared Threads::Threads m)
endif()

add_executable(gen_demo_csv tests/tools/gen_demo_csv.c)
target_include_directories(gen_demo_csv PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/modules/metrics/include")

add_executable(metricsctl modules/metrics/src/cli.c)
target_include_directories(metricsctl PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/modules/metrics/include")
target_link_libraries(metricsctl PRIVATE metrics_core)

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

add_executable(test_csv_roundtrip
  tests/test_csv_roundtrip.c
  modules/metrics/src/csv_store.c)
target_include_directories(test_csv_roundtrip PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/tests"
  "${CMAKE_CURRENT_SOURCE_DIR}/modules/metrics/include")
add_test(NAME csv_roundtrip COMMAND test_csv_roundtrip)

add_executable(test_rate_wrap
  tests/test_rate_wrap.c
  modules/metrics/src/rate.c)
target_include_directories(test_rate_wrap PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/tests"
  "${CMAKE_CURRENT_SOURCE_DIR}/modules/metrics/include")
add_test(NAME rate_wrap COMMAND test_rate_wrap)

add_executable(test_proc_parse
  tests/test_proc_parse.c
  modules/metrics/src/proc_parse.c)
target_include_directories(test_proc_parse PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/tests"
  "${CMAKE_CURRENT_SOURCE_DIR}/modules/metrics/include")
add_test(
  NAME proc_parse
  COMMAND test_proc_parse "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/proc"
)

add_executable(test_meta_units
  tests/test_meta_units.c
  modules/metrics/src/meta_units.c)
target_include_directories(test_meta_units PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/tests"
  "${CMAKE_CURRENT_SOURCE_DIR}/modules/metrics/include")
add_test(NAME meta_units COMMAND test_meta_units)

add_executable(test_anomaly tests/test_anomaly.c)
target_include_directories(test_anomaly PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/tests"
  "${CMAKE_CURRENT_SOURCE_DIR}/modules/metrics/include"
  "${CMAKE_CURRENT_SOURCE_DIR}/shared/include"
  "${CMAKE_CURRENT_SOURCE_DIR}/third_party/cJSON")
target_link_libraries(test_anomaly PRIVATE metrics_core)
add_test(NAME anomaly COMMAND test_anomaly "${CMAKE_CURRENT_SOURCE_DIR}")

add_executable(test_replay_map tests/test_replay_map.c)
target_include_directories(test_replay_map PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/tests"
  "${CMAKE_CURRENT_SOURCE_DIR}/modules/metrics/include")
target_link_libraries(test_replay_map PRIVATE metrics_core)
add_test(NAME replay_map COMMAND test_replay_map "${CMAKE_CURRENT_SOURCE_DIR}")

add_executable(test_replay_golden tests/test_replay_golden.c)
target_include_directories(test_replay_golden PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/tests"
  "${CMAKE_CURRENT_SOURCE_DIR}/modules/metrics/include"
  "${CMAKE_CURRENT_SOURCE_DIR}/third_party/cJSON")
target_link_libraries(test_replay_golden PRIVATE metrics_core)
add_test(
  NAME replay_golden
  COMMAND test_replay_golden
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_BINARY_DIR}/replay-golden-out")
set_tests_properties(replay_golden PROPERTIES
  WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
  ENVIRONMENT "LLM_PROVIDER=mock")
