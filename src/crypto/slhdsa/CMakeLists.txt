# Vendored SLH-DSA (FIPS 205), SHA2 parameter sets only. See README.md.
add_library(slhdsa STATIC EXCLUDE_FROM_ALL
  slh_dsa.c
  slh_sha2.c
  sha2_256.c
  sha2_512.c
)
target_include_directories(slhdsa PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
set_target_properties(slhdsa PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
