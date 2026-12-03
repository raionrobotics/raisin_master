cmake_minimum_required(VERSION 3.15)
# The package takes the folder name, so a copy needs no renaming.
get_filename_component(PACKAGE_NAME ${CMAKE_CURRENT_SOURCE_DIR} NAME)
project(${PACKAGE_NAME})

raisin_find_package(raisin_controller REQUIRED)

add_library(${PROJECT_NAME} SHARED
  src/raisin_heightmap_example_controller/raisin_heightmap_example_controller.cpp)
target_compile_definitions(${PROJECT_NAME} PRIVATE PACKAGE_NAME="${PROJECT_NAME}")
target_include_directories(${PROJECT_NAME}
  PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>)
target_link_libraries(${PROJECT_NAME} raisin_controller raisin_util)

install(
  TARGETS ${PROJECT_NAME}
  EXPORT export_${PROJECT_NAME}
  LIBRARY DESTINATION lib
  ARCHIVE DESTINATION lib
  RUNTIME DESTINATION bin
  INCLUDES DESTINATION include
)
