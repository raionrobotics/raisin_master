cmake_minimum_required(VERSION 3.15)
project(raisin_heightmap_example_controller)

raisin_find_package(raisin_controller REQUIRED)

add_library(${PROJECT_NAME} SHARED src/${PROJECT_NAME}/raisin_heightmap_example_controller.cpp)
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
