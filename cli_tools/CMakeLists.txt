# SPDX-License-Identifier: GPL-3.0-or-later
add_executable(dnsp-tool dnsp-tool.c)
target_compile_features(dnsp-tool PRIVATE c_std_11)
set_target_properties(dnsp-tool PROPERTIES C_EXTENSIONS OFF)
target_link_libraries(dnsp-tool PRIVATE dnsp)

# Developer-only consumer of the public API. No install rules or CTest entries.
# CMake's build-tree runtime path finds the library built in this same tree.
