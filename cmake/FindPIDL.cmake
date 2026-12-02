# SPDX-License-Identifier: GPL-3.0-or-later
# PIDL reports an internal version (0.02), not its Samba package version.
find_program(PIDL_EXECUTABLE
    NAMES pidl
    DOC "Samba PIDL with matching Perl modules; must support the selected IDL snapshot"
)

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(PIDL REQUIRED_VARS PIDL_EXECUTABLE)
mark_as_advanced(PIDL_EXECUTABLE)
