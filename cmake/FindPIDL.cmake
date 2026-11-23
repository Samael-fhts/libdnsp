# SPDX-License-Identifier: GPL-3.0-or-later
# PIDL reports an internal version (0.02), not its Samba package version.
find_program(PIDL_EXECUTABLE
    NAMES pidl
    HINTS "$ENV{HOME}/.local/opt/samba-pidl/4.22.11-alt4/bin"
    DOC "PIDL from Samba 4.22, with matching Perl modules"
)

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(PIDL REQUIRED_VARS PIDL_EXECUTABLE)
mark_as_advanced(PIDL_EXECUTABLE)
