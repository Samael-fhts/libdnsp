/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            abort(); \
        } \
    } while (0)

static void expect_session_expired(bool write, dnsp_status expected)
{
    dnsp_error error;

    CHECK(dnsp_error_begin(&error));
    CHECK(!dnsp_rpc_status(NT_STATUS_NETWORK_SESSION_EXPIRED, WERR_OK, write, &error));
    CHECK(error.code == expected);
    CHECK(error.source == DNSP_ERROR_SOURCE_NTSTATUS);
    CHECK(error.native_code == NT_STATUS_V(NT_STATUS_NETWORK_SESSION_EXPIRED));
    CHECK(error.message[0] != '\0');
}



int main(void)
{
    expect_session_expired(false, DNSP_ERROR_SESSION_EXPIRED);
    expect_session_expired(true, DNSP_ERROR_OUTCOME_UNKNOWN);

    CHECK(DNSP_ERROR_SESSION_EXPIRED != DNSP_ERROR_CREDENTIALS_EXPIRED);
    CHECK(strcmp(dnsp_status_name(DNSP_ERROR_SESSION_EXPIRED),
                 "DNSP_ERROR_SESSION_EXPIRED") == 0);
    CHECK(strcmp(dnsp_status_name(DNSP_ERROR_CREDENTIALS_EXPIRED),
                 "DNSP_ERROR_CREDENTIALS_EXPIRED") == 0);

    puts("Session expiration mapping and unknown write outcome passed");
    return 0;
}
