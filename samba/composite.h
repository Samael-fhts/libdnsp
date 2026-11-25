/*
   Unix SMB/CIFS implementation.
   Composite request interfaces.

   Copyright (C) Andrew Tridgell 2005

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   GNU General Public License for more details.
*/
#ifndef LIBDNSP_SAMBA_COMPOSITE_H
#define LIBDNSP_SAMBA_COMPOSITE_H

/* Layout from Samba 4.22 source4/libcli/composite/composite.h. Only the layout
 * used to observe asynchronous connection completion is needed here. Samba
 * exports the connect send/recv functions, but does not install this header.
 * No code is copied. Include/type dependencies are adapted to the SDK.
 */
#include <dcerpc.h>
#include <stdbool.h>

enum composite_state {
    COMPOSITE_STATE_INIT,
    COMPOSITE_STATE_IN_PROGRESS,
    COMPOSITE_STATE_DONE,
    COMPOSITE_STATE_ERROR
};

struct composite_context {
    enum composite_state state;
    void *private_data;
    NTSTATUS status;
    struct tevent_context *event_ctx;
    struct {
        void (*fn)(struct composite_context *);
        void *private_data;
    } async;
    bool used_wait;
};

#endif /* LIBDNSP_SAMBA_COMPOSITE_H */
