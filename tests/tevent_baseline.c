/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <talloc.h>
#include <tevent.h>

/* Standalone comparison for memory-tool reports: no libdnsp code is linked. */
int main(void)
{
    struct tevent_context *ctx = tevent_context_init(NULL);
    if (!ctx) {
        return 1;
    }

    talloc_free(ctx);
    return 0;
}
