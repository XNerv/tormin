/**
 * @file
 * @brief Fuzz microdescriptor parsing with adopted-buffer cleanup.
 */
#include "../../sources/tormin/protocol/dir-spec/microdesc.h"
#include "fuzz_support.h"

int
LLVMFuzzerTestOneInput (const uint8_t * data, size_t size)
{
    char *       doc;
    tm_microdesc md = {0};

    doc = tm_fuzz_copy(data, size);
    if (!doc)
        return 0;
    (void) tm_microdesc_parse(&md, doc, size);
    /* Parse adopts doc; tm_microdesc_free releases it and all other state. */
    tm_microdesc_free(&md);
    return 0;
}
