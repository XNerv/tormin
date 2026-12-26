/**
 * @file
 * @brief Fuzz outer onion-service descriptor parsing without backends.
 */
#include <stdlib.h>
#include "../../sources/tormin/protocol/rend-spec/rend.h"
#include "fuzz_support.h"

int
LLVMFuzzerTestOneInput (const uint8_t * data, size_t size)
{
    char *     doc;
    tm_hs_desc desc = {0};

    doc = tm_fuzz_copy(data, size);
    if (!doc)
        return 0;
    (void) tm_hs_desc_parse_outer((const uint8_t *) doc, size, &desc);
    tm_hs_desc_free(&desc);
    free(doc);
    return 0;
}
