/**
 * @file
 * @brief Fuzz strict numeric and port-list parsers without backends.
 */
#include <stdint.h>
#include <stdlib.h>
#include "../../sources/tormin/protocol/common/util.h"
#include "fuzz_support.h"

int
LLVMFuzzerTestOneInput (const uint8_t * data, size_t size)
{
    char *          text;
    uint64_t        value    = 0;
    uint64_t        lo       = 0;
    uint64_t        hi       = UINT64_MAX;
    const char *    end      = NULL;
    tm_port_range * ranges   = NULL;
    size_t          n_ranges = 0;

    if (size > 0)
        lo = data[0];
    if (size > 1)
        hi = data[1];
    if (lo > hi)
    {
        uint64_t swap = lo;
        lo            = hi;
        hi            = swap;
    }
    text = tm_fuzz_copy(data, size);
    if (!text)
        return 0;
    (void) tm_parse_num(text, size, lo, hi, &value);
    (void) tm_parse_u64_prefix(text, &value, &end);
    if (tm_parse_portlist(text, &ranges, &n_ranges) == 0)
        (void) tm_portlist_allows(ranges, n_ranges, 80);
    free(ranges);
    free(text);
    return 0;
}
