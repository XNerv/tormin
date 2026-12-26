/**
 * @file
 * @brief Shared input handling for the optional parser fuzz harnesses.
 */
#include <stdlib.h>
#include <string.h>
#include "fuzz_support.h"

char *
tm_fuzz_copy (const uint8_t * data, size_t size)
{
    char * copy;

    if (size > TM_FUZZ_MAX_INPUT || (!data && size))
        return NULL;
    copy = malloc(size + 1);
    if (!copy)
        return NULL;
    if (size)
        memcpy(copy, data, size);
    copy[size] = 0;
    return copy;
}
