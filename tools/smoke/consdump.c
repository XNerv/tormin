/* consdump — replays the builder line by line to locate corruption */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "../../sources/tormin/protocol/common/util.h"

#define PUT(b, s) tm_buf_put(b, s, strlen(s))

int
main (void)
{
    tm_buf c;
    tm_buf_init(&c);
    PUT(&c, "network-status-version 3 microdesc\n"
            "vote-status consensus\nconsensus-method 38\n");
    printf("step1 len=%zu\n", c.len);
    PUT(&c, "valid-after 2026-01-01 00:00:00\nfresh-until 2026-01-02 "
            "00:00:00\nvalid-until 2026-01-03 00:00:00\n");
    printf("step2 len=%zu\n", c.len);
    PUT(&c, "voting-delay 300 300\n"
            "known-flags Authority Exit Fast Guard HSDir Running Stable V2Dir "
            "Valid\n"
            "bandwidth-weights Wmd=1.0\n"
            "dir-source mockauth dead0000000000000000000000000000000000 "
            "mockauth 127.0.0.1 1 1\n"
            "contact mock@localhost\nvote-digest "
            "0000000000000000000000000000000000000000\n");
    printf("step3 len=%zu tail=[%.60s]\n", c.len, c.b + c.len - 40);
    char line[256];
    snprintf(line, sizeof line, "r M01 %s 2026-01-01 00:00:00 127.0.0.1 %u 0\n",
             "ABCDEFGHIJ", 9101u);
    tm_buf_put(&c, line, strlen(line));
    printf("step4 len=%zu tail=[%.60s]\n", c.len, c.b + c.len - 30);
    fwrite(c.b, 1, c.len, stdout);
    return 0;
}
