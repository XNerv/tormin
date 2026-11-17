/* tormin — micro framework de testes (sem dependências) */
#ifndef TM_TEST_H
#define TM_TEST_H
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int tm_t_fails = 0, tm_t_checks = 0;
static const char *tm_t_case = "";

#define T_CASE(name) do { tm_t_case = name; printf("-- %s\n", name); } while (0)
#define T_CHECK(cond) do { tm_t_checks++; if (!(cond)) { \
    printf("   FALHOU %s:%d: %s\n", __FILE__, __LINE__, #cond); tm_t_fails++; } } while (0)
#define T_EQBIN(a, b, n) do { tm_t_checks++; if (memcmp((a), (b), (n))) { \
    printf("   FALHOU %s:%d: bytes diferem\n", __FILE__, __LINE__); \
    const unsigned char *_a = (a), *_b = (b); \
    for (size_t _i = 0; _i < (size_t)(n); _i++) printf("   %02zx: %02x != %02x\n", _i, _a[_i], _b[_i]); \
    tm_t_fails++; } } while (0)
#define T_EQINT(a, b) do { tm_t_checks++; long long _x = (a), _y = (b); if (_x != _y) { \
    printf("   FALHOU %s:%d: %lld != %lld (%s vs %s)\n", __FILE__, __LINE__, _x, _y, #a, #b); tm_t_fails++; } } while (0)
#define T_EQSTR(a, b) do { tm_t_checks++; if (strcmp((a), (b))) { \
    printf("   FALHOU %s:%d: \"%s\" != \"%s\"\n", __FILE__, __LINE__, (a), (b)); tm_t_fails++; } } while (0)

#define T_REPORT() do { \
    printf("%s: %d checks, %d falhas\n", tm_t_fails ? "FALHOU" : "PASSOU", tm_t_checks, tm_t_fails); \
    return tm_t_fails ? 1 : 0; } while (0)

/* T_MAIN() acima chama tm_tests_run(); cada test_*.c o define */

static int tm_argc; static char **tm_argv;
static const char *tm_fixture_dir(void) {
    static char d[1024];
    if (d[0]) return d;
    if (tm_argc > 1) { strncpy(d, tm_argv[1], sizeof d - 1); }
    else { strcpy(d, "tests/fixtures"); }
    return d;
}
/* T_MAIN() acima chama tm_tests_run(); cada test_*.c o define */
#define T_MAIN() \
    int main(int argc, char **argv) { tm_argc = argc; tm_argv = argv; \
        tm_tests_run(); T_REPORT(); }
static char *tm_load_file(const char *dir, const char *name, size_t *len) {
    char path[1200];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f) { *len = 0; return NULL; }
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); *len = 0; return NULL; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f); buf[rd] = 0; *len = rd;
    return buf;
}
#endif
