#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int check(const char *input) {
    static const uint8_t encoded[] = {0x0d, 0x06, 0x0a, 0x0d, 0x16, 0x16, 0x15, 0x05, 0x24, 0x1c, 0x11, 0x15, 0xda};
    static const uint8_t add[] = {3, 5, 7, 11};
    if (strlen(input) != sizeof(encoded)) return 0;
    for (size_t i = 0; i < sizeof(encoded); ++i) {
        uint8_t transformed = ((uint8_t)input[i] + add[i % sizeof(add)]) ^ 0x5a;
        if (transformed != encoded[i]) return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    return argc == 2 && check(argv[1]) ? 0 : 1;
}
