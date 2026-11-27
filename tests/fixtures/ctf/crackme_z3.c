#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int check(const char *input) {
    static const uint8_t target[] = {0x45, 0x75, 0x7a, 0x08, 0x58, 0x65, 0x7b, 0x10, 0x6a, 0x78, 0x00, 0x39};
    static const uint8_t mask[] = {0x11, 0x22, 0x33, 0x44};
    if (strlen(input) != sizeof(target)) return 0;
    for (size_t i = 0; i < sizeof(target); ++i) {
        if (((uint8_t)input[i] ^ mask[i % sizeof(mask)]) != target[i]) return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    return argc == 2 && check(argv[1]) ? 0 : 1;
}
