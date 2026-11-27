#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int check(const char *input) {
    static const uint8_t encoded[] = {0x73, 0x06, 0x5a, 0x6b, 0x18, 0x54, 0x6f, 0x05, 0x68, 0x7f, 0x1e, 0x41, 0x5a};
    static const uint8_t key[] = {0x27, 0x51, 0x13};
    if (strlen(input) != sizeof(encoded)) return 0;
    for (size_t i = 0; i < sizeof(encoded); ++i) {
        if (((uint8_t)input[i] ^ key[i % sizeof(key)]) != encoded[i]) return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    return argc == 2 && check(argv[1]) ? 0 : 1;
}
