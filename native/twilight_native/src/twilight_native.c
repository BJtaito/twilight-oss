#include "twilight_native.h"
#include "twilight_internal.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#endif

#if defined(_MSC_VER)
#define TW_THREAD_LOCAL __declspec(thread)
#else
#define TW_THREAD_LOCAL _Thread_local
#endif

#define TW_READ_BUFFER_SIZE (1024u * 1024u)

typedef struct tw_sha256_context {
    uint8_t block[64];
    uint32_t block_length;
    uint64_t total_length;
    uint32_t state[8];
} tw_sha256_context;

struct tw_scan_result {
    uint64_t file_size;
    double entropy;
    uint64_t ascii_string_count;
    char sha256[65];
};

static TW_THREAD_LOCAL char g_last_error[512];

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t rotr32(uint32_t value, uint32_t amount) {
    return (value >> amount) | (value << (32u - amount));
}

static void sha256_transform(tw_sha256_context *context, const uint8_t block[64]) {
    uint32_t words[64];
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t i;

    for (i = 0; i < 16; ++i) {
        words[i] = ((uint32_t)block[i * 4] << 24)
                 | ((uint32_t)block[i * 4 + 1] << 16)
                 | ((uint32_t)block[i * 4 + 2] << 8)
                 | (uint32_t)block[i * 4 + 3];
    }
    for (i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(words[i - 15], 7) ^ rotr32(words[i - 15], 18) ^ (words[i - 15] >> 3);
        uint32_t s1 = rotr32(words[i - 2], 17) ^ rotr32(words[i - 2], 19) ^ (words[i - 2] >> 10);
        words[i] = words[i - 16] + s0 + words[i - 7] + s1;
    }

    a = context->state[0]; b = context->state[1]; c = context->state[2]; d = context->state[3];
    e = context->state[4]; f = context->state[5]; g = context->state[6]; h = context->state[7];

    for (i = 0; i < 64; ++i) {
        uint32_t sum1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t choice = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + sum1 + choice + SHA256_K[i] + words[i];
        uint32_t sum0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = sum0 + majority;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    context->state[0] += a; context->state[1] += b; context->state[2] += c; context->state[3] += d;
    context->state[4] += e; context->state[5] += f; context->state[6] += g; context->state[7] += h;
}

static void sha256_init(tw_sha256_context *context) {
    memset(context, 0, sizeof(*context));
    context->state[0] = 0x6a09e667u; context->state[1] = 0xbb67ae85u;
    context->state[2] = 0x3c6ef372u; context->state[3] = 0xa54ff53au;
    context->state[4] = 0x510e527fu; context->state[5] = 0x9b05688cu;
    context->state[6] = 0x1f83d9abu; context->state[7] = 0x5be0cd19u;
}

static void sha256_update(tw_sha256_context *context, const uint8_t *data, size_t length) {
    size_t offset = 0;
    context->total_length += (uint64_t)length;
    while (offset < length) {
        size_t available = 64u - context->block_length;
        size_t copy_length = length - offset < available ? length - offset : available;
        memcpy(context->block + context->block_length, data + offset, copy_length);
        context->block_length += (uint32_t)copy_length;
        offset += copy_length;
        if (context->block_length == 64u) {
            sha256_transform(context, context->block);
            context->block_length = 0;
        }
    }
}

static void sha256_final(tw_sha256_context *context, uint8_t digest[32]) {
    uint64_t bit_length = context->total_length * 8u;
    uint32_t i;
    context->block[context->block_length++] = 0x80u;
    if (context->block_length > 56u) {
        while (context->block_length < 64u) context->block[context->block_length++] = 0;
        sha256_transform(context, context->block);
        context->block_length = 0;
    }
    while (context->block_length < 56u) context->block[context->block_length++] = 0;
    for (i = 0; i < 8; ++i) {
        context->block[63u - i] = (uint8_t)(bit_length >> (i * 8u));
    }
    sha256_transform(context, context->block);
    for (i = 0; i < 8; ++i) {
        digest[i * 4] = (uint8_t)(context->state[i] >> 24);
        digest[i * 4 + 1] = (uint8_t)(context->state[i] >> 16);
        digest[i * 4 + 2] = (uint8_t)(context->state[i] >> 8);
        digest[i * 4 + 3] = (uint8_t)context->state[i];
    }
}

void tw_set_error(const char *message) {
    if (message == NULL) message = "unknown error";
    snprintf(g_last_error, sizeof(g_last_error), "%s", message);
}

void tw_set_errno_error(void) {
#if defined(_WIN32)
    char buffer[256];
    if (strerror_s(buffer, sizeof(buffer), errno) == 0) {
        tw_set_error(buffer);
    } else {
        tw_set_error("unable to open analysis target");
    }
#else
    tw_set_error(strerror(errno));
#endif
}

FILE *tw_open_utf8_path(const char *path_utf8) {
#if defined(_WIN32)
    int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path_utf8, -1, NULL, 0);
    wchar_t *wide_path;
    FILE *file;
    if (length <= 0) return NULL;
    wide_path = (wchar_t *)malloc((size_t)length * sizeof(wchar_t));
    if (wide_path == NULL) return NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path_utf8, -1, wide_path, length) <= 0) {
        free(wide_path);
        return NULL;
    }
    file = NULL;
    (void)_wfopen_s(&file, wide_path, L"rb");
    free(wide_path);
    return file;
#else
    return fopen(path_utf8, "rb");
#endif
}

uint32_t tw_abi_version(void) {
    return TW_ABI_VERSION;
}

tw_status tw_scan_file(
    const char *path_utf8,
    const tw_scan_options *options,
    tw_scan_result **out_result
) {
    FILE *file;
    uint8_t *buffer;
    size_t bytes_read;
    uint64_t frequencies[256] = {0};
    uint64_t printable_run = 0;
    uint64_t string_count = 0;
    uint32_t min_string_length = 4;
    tw_sha256_context sha_context;
    uint8_t digest[32];
    tw_scan_result *result;
    uint32_t i;

    g_last_error[0] = '\0';
    if (out_result != NULL) *out_result = NULL;
    if (path_utf8 == NULL || path_utf8[0] == '\0' || out_result == NULL) {
        tw_set_error("path and output pointer are required");
        return TW_ERROR_INVALID_ARGUMENT;
    }
    if (options != NULL) {
        if (options->abi_version != TW_ABI_VERSION) {
            tw_set_error("unsupported native ABI version");
            return TW_ERROR_UNSUPPORTED;
        }
        if (options->min_ascii_string_length > 0) {
            min_string_length = options->min_ascii_string_length;
        }
    }

    file = tw_open_utf8_path(path_utf8);
    if (file == NULL) {
        tw_set_errno_error();
        return TW_ERROR_IO;
    }
    buffer = (uint8_t *)malloc(TW_READ_BUFFER_SIZE);
    if (buffer == NULL) {
        fclose(file);
        tw_set_error("unable to allocate read buffer");
        return TW_ERROR_OUT_OF_MEMORY;
    }
    result = (tw_scan_result *)calloc(1, sizeof(*result));
    if (result == NULL) {
        free(buffer);
        fclose(file);
        tw_set_error("unable to allocate scan result");
        return TW_ERROR_OUT_OF_MEMORY;
    }

    sha256_init(&sha_context);
    while ((bytes_read = fread(buffer, 1, TW_READ_BUFFER_SIZE, file)) > 0) {
        size_t offset;
        sha256_update(&sha_context, buffer, bytes_read);
        result->file_size += (uint64_t)bytes_read;
        for (offset = 0; offset < bytes_read; ++offset) {
            uint8_t byte = buffer[offset];
            frequencies[byte] += 1;
            if (byte >= 0x20u && byte <= 0x7eu) {
                printable_run += 1;
            } else {
                if (printable_run >= min_string_length) string_count += 1;
                printable_run = 0;
            }
        }
    }
    if (ferror(file)) {
        free(result);
        free(buffer);
        fclose(file);
        tw_set_error("failed while reading analysis target");
        return TW_ERROR_IO;
    }
    if (printable_run >= min_string_length) string_count += 1;
    result->ascii_string_count = string_count;

    sha256_final(&sha_context, digest);
    for (i = 0; i < 32; ++i) {
        snprintf(result->sha256 + (i * 2), 3, "%02x", digest[i]);
    }
    result->sha256[64] = '\0';

    if (result->file_size > 0) {
        double entropy = 0.0;
        for (i = 0; i < 256; ++i) {
            if (frequencies[i] > 0) {
                double probability = (double)frequencies[i] / (double)result->file_size;
                entropy -= probability * (log(probability) / log(2.0));
            }
        }
        result->entropy = entropy;
    }

    free(buffer);
    fclose(file);
    *out_result = result;
    return TW_OK;
}

void tw_scan_result_free(tw_scan_result *result) {
    free(result);
}

uint64_t tw_scan_result_file_size(const tw_scan_result *result) {
    return result == NULL ? 0 : result->file_size;
}

double tw_scan_result_entropy(const tw_scan_result *result) {
    return result == NULL ? 0.0 : result->entropy;
}

uint64_t tw_scan_result_ascii_string_count(const tw_scan_result *result) {
    return result == NULL ? 0 : result->ascii_string_count;
}

const char *tw_scan_result_sha256(const tw_scan_result *result) {
    return result == NULL ? "" : result->sha256;
}

const char *tw_last_error(void) {
    return g_last_error;
}
