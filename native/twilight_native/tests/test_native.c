#include "twilight_native.h"

#include <stdio.h>
#include <stdint.h>
#include <string.h>

static void write_u16(uint8_t *data, size_t offset, uint16_t value) {
    data[offset] = (uint8_t)value;
    data[offset + 1] = (uint8_t)(value >> 8);
}

static void write_u32(uint8_t *data, size_t offset, uint32_t value) {
    data[offset] = (uint8_t)value;
    data[offset + 1] = (uint8_t)(value >> 8);
    data[offset + 2] = (uint8_t)(value >> 16);
    data[offset + 3] = (uint8_t)(value >> 24);
}

static void write_u64(uint8_t *data, size_t offset, uint64_t value) {
    write_u32(data, offset, (uint32_t)value);
    write_u32(data, offset + 4, (uint32_t)(value >> 32));
}

static int test_pe_analysis(void) {
    const char *path = "twilight_native_test_pe.exe";
    uint8_t image[1024] = {0};
    FILE *file;
    tw_pe_result *result = NULL;
    tw_status status;
    size_t index;

    image[0] = 'M';
    image[1] = 'Z';
    write_u32(image, 0x3c, 0x80u);
    memcpy(image + 0x80, "PE\0\0", 4);
    write_u16(image, 0x84, 0x8664u);
    write_u16(image, 0x86, 1u);
    write_u32(image, 0x88, 0x12345678u);
    write_u16(image, 0x94, 0x00f0u);
    write_u16(image, 0x96, 0x0022u);

    write_u16(image, 0x98, 0x020bu);
    write_u32(image, 0xa8, 0x1000u);
    write_u64(image, 0xb0, UINT64_C(0x140000000));
    write_u32(image, 0xb8, 0x1000u);
    write_u32(image, 0xbc, 0x0200u);
    write_u32(image, 0xd0, 0x2000u);
    write_u32(image, 0xd4, 0x0200u);
    write_u16(image, 0xdc, 3u);
    write_u16(image, 0xde, 0x4160u);
    write_u32(image, 0x104, 16u);

    memcpy(image + 0x188, ".text", 5);
    write_u32(image, 0x190, 0x0180u);
    write_u32(image, 0x194, 0x1000u);
    write_u32(image, 0x198, 0x0200u);
    write_u32(image, 0x19c, 0x0200u);
    write_u32(image, 0x1ac, 0x60000020u);
    for (index = 0x200; index < sizeof(image); ++index) {
        image[index] = (uint8_t)index;
    }

    file = fopen(path, "wb");
    if (file == NULL) return 20;
    if (fwrite(image, 1, sizeof(image), file) != sizeof(image)) {
        fclose(file);
        remove(path);
        return 21;
    }
    fclose(file);

    status = tw_pe_analyze_file(path, &result);
    remove(path);
    if (status != TW_OK || result == NULL) {
        fprintf(stderr, "PE analysis failed: %s\n", tw_last_error());
        return 22;
    }
    if (tw_pe_result_machine(result) != 0x8664u) return 23;
    if (tw_pe_result_optional_magic(result) != 0x020bu) return 24;
    if (tw_pe_result_image_base(result) != UINT64_C(0x140000000)) return 25;
    if (tw_pe_result_entry_point_rva(result) != 0x1000u) return 26;
    if (tw_pe_result_section_count(result) != 1u) return 27;
    if (strcmp(tw_pe_result_section_name(result, 0), ".text") != 0) return 28;
    if (tw_pe_result_section_raw_offset(result, 0) != 0x200u) return 29;
    if (tw_pe_result_section_entropy(result, 0) < 7.9) return 30;
    if (tw_pe_result_overlay_size(result) != 0u) return 31;
    if (tw_pe_result_warning_flags(result) != 0u) return 32;
    tw_pe_result_free(result);

    write_u32(image, 0x198, 0x0800u);
    file = fopen(path, "wb");
    if (file == NULL) return 33;
    if (fwrite(image, 1, sizeof(image), file) != sizeof(image)) {
        fclose(file);
        remove(path);
        return 34;
    }
    fclose(file);
    result = NULL;
    status = tw_pe_analyze_file(path, &result);
    remove(path);
    if (status != TW_OK || result == NULL) return 35;
    if ((tw_pe_result_warning_flags(result) & TW_PE_WARNING_TRUNCATED_SECTION) == 0u) {
        return 36;
    }
    if (tw_pe_result_section_is_truncated(result, 0) == 0u) return 37;
    tw_pe_result_free(result);
    return 0;
}

int main(void) {
    const char *path = "twilight_native_test_input.bin";
    const char payload[] = "hello twilight\nsecond-string\n";
    FILE *file = fopen(path, "wb");
    tw_scan_options options = {TW_ABI_VERSION, 4u, 0u};
    tw_scan_result *result = NULL;
    tw_status status;

    if (file == NULL) return 1;
    if (fwrite(payload, 1, strlen(payload), file) != strlen(payload)) {
        fclose(file);
        remove(path);
        return 2;
    }
    fclose(file);

    status = tw_scan_file(path, &options, &result);
    remove(path);
    if (status != TW_OK || result == NULL) {
        fprintf(stderr, "scan failed: %s\n", tw_last_error());
        return 3;
    }
    if (tw_scan_result_file_size(result) != strlen(payload)) return 4;
    if (strlen(tw_scan_result_sha256(result)) != 64u) return 5;
    if (tw_scan_result_ascii_string_count(result) != 2u) return 6;
    if (tw_scan_result_entropy(result) <= 0.0) return 7;
    tw_scan_result_free(result);
    return test_pe_analysis();
}
