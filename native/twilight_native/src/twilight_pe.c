#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "twilight_native.h"
#include "twilight_internal.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <sys/types.h>
#endif

#define TW_PE_DOS_HEADER_SIZE 64u
#define TW_PE_SIGNATURE_AND_COFF_SIZE 24u
#define TW_PE_SECTION_HEADER_SIZE 40u
#define TW_PE_MAX_OPTIONAL_HEADER_SIZE 4096u
#define TW_PE_MAX_SECTIONS 512u
#define TW_PE_ENTROPY_BUFFER_SIZE (64u * 1024u)
/* Total bytes read for section entropy across the whole file. Sections may
 * overlap or, in a crafted PE, each cover the whole file, so without a shared
 * budget the parser could read file_size * section_count bytes (up to 512x).
 * A well-formed PE's sections sum to about the file size, well under this, so
 * their entropy is still computed exactly; only a pathological file is capped
 * and then flagged TW_PE_WARNING_ENTROPY_SAMPLED. */
#define TW_PE_ENTROPY_READ_BUDGET (256ull * 1024ull * 1024ull)

typedef struct tw_pe_section_data {
    char name[9];
    uint32_t virtual_address;
    uint32_t virtual_size;
    uint32_t raw_offset;
    uint32_t raw_size;
    uint32_t characteristics;
    double entropy;
    uint8_t is_truncated;
} tw_pe_section_data;

struct tw_pe_result {
    uint64_t file_size;
    uint16_t machine;
    uint16_t optional_magic;
    uint16_t characteristics;
    uint32_t coff_timestamp;
    uint64_t image_base;
    uint32_t entry_point_rva;
    uint32_t section_alignment;
    uint32_t file_alignment;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint16_t subsystem;
    uint16_t dll_characteristics;
    uint32_t warning_flags;
    uint64_t overlay_offset;
    uint64_t overlay_size;
    uint16_t section_count;
    tw_pe_section_data *sections;
};

static uint16_t read_u16(const uint8_t *data) {
    return (uint16_t)((uint16_t)data[0] | ((uint16_t)data[1] << 8));
}

static uint32_t read_u32(const uint8_t *data) {
    return (uint32_t)data[0]
         | ((uint32_t)data[1] << 8)
         | ((uint32_t)data[2] << 16)
         | ((uint32_t)data[3] << 24);
}

static uint64_t read_u64(const uint8_t *data) {
    return (uint64_t)read_u32(data) | ((uint64_t)read_u32(data + 4) << 32);
}

static int seek_file(FILE *file, uint64_t offset) {
#if defined(_WIN32)
    if (offset > (uint64_t)INT64_MAX) return -1;
    return _fseeki64(file, (__int64)offset, SEEK_SET);
#else
    if (offset > (uint64_t)INT64_MAX) return -1;
    return fseeko(file, (off_t)offset, SEEK_SET);
#endif
}

static int get_file_size(FILE *file, uint64_t *out_size) {
#if defined(_WIN32)
    __int64 position;
    if (_fseeki64(file, 0, SEEK_END) != 0) return -1;
    position = _ftelli64(file);
    if (position < 0) return -1;
#else
    off_t position;
    if (fseeko(file, 0, SEEK_END) != 0) return -1;
    position = ftello(file);
    if (position < 0) return -1;
#endif
    *out_size = (uint64_t)position;
    return seek_file(file, 0);
}

static int range_is_valid(uint64_t offset, uint64_t length, uint64_t file_size) {
    return offset <= file_size && length <= file_size - offset;
}

static int read_at(FILE *file, uint64_t offset, void *buffer, size_t length) {
    if (seek_file(file, offset) != 0) return -1;
    return fread(buffer, 1, length, file) == length ? 0 : -1;
}

static tw_status calculate_entropy(
    FILE *file,
    uint64_t offset,
    uint64_t length,
    double *out_entropy
) {
    uint64_t frequencies[256] = {0};
    uint8_t *buffer;
    uint64_t remaining = length;
    uint32_t index;

    *out_entropy = 0.0;
    if (length == 0) return TW_OK;
    if (seek_file(file, offset) != 0) {
        tw_set_error("unable to seek to PE section data");
        return TW_ERROR_IO;
    }
    buffer = (uint8_t *)malloc(TW_PE_ENTROPY_BUFFER_SIZE);
    if (buffer == NULL) {
        tw_set_error("unable to allocate PE entropy buffer");
        return TW_ERROR_OUT_OF_MEMORY;
    }
    while (remaining > 0) {
        size_t request = remaining < TW_PE_ENTROPY_BUFFER_SIZE
            ? (size_t)remaining
            : (size_t)TW_PE_ENTROPY_BUFFER_SIZE;
        size_t bytes_read = fread(buffer, 1, request, file);
        size_t byte_index;
        if (bytes_read == 0) {
            free(buffer);
            tw_set_error("failed while reading PE section data");
            return TW_ERROR_IO;
        }
        for (byte_index = 0; byte_index < bytes_read; ++byte_index) {
            frequencies[buffer[byte_index]] += 1;
        }
        remaining -= (uint64_t)bytes_read;
    }
    free(buffer);

    for (index = 0; index < 256; ++index) {
        if (frequencies[index] > 0) {
            double probability = (double)frequencies[index] / (double)length;
            *out_entropy -= probability * (log(probability) / log(2.0));
        }
    }
    return TW_OK;
}

static void copy_section_name(char output[9], const uint8_t input[8]) {
    uint32_t index;
    for (index = 0; index < 8; ++index) {
        uint8_t value = input[index];
        if (value == 0) break;
        output[index] = value >= 0x20u && value <= 0x7eu ? (char)value : '.';
    }
    output[index] = '\0';
}

static uint64_t section_available_end(
    const tw_pe_section_data *section,
    uint64_t file_size
) {
    uint64_t start = section->raw_offset;
    uint64_t declared_end = start + (uint64_t)section->raw_size;
    if (start >= file_size) return file_size;
    return declared_end < file_size ? declared_end : file_size;
}

tw_status tw_pe_analyze_file(const char *path_utf8, tw_pe_result **out_result) {
    FILE *file = NULL;
    uint8_t dos_header[TW_PE_DOS_HEADER_SIZE];
    uint8_t pe_header[TW_PE_SIGNATURE_AND_COFF_SIZE];
    uint8_t section_header[TW_PE_SECTION_HEADER_SIZE];
    uint8_t *optional_header = NULL;
    tw_pe_result *result = NULL;
    uint64_t pe_offset;
    uint64_t optional_offset;
    uint64_t section_table_offset;
    uint64_t max_covered_end = 0;
    uint64_t entropy_budget = TW_PE_ENTROPY_READ_BUDGET;
    uint16_t optional_size;
    uint32_t directories_offset;
    uint32_t directory_count_offset;
    uint32_t section_index;
    tw_status status = TW_ERROR_INTERNAL;

    if (out_result != NULL) *out_result = NULL;
    tw_set_error("");
    if (path_utf8 == NULL || path_utf8[0] == '\0' || out_result == NULL) {
        tw_set_error("path and output pointer are required");
        return TW_ERROR_INVALID_ARGUMENT;
    }

    file = tw_open_utf8_path(path_utf8);
    if (file == NULL) {
        tw_set_errno_error();
        return TW_ERROR_IO;
    }
    result = (tw_pe_result *)calloc(1, sizeof(*result));
    if (result == NULL) {
        tw_set_error("unable to allocate PE result");
        status = TW_ERROR_OUT_OF_MEMORY;
        goto fail;
    }
    if (get_file_size(file, &result->file_size) != 0) {
        tw_set_error("unable to determine PE file size");
        status = TW_ERROR_IO;
        goto fail;
    }
    if (!range_is_valid(0, sizeof(dos_header), result->file_size)
        || read_at(file, 0, dos_header, sizeof(dos_header)) != 0) {
        tw_set_error("file is too small for a DOS header");
        status = TW_ERROR_UNSUPPORTED;
        goto fail;
    }
    if (dos_header[0] != 'M' || dos_header[1] != 'Z') {
        tw_set_error("file does not have an MZ signature");
        status = TW_ERROR_UNSUPPORTED;
        goto fail;
    }

    pe_offset = read_u32(dos_header + 0x3cu);
    if (!range_is_valid(pe_offset, sizeof(pe_header), result->file_size)
        || read_at(file, pe_offset, pe_header, sizeof(pe_header)) != 0) {
        tw_set_error("PE header is outside the file");
        status = TW_ERROR_UNSUPPORTED;
        goto fail;
    }
    if (memcmp(pe_header, "PE\0\0", 4) != 0) {
        tw_set_error("file does not have a PE signature");
        status = TW_ERROR_UNSUPPORTED;
        goto fail;
    }

    result->machine = read_u16(pe_header + 4);
    result->section_count = read_u16(pe_header + 6);
    result->coff_timestamp = read_u32(pe_header + 8);
    optional_size = read_u16(pe_header + 20);
    result->characteristics = read_u16(pe_header + 22);
    if (result->section_count > TW_PE_MAX_SECTIONS) {
        tw_set_error("PE declares too many sections");
        status = TW_ERROR_UNSUPPORTED;
        goto fail;
    }
    if (result->section_count == 0) {
        result->warning_flags |= TW_PE_WARNING_ZERO_SECTIONS;
    }
    if (optional_size < 72u || optional_size > TW_PE_MAX_OPTIONAL_HEADER_SIZE) {
        tw_set_error("PE optional header size is unsupported");
        status = TW_ERROR_UNSUPPORTED;
        goto fail;
    }

    optional_offset = pe_offset + sizeof(pe_header);
    if (!range_is_valid(optional_offset, optional_size, result->file_size)) {
        tw_set_error("PE optional header is outside the file");
        status = TW_ERROR_UNSUPPORTED;
        goto fail;
    }
    optional_header = (uint8_t *)malloc(optional_size);
    if (optional_header == NULL) {
        tw_set_error("unable to allocate PE optional header");
        status = TW_ERROR_OUT_OF_MEMORY;
        goto fail;
    }
    if (read_at(file, optional_offset, optional_header, optional_size) != 0) {
        tw_set_error("unable to read PE optional header");
        status = TW_ERROR_IO;
        goto fail;
    }

    result->optional_magic = read_u16(optional_header);
    result->entry_point_rva = read_u32(optional_header + 16);
    if (result->optional_magic == 0x10bu) {
        result->image_base = read_u32(optional_header + 28);
        directory_count_offset = 92u;
        directories_offset = 96u;
    } else if (result->optional_magic == 0x20bu) {
        result->image_base = read_u64(optional_header + 24);
        directory_count_offset = 108u;
        directories_offset = 112u;
    } else {
        tw_set_error("PE optional header magic is unsupported");
        status = TW_ERROR_UNSUPPORTED;
        goto fail;
    }
    result->section_alignment = read_u32(optional_header + 32);
    result->file_alignment = read_u32(optional_header + 36);
    result->size_of_image = read_u32(optional_header + 56);
    result->size_of_headers = read_u32(optional_header + 60);
    result->subsystem = read_u16(optional_header + 68);
    result->dll_characteristics = read_u16(optional_header + 70);
    if (result->section_alignment == 0 || result->file_alignment == 0) {
        result->warning_flags |= TW_PE_WARNING_INVALID_ALIGNMENT;
    }

    section_table_offset = optional_offset + optional_size;
    if (!range_is_valid(
            section_table_offset,
            (uint64_t)result->section_count * TW_PE_SECTION_HEADER_SIZE,
            result->file_size)) {
        tw_set_error("PE section table is outside the file");
        status = TW_ERROR_UNSUPPORTED;
        goto fail;
    }
    if (result->section_count > 0) {
        result->sections = (tw_pe_section_data *)calloc(
            result->section_count, sizeof(*result->sections));
        if (result->sections == NULL) {
            tw_set_error("unable to allocate PE sections");
            status = TW_ERROR_OUT_OF_MEMORY;
            goto fail;
        }
    }

    max_covered_end = result->size_of_headers < result->file_size
        ? result->size_of_headers
        : result->file_size;
    for (section_index = 0; section_index < result->section_count; ++section_index) {
        tw_pe_section_data *section = &result->sections[section_index];
        uint64_t header_offset = section_table_offset
            + (uint64_t)section_index * TW_PE_SECTION_HEADER_SIZE;
        uint64_t available_length = 0;
        uint64_t available_end;

        if (read_at(file, header_offset, section_header, sizeof(section_header)) != 0) {
            tw_set_error("unable to read PE section header");
            status = TW_ERROR_IO;
            goto fail;
        }
        copy_section_name(section->name, section_header);
        section->virtual_size = read_u32(section_header + 8);
        section->virtual_address = read_u32(section_header + 12);
        section->raw_size = read_u32(section_header + 16);
        section->raw_offset = read_u32(section_header + 20);
        section->characteristics = read_u32(section_header + 36);

        if (!range_is_valid(section->raw_offset, section->raw_size, result->file_size)) {
            section->is_truncated = 1u;
            result->warning_flags |= TW_PE_WARNING_TRUNCATED_SECTION;
        }
        if ((uint64_t)section->raw_offset < result->file_size) {
            uint64_t bytes_after_offset = result->file_size - section->raw_offset;
            available_length = section->raw_size < bytes_after_offset
                ? section->raw_size
                : bytes_after_offset;
        }
        /* Bound total entropy I/O so overlapping or crafted sections cannot
         * amplify reads to file_size * section_count. The entropy of any
         * section that exceeds the remaining budget is computed over a leading
         * sample and the result is flagged as sampled. */
        if (available_length > entropy_budget) {
            available_length = entropy_budget;
            result->warning_flags |= TW_PE_WARNING_ENTROPY_SAMPLED;
        }
        entropy_budget -= available_length;
        status = calculate_entropy(
            file, section->raw_offset, available_length, &section->entropy);
        if (status != TW_OK) goto fail;
        available_end = section_available_end(section, result->file_size);
        if (available_end > max_covered_end) max_covered_end = available_end;
    }

    for (section_index = 0; section_index < result->section_count; ++section_index) {
        uint32_t other_index;
        const tw_pe_section_data *section = &result->sections[section_index];
        uint64_t section_start = section->raw_offset;
        uint64_t section_end = section_available_end(section, result->file_size);
        for (other_index = section_index + 1; other_index < result->section_count; ++other_index) {
            const tw_pe_section_data *other = &result->sections[other_index];
            uint64_t other_start = other->raw_offset;
            uint64_t other_end = section_available_end(other, result->file_size);
            if (section_end > section_start && other_end > other_start
                && section_start < other_end && other_start < section_end) {
                result->warning_flags |= TW_PE_WARNING_OVERLAPPING_RAW_SECTIONS;
            }
        }
    }

    if (result->entry_point_rva != 0) {
        int entry_point_found = 0;
        for (section_index = 0; section_index < result->section_count; ++section_index) {
            const tw_pe_section_data *section = &result->sections[section_index];
            uint64_t start = section->virtual_address;
            uint64_t span = section->virtual_size > section->raw_size
                ? section->virtual_size
                : section->raw_size;
            uint64_t end = start + span;
            if ((uint64_t)result->entry_point_rva >= start
                && (uint64_t)result->entry_point_rva < end) {
                entry_point_found = 1;
                break;
            }
        }
        if (!entry_point_found) {
            result->warning_flags |= TW_PE_WARNING_ENTRY_POINT_OUTSIDE_SECTIONS;
        }
    }

    if (optional_size >= directories_offset + 5u * 8u
        && optional_size >= directory_count_offset + 4u
        && read_u32(optional_header + directory_count_offset) > 4u) {
        uint32_t certificate_offset = read_u32(optional_header + directories_offset + 4u * 8u);
        uint32_t certificate_size = read_u32(optional_header + directories_offset + 4u * 8u + 4u);
        if (certificate_offset != 0 || certificate_size != 0) {
            if (range_is_valid(certificate_offset, certificate_size, result->file_size)) {
                uint64_t certificate_end = (uint64_t)certificate_offset + certificate_size;
                if (certificate_end > max_covered_end) max_covered_end = certificate_end;
            } else {
                result->warning_flags |= TW_PE_WARNING_INVALID_CERTIFICATE_TABLE;
            }
        }
    }

    result->overlay_offset = max_covered_end;
    result->overlay_size = result->file_size - max_covered_end;
    free(optional_header);
    fclose(file);
    *out_result = result;
    return TW_OK;

fail:
    free(optional_header);
    if (file != NULL) fclose(file);
    tw_pe_result_free(result);
    return status;
}

void tw_pe_result_free(tw_pe_result *result) {
    if (result == NULL) return;
    free(result->sections);
    free(result);
}

uint64_t tw_pe_result_file_size(const tw_pe_result *result) {
    return result == NULL ? 0 : result->file_size;
}

uint16_t tw_pe_result_machine(const tw_pe_result *result) {
    return result == NULL ? 0 : result->machine;
}

uint16_t tw_pe_result_optional_magic(const tw_pe_result *result) {
    return result == NULL ? 0 : result->optional_magic;
}

uint16_t tw_pe_result_characteristics(const tw_pe_result *result) {
    return result == NULL ? 0 : result->characteristics;
}

uint32_t tw_pe_result_coff_timestamp(const tw_pe_result *result) {
    return result == NULL ? 0 : result->coff_timestamp;
}

uint64_t tw_pe_result_image_base(const tw_pe_result *result) {
    return result == NULL ? 0 : result->image_base;
}

uint32_t tw_pe_result_entry_point_rva(const tw_pe_result *result) {
    return result == NULL ? 0 : result->entry_point_rva;
}

uint32_t tw_pe_result_section_alignment(const tw_pe_result *result) {
    return result == NULL ? 0 : result->section_alignment;
}

uint32_t tw_pe_result_file_alignment(const tw_pe_result *result) {
    return result == NULL ? 0 : result->file_alignment;
}

uint32_t tw_pe_result_size_of_image(const tw_pe_result *result) {
    return result == NULL ? 0 : result->size_of_image;
}

uint32_t tw_pe_result_size_of_headers(const tw_pe_result *result) {
    return result == NULL ? 0 : result->size_of_headers;
}

uint16_t tw_pe_result_subsystem(const tw_pe_result *result) {
    return result == NULL ? 0 : result->subsystem;
}

uint16_t tw_pe_result_dll_characteristics(const tw_pe_result *result) {
    return result == NULL ? 0 : result->dll_characteristics;
}

uint32_t tw_pe_result_warning_flags(const tw_pe_result *result) {
    return result == NULL ? 0 : result->warning_flags;
}

uint64_t tw_pe_result_overlay_offset(const tw_pe_result *result) {
    return result == NULL ? 0 : result->overlay_offset;
}

uint64_t tw_pe_result_overlay_size(const tw_pe_result *result) {
    return result == NULL ? 0 : result->overlay_size;
}

uint16_t tw_pe_result_section_count(const tw_pe_result *result) {
    return result == NULL ? 0 : result->section_count;
}

static const tw_pe_section_data *get_section(const tw_pe_result *result, uint16_t index) {
    if (result == NULL || index >= result->section_count) return NULL;
    return &result->sections[index];
}

const char *tw_pe_result_section_name(const tw_pe_result *result, uint16_t index) {
    const tw_pe_section_data *section = get_section(result, index);
    return section == NULL ? "" : section->name;
}

uint32_t tw_pe_result_section_virtual_address(const tw_pe_result *result, uint16_t index) {
    const tw_pe_section_data *section = get_section(result, index);
    return section == NULL ? 0 : section->virtual_address;
}

uint32_t tw_pe_result_section_virtual_size(const tw_pe_result *result, uint16_t index) {
    const tw_pe_section_data *section = get_section(result, index);
    return section == NULL ? 0 : section->virtual_size;
}

uint32_t tw_pe_result_section_raw_offset(const tw_pe_result *result, uint16_t index) {
    const tw_pe_section_data *section = get_section(result, index);
    return section == NULL ? 0 : section->raw_offset;
}

uint32_t tw_pe_result_section_raw_size(const tw_pe_result *result, uint16_t index) {
    const tw_pe_section_data *section = get_section(result, index);
    return section == NULL ? 0 : section->raw_size;
}

uint32_t tw_pe_result_section_characteristics(const tw_pe_result *result, uint16_t index) {
    const tw_pe_section_data *section = get_section(result, index);
    return section == NULL ? 0 : section->characteristics;
}

double tw_pe_result_section_entropy(const tw_pe_result *result, uint16_t index) {
    const tw_pe_section_data *section = get_section(result, index);
    return section == NULL ? 0.0 : section->entropy;
}

uint8_t tw_pe_result_section_is_truncated(const tw_pe_result *result, uint16_t index) {
    const tw_pe_section_data *section = get_section(result, index);
    return section == NULL ? 0u : section->is_truncated;
}
