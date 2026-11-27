#ifndef TWILIGHT_NATIVE_H
#define TWILIGHT_NATIVE_H

#include <stdint.h>

#define TW_ABI_VERSION 2u

#define TW_PE_WARNING_TRUNCATED_SECTION 0x00000001u
#define TW_PE_WARNING_ENTRY_POINT_OUTSIDE_SECTIONS 0x00000002u
#define TW_PE_WARNING_OVERLAPPING_RAW_SECTIONS 0x00000004u
#define TW_PE_WARNING_ZERO_SECTIONS 0x00000008u
#define TW_PE_WARNING_INVALID_ALIGNMENT 0x00000010u
#define TW_PE_WARNING_INVALID_CERTIFICATE_TABLE 0x00000020u
#define TW_PE_WARNING_ENTROPY_SAMPLED 0x00000040u

#if defined(_WIN32)
#  if defined(TWILIGHT_NATIVE_BUILD)
#    define TW_API __declspec(dllexport)
#  else
#    define TW_API __declspec(dllimport)
#  endif
#else
#  define TW_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef enum tw_status {
    TW_OK = 0,
    TW_ERROR_INVALID_ARGUMENT = 1,
    TW_ERROR_IO = 2,
    TW_ERROR_UNSUPPORTED = 3,
    TW_ERROR_OUT_OF_MEMORY = 4,
    TW_ERROR_INTERNAL = 5
} tw_status;

typedef struct tw_scan_options {
    uint32_t abi_version;
    uint32_t min_ascii_string_length;
    uint32_t flags;
} tw_scan_options;

typedef struct tw_scan_result tw_scan_result;
typedef struct tw_pe_result tw_pe_result;

TW_API uint32_t tw_abi_version(void);
TW_API tw_status tw_scan_file(
    const char *path_utf8,
    const tw_scan_options *options,
    tw_scan_result **out_result
);
TW_API void tw_scan_result_free(tw_scan_result *result);
TW_API uint64_t tw_scan_result_file_size(const tw_scan_result *result);
TW_API double tw_scan_result_entropy(const tw_scan_result *result);
TW_API uint64_t tw_scan_result_ascii_string_count(const tw_scan_result *result);
TW_API const char *tw_scan_result_sha256(const tw_scan_result *result);

TW_API tw_status tw_pe_analyze_file(const char *path_utf8, tw_pe_result **out_result);
TW_API void tw_pe_result_free(tw_pe_result *result);
TW_API uint64_t tw_pe_result_file_size(const tw_pe_result *result);
TW_API uint16_t tw_pe_result_machine(const tw_pe_result *result);
TW_API uint16_t tw_pe_result_optional_magic(const tw_pe_result *result);
TW_API uint16_t tw_pe_result_characteristics(const tw_pe_result *result);
TW_API uint32_t tw_pe_result_coff_timestamp(const tw_pe_result *result);
TW_API uint64_t tw_pe_result_image_base(const tw_pe_result *result);
TW_API uint32_t tw_pe_result_entry_point_rva(const tw_pe_result *result);
TW_API uint32_t tw_pe_result_section_alignment(const tw_pe_result *result);
TW_API uint32_t tw_pe_result_file_alignment(const tw_pe_result *result);
TW_API uint32_t tw_pe_result_size_of_image(const tw_pe_result *result);
TW_API uint32_t tw_pe_result_size_of_headers(const tw_pe_result *result);
TW_API uint16_t tw_pe_result_subsystem(const tw_pe_result *result);
TW_API uint16_t tw_pe_result_dll_characteristics(const tw_pe_result *result);
TW_API uint32_t tw_pe_result_warning_flags(const tw_pe_result *result);
TW_API uint64_t tw_pe_result_overlay_offset(const tw_pe_result *result);
TW_API uint64_t tw_pe_result_overlay_size(const tw_pe_result *result);
TW_API uint16_t tw_pe_result_section_count(const tw_pe_result *result);
TW_API const char *tw_pe_result_section_name(const tw_pe_result *result, uint16_t index);
TW_API uint32_t tw_pe_result_section_virtual_address(const tw_pe_result *result, uint16_t index);
TW_API uint32_t tw_pe_result_section_virtual_size(const tw_pe_result *result, uint16_t index);
TW_API uint32_t tw_pe_result_section_raw_offset(const tw_pe_result *result, uint16_t index);
TW_API uint32_t tw_pe_result_section_raw_size(const tw_pe_result *result, uint16_t index);
TW_API uint32_t tw_pe_result_section_characteristics(const tw_pe_result *result, uint16_t index);
TW_API double tw_pe_result_section_entropy(const tw_pe_result *result, uint16_t index);
TW_API uint8_t tw_pe_result_section_is_truncated(const tw_pe_result *result, uint16_t index);
TW_API const char *tw_last_error(void);

#ifdef __cplusplus
}
#endif

#endif
