#define _GNU_SOURCE

#include "sha256.h"
#include "miniz_tinfl.h"
#include "urp/payload_frame.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#define URP_ELF_CLASS_64 2U
#define URP_ELF_DATA_LSB 1U
#define URP_ELF_VERSION_CURRENT 1U
#define URP_ELF_TYPE_EXEC 2U
#define URP_PT_LOAD 1U
#define URP_PT_INTERP 3U
#define URP_PF_X 1U
#define URP_EXIT_FILE_SYSTEM 3
#define URP_EXIT_VALIDATION 4
#define URP_EXIT_INTEGRITY 5
#define URP_MAX_ARGUMENTS 4096U
#define URP_LAUNCHER_ABI_MARKER "URPROTECT-AARCH64-LAUNCHER-V3"
#define URP_MEMFD_CLOEXEC 1U
#define URP_MEMFD_EXEC 0x0010U

static const uint8_t urp_header_magic[8] = {'U', 'R', 'P', 'C', 'K', '0', '1', 0};
static const uint8_t urp_trailer_magic[8] = {'U', 'R', 'T', 'R', 'A', 'I', 'L', '1'};
static const char urp_launcher_abi_marker[] = URP_LAUNCHER_ABI_MARKER;

typedef struct urp_frame_view {
    const uint8_t *source_name;
    size_t source_name_size;
    const uint8_t *encoded;
    size_t encoded_size;
    uint64_t source_size;
    const uint8_t *source_sha256;
    const uint8_t *encoded_sha256;
} urp_frame_view;

static size_t urp_string_length(const char *value)
{
    return strlen(value);
}

static int urp_write_all(int fd, const void *buffer, size_t size)
{
    const uint8_t *bytes = (const uint8_t *)buffer;
    size_t offset = 0;
    while (offset < size) {
        ssize_t written = write(fd, bytes + offset, size - offset);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            return 0;
        }
        offset += (size_t)written;
    }
    return 1;
}

static int urp_launcher_abi_is_valid(void)
{
    volatile const char *marker = urp_launcher_abi_marker;
    static const char expected[] = URP_LAUNCHER_ABI_MARKER;
    for (size_t index = 0U; index < sizeof(URP_LAUNCHER_ABI_MARKER); ++index) {
        if (marker[index] != expected[index]) {
            return 0;
        }
    }
    return 1;
}

static int urp_report(int status, const char *code, const char *message)
{
    (void)urp_write_all(STDERR_FILENO, code, urp_string_length(code));
    (void)urp_write_all(STDERR_FILENO, ": ", 2U);
    (void)urp_write_all(STDERR_FILENO, message, urp_string_length(message));
    (void)urp_write_all(STDERR_FILENO, "\n", 1U);
    return status;
}

static int urp_report_errno(int status, const char *code, const char *message, int error_number)
{
    char digits[10];
    size_t digit_count = 0U;
    unsigned int value = (unsigned int)error_number;
    do {
        digits[digit_count++] = (char)('0' + (value % 10U));
        value /= 10U;
    } while (value != 0U && digit_count < sizeof(digits));

    (void)urp_write_all(STDERR_FILENO, code, urp_string_length(code));
    (void)urp_write_all(STDERR_FILENO, ": ", 2U);
    (void)urp_write_all(STDERR_FILENO, message, urp_string_length(message));
    (void)urp_write_all(STDERR_FILENO, " (errno=", 8U);
    while (digit_count > 0U) {
        --digit_count;
        (void)urp_write_all(STDERR_FILENO, &digits[digit_count], 1U);
    }
    (void)urp_write_all(STDERR_FILENO, ")\n", 2U);
    return status;
}

static int urp_format_proc_fd_path(int fd, char *path, size_t path_capacity)
{
    static const char prefix[] = "/proc/self/fd/";
    char reversed_digits[10];
    size_t digit_count = 0U;
    unsigned int value;
    size_t prefix_length = sizeof(prefix) - 1U;

    if (fd < 0 || path_capacity <= prefix_length) {
        return 0;
    }
    value = (unsigned int)fd;
    do {
        reversed_digits[digit_count] = (char)('0' + (value % 10U));
        ++digit_count;
        value /= 10U;
    } while (value != 0U && digit_count < sizeof(reversed_digits));
    if (value != 0U || prefix_length + digit_count >= path_capacity) {
        return 0;
    }
    memcpy(path, prefix, prefix_length);
    for (size_t index = 0U; index < digit_count; ++index) {
        path[prefix_length + index] = reversed_digits[digit_count - index - 1U];
    }
    path[prefix_length + digit_count] = '\0';
    return 1;
}

static long urp_execveat(int directory_fd, const char *path, char *const argv[], char *const envp[], int flags)
{
#ifdef URP_TEST_FORCE_EMPTY_PATH_EACCES
    static int rejected_empty_path;
    if (!rejected_empty_path && path != NULL && path[0] == '\0' && (flags & AT_EMPTY_PATH) != 0) {
        rejected_empty_path = 1;
        errno = EACCES;
        return -1L;
    }
#endif
    return syscall(SYS_execveat, directory_fd, path, argv, envp, flags);
}

static long execveat_empty_path_with_proc_fd_fallback(
    int payload_fd,
    char *const argv[],
    char *const envp[],
    int *primary_errno,
    int *fallback_invoked,
    int *fallback_errno)
{
    char proc_fd_path[32];
    long result = urp_execveat(payload_fd, "", argv, envp, AT_EMPTY_PATH);
    *primary_errno = 0;
    *fallback_invoked = 0;
    *fallback_errno = 0;
    if (result >= 0L) {
        return result;
    }
    *primary_errno = errno;
    if (*primary_errno != EACCES) {
        return -1L;
    }
    *fallback_invoked = 1;
    if (!urp_format_proc_fd_path(payload_fd, proc_fd_path, sizeof(proc_fd_path))) {
        *fallback_errno = EOVERFLOW;
        errno = EOVERFLOW;
        return -1L;
    }
    result = urp_execveat(AT_FDCWD, proc_fd_path, argv, envp, 0);
    if (result < 0L) {
        *fallback_errno = errno;
    }
    return result;
}

static long urp_create_executable_memfd(const char *name)
{
    long result = syscall(
        SYS_memfd_create,
        name,
        URP_MEMFD_CLOEXEC | URP_MEMFD_EXEC);
    if (result >= 0L || errno != EINVAL) {
        return result;
    }
    return syscall(SYS_memfd_create, name, URP_MEMFD_CLOEXEC);
}

static uint16_t urp_read_u16_le(const uint8_t *bytes)
{
    return (uint16_t)bytes[0]
        | (uint16_t)((uint16_t)bytes[1] << 8U);
}

static uint32_t urp_read_u32_le(const uint8_t *bytes)
{
    return (uint32_t)bytes[0]
        | ((uint32_t)bytes[1] << 8U)
        | ((uint32_t)bytes[2] << 16U)
        | ((uint32_t)bytes[3] << 24U);
}

static uint64_t urp_read_u64_le(const uint8_t *bytes)
{
    uint64_t value = 0;
    for (size_t index = 0; index < 8U; ++index) {
        value |= (uint64_t)bytes[index] << (index * 8U);
    }
    return value;
}

static int urp_checked_add_u64(uint64_t left, uint64_t right, uint64_t *result)
{
    if (right > UINT64_MAX - left) {
        return 0;
    }
    *result = left + right;
    return 1;
}

static int urp_checked_mul_u64(uint64_t left, uint64_t right, uint64_t *result)
{
    if (left != 0U && right > UINT64_MAX / left) {
        return 0;
    }
    *result = left * right;
    return 1;
}

static int urp_u64_to_size(uint64_t value, size_t *result)
{
    if (value > (uint64_t)SIZE_MAX) {
        return 0;
    }
    *result = (size_t)value;
    return 1;
}

static int urp_range_in_file(
    size_t file_size,
    uint64_t offset,
    uint64_t length,
    size_t *offset_out,
    size_t *length_out)
{
    uint64_t end;
    if (!urp_checked_add_u64(offset, length, &end)
        || end > (uint64_t)file_size) {
        return 0;
    }
    if (offset_out != NULL && !urp_u64_to_size(offset, offset_out)) {
        return 0;
    }
    if (length_out != NULL && !urp_u64_to_size(length, length_out)) {
        return 0;
    }
    return 1;
}

static int urp_constant_time_equal(const uint8_t *left, const uint8_t *right, size_t size)
{
    uint8_t difference = 0;
    for (size_t index = 0; index < size; ++index) {
        difference |= (uint8_t)(left[index] ^ right[index]);
    }
    return difference == 0;
}

static int urp_is_continuation(uint8_t value)
{
    return (value & 0xC0U) == 0x80U;
}

static int urp_is_unicode_whitespace(uint32_t codepoint)
{
    return (codepoint <= 0x20U)
        || codepoint == 0x85U
        || codepoint == 0xA0U
        || codepoint == 0x1680U
        || (codepoint >= 0x2000U && codepoint <= 0x200AU)
        || codepoint == 0x2028U
        || codepoint == 0x2029U
        || codepoint == 0x202FU
        || codepoint == 0x205FU
        || codepoint == 0x3000U;
}

static int urp_validate_source_name(const uint8_t *bytes, size_t size)
{
    if (size == 0U || (size == 1U && bytes[0] == '.')
        || (size == 2U && bytes[0] == '.' && bytes[1] == '.')) {
        return 0;
    }

    size_t offset = 0;
    int has_non_whitespace = 0;
    while (offset < size) {
        uint8_t first = bytes[offset];
        uint32_t codepoint;
        size_t width;
        if (first < 0x80U) {
            codepoint = first;
            width = 1U;
        } else if (first >= 0xC2U && first <= 0xDFU) {
            if (offset + 2U > size || !urp_is_continuation(bytes[offset + 1U])) {
                return 0;
            }
            codepoint = ((uint32_t)(first & 0x1FU) << 6U)
                | (uint32_t)(bytes[offset + 1U] & 0x3FU);
            width = 2U;
        } else if (first >= 0xE0U && first <= 0xEFU) {
            if (offset + 3U > size
                || !urp_is_continuation(bytes[offset + 1U])
                || !urp_is_continuation(bytes[offset + 2U])) {
                return 0;
            }
            uint8_t second = bytes[offset + 1U];
            if ((first == 0xE0U && second < 0xA0U)
                || (first == 0xEDU && second >= 0xA0U)) {
                return 0;
            }
            codepoint = ((uint32_t)(first & 0x0FU) << 12U)
                | ((uint32_t)(second & 0x3FU) << 6U)
                | (uint32_t)(bytes[offset + 2U] & 0x3FU);
            width = 3U;
        } else if (first >= 0xF0U && first <= 0xF4U) {
            if (offset + 4U > size
                || !urp_is_continuation(bytes[offset + 1U])
                || !urp_is_continuation(bytes[offset + 2U])
                || !urp_is_continuation(bytes[offset + 3U])) {
                return 0;
            }
            uint8_t second = bytes[offset + 1U];
            if ((first == 0xF0U && second < 0x90U)
                || (first == 0xF4U && second >= 0x90U)) {
                return 0;
            }
            codepoint = ((uint32_t)(first & 0x07U) << 18U)
                | ((uint32_t)(second & 0x3FU) << 12U)
                | ((uint32_t)(bytes[offset + 2U] & 0x3FU) << 6U)
                | (uint32_t)(bytes[offset + 3U] & 0x3FU);
            width = 4U;
        } else {
            return 0;
        }

        for (size_t index = 0; index < width; ++index) {
            if (bytes[offset + index] == 0U
                || bytes[offset + index] == (uint8_t)'/'
                || bytes[offset + index] == (uint8_t)'\\') {
                return 0;
            }
        }
        if (!urp_is_unicode_whitespace(codepoint)) {
            has_non_whitespace = 1;
        }
        offset += width;
    }
    return has_non_whitespace;
}

static int urp_read_self(uint8_t **bytes_out, size_t *size_out)
{
    *bytes_out = NULL;
    *size_out = 0;
    int fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }

    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size <= 0) {
        (void)close(fd);
        return 0;
    }
    uint64_t file_size = (uint64_t)info.st_size;
    size_t size;
    if (file_size > URP_FRAME_MAX_WRAPPER_SIZE || !urp_u64_to_size(file_size, &size)) {
        (void)close(fd);
        return 0;
    }

    uint8_t *bytes = (uint8_t *)malloc(size);
    if (bytes == NULL) {
        (void)close(fd);
        return 0;
    }
    size_t offset = 0;
    while (offset < size) {
        if ((uint64_t)offset > (uint64_t)INT64_MAX) {
            free(bytes);
            (void)close(fd);
            return 0;
        }
        ssize_t read_count = pread(fd, bytes + offset, size - offset, (off_t)offset);
        if (read_count < 0 && errno == EINTR) {
            continue;
        }
        if (read_count <= 0) {
            free(bytes);
            (void)close(fd);
            return 0;
        }
        offset += (size_t)read_count;
    }
    (void)close(fd);
    *bytes_out = bytes;
    *size_out = size;
    return 1;
}

static int urp_parse_frame(
    const uint8_t *wrapper,
    size_t wrapper_size,
    urp_frame_view *frame)
{
    if (wrapper_size < URP_FRAME_TRAILER_SIZE) {
        return 0;
    }
    const uint8_t *trailer = wrapper + (wrapper_size - URP_FRAME_TRAILER_SIZE);
    if (memcmp(trailer, urp_trailer_magic, sizeof(urp_trailer_magic)) != 0) {
        return 0;
    }

    uint64_t frame_offset = urp_read_u64_le(trailer + URP_FRAME_TRAILER_FRAME_OFFSET);
    uint64_t frame_length = urp_read_u64_le(trailer + URP_FRAME_TRAILER_LENGTH_OFFSET);
    uint64_t frame_end;
    uint64_t wrapper_end;
    if (frame_length < URP_FRAME_HEADER_SIZE
        || !urp_checked_add_u64(frame_offset, frame_length, &frame_end)
        || !urp_checked_add_u64(frame_end, URP_FRAME_TRAILER_SIZE, &wrapper_end)
        || wrapper_end != (uint64_t)wrapper_size
        || frame_offset > (uint64_t)wrapper_size) {
        return 0;
    }

    size_t frame_offset_size;
    size_t frame_length_size;
    if (!urp_u64_to_size(frame_offset, &frame_offset_size)
        || !urp_u64_to_size(frame_length, &frame_length_size)) {
        return 0;
    }
    const uint8_t *header = wrapper + frame_offset_size;
    if (memcmp(header, urp_header_magic, sizeof(urp_header_magic)) != 0
        || urp_read_u16_le(header + URP_FRAME_VERSION_OFFSET) != URP_FRAME_VERSION
        || urp_read_u16_le(header + URP_FRAME_HEADER_SIZE_OFFSET) != URP_FRAME_HEADER_SIZE
        || urp_read_u32_le(header + URP_FRAME_FLAGS_OFFSET) != URP_FRAME_DEFLATE_FLAG
        || urp_read_u16_le(header + URP_FRAME_MACHINE_OFFSET) != URP_FRAME_MACHINE_AARCH64
        || urp_read_u16_le(header + URP_FRAME_TYPE_OFFSET) != URP_FRAME_TYPE_DYN) {
        return 0;
    }

    if (urp_read_u32_le(header + URP_FRAME_PROFILE_OFFSET) != URP_PROFILE_OUTER_EXECVEAT
        || urp_read_u32_le(header + URP_FRAME_RESERVED_OFFSET) != 0U) {
        return 0;
    }
    for (size_t index = URP_FRAME_HOST_ABI_OFFSET;
         index < URP_FRAME_PROFILE_OFFSET;
         ++index) {
        if (header[index] != 0U) {
            return 0;
        }
    }

    uint32_t source_name_size_u32 = urp_read_u32_le(header + URP_FRAME_SOURCE_NAME_SIZE_OFFSET);
    uint64_t source_size = urp_read_u64_le(header + URP_FRAME_SOURCE_SIZE_OFFSET);
    uint64_t encoded_size_u64 = urp_read_u64_le(header + URP_FRAME_ENCODED_SIZE_OFFSET);
    uint64_t encoded_offset = urp_read_u64_le(header + URP_FRAME_ENCODED_OFFSET_OFFSET);
    if (source_name_size_u32 > URP_FRAME_MAX_SOURCE_NAME
        || source_size > URP_FRAME_MAX_SOURCE_SIZE
        || encoded_size_u64 > URP_FRAME_MAX_ENCODED_SIZE
        || (uint64_t)source_name_size_u32 > frame_length - URP_FRAME_HEADER_SIZE) {
        return 0;
    }

    size_t source_name_size;
    size_t encoded_size;
    if (!urp_u64_to_size((uint64_t)source_name_size_u32, &source_name_size)
        || !urp_u64_to_size(encoded_size_u64, &encoded_size)
        || !urp_validate_source_name(header + URP_FRAME_HEADER_SIZE, source_name_size)) {
        return 0;
    }

    uint64_t name_offset;
    uint64_t frame_relative_end;
    if (!urp_checked_add_u64(URP_FRAME_HEADER_SIZE, (uint64_t)source_name_size, &name_offset)
        || encoded_offset != name_offset
        || !urp_checked_add_u64(encoded_offset, encoded_size_u64, &frame_relative_end)
        || frame_relative_end != frame_length
        || frame_length_size != URP_FRAME_HEADER_SIZE + source_name_size + encoded_size) {
        return 0;
    }

    size_t encoded_offset_size;
    size_t frame_payload_offset;
    if (!urp_u64_to_size(encoded_offset, &encoded_offset_size)
        || !urp_checked_add_u64(frame_offset, encoded_offset, &frame_payload_offset)
        || !urp_u64_to_size(frame_payload_offset, &encoded_offset_size)
        || encoded_offset_size > wrapper_size
        || encoded_size > wrapper_size - encoded_offset_size) {
        return 0;
    }

    frame->source_name = header + URP_FRAME_HEADER_SIZE;
    frame->source_name_size = source_name_size;
    frame->encoded = wrapper + encoded_offset_size;
    frame->encoded_size = encoded_size;
    frame->source_size = source_size;
    frame->source_sha256 = header + URP_FRAME_SOURCE_SHA256_OFFSET;
    frame->encoded_sha256 = header + URP_FRAME_ENCODED_SHA256_OFFSET;
    return 1;
}

static int urp_decode_frame(
    const urp_frame_view *frame,
    uint8_t **source_out,
    size_t *source_size_out)
{
    size_t source_size;
    if (!urp_u64_to_size(frame->source_size, &source_size)
        || source_size == 0U) {
        return 0;
    }

    uint8_t encoded_digest[URP_FRAME_SHA256_SIZE];
    urp_sha256_context encoded_context;
    urp_sha256_init(&encoded_context);
    urp_sha256_update(&encoded_context, frame->encoded, frame->encoded_size);
    urp_sha256_final(&encoded_context, encoded_digest);
    if (!urp_constant_time_equal(encoded_digest, frame->encoded_sha256, URP_FRAME_SHA256_SIZE)) {
        return -1;
    }

    uint8_t *source = (uint8_t *)malloc(source_size);
    if (source == NULL) {
        return 0;
    }

    tinfl_decompressor decompressor;
    tinfl_init(&decompressor);
    size_t input_size = frame->encoded_size;
    size_t output_size = source_size;
    tinfl_status status = tinfl_decompress(
        &decompressor,
        frame->encoded,
        &input_size,
        source,
        source,
        &output_size,
        TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF);
    if (status != TINFL_STATUS_DONE
        || input_size != frame->encoded_size
        || output_size != source_size) {
        free(source);
        return 0;
    }

    uint8_t source_digest[URP_FRAME_SHA256_SIZE];
    urp_sha256_context source_context;
    urp_sha256_init(&source_context);
    urp_sha256_update(&source_context, source, source_size);
    urp_sha256_final(&source_context, source_digest);
    if (!urp_constant_time_equal(source_digest, frame->source_sha256, URP_FRAME_SHA256_SIZE)) {
        free(source);
        return -1;
    }

    *source_out = source;
    *source_size_out = source_size;
    return 1;
}

static int urp_validate_interpreter(const uint8_t *bytes, size_t size)
{
    const char *linux_suffix = "ld-linux-aarch64.so.1";
    const char *musl_suffix = "ld-musl-aarch64.so.1";
    const char *bionic_path = "/system/bin/linker64";
    size_t path_size = 0;
    while (path_size < size && bytes[path_size] != 0U) {
        ++path_size;
    }
    if (path_size == 0U || path_size == size || bytes[0] != '/') {
        return 0;
    }
    size_t linux_length = strlen(linux_suffix);
    size_t musl_length = strlen(musl_suffix);
    size_t bionic_length = strlen(bionic_path);
    int linux_match = path_size >= linux_length
        && memcmp(bytes + path_size - linux_length, linux_suffix, linux_length) == 0;
    int musl_match = path_size >= musl_length
        && memcmp(bytes + path_size - musl_length, musl_suffix, musl_length) == 0;
    int bionic_match = path_size == bionic_length
        && memcmp(bytes, bionic_path, bionic_length) == 0;
    return linux_match || musl_match || bionic_match;
}

static int urp_validate_recovered_elf(const uint8_t *source, size_t source_size)
{
    uint16_t elf_type = source_size >= 18U ? urp_read_u16_le(source + 16U) : 0U;
    if (source_size < 64U
        || source[0] != 0x7FU
        || source[1] != 'E'
        || source[2] != 'L'
        || source[3] != 'F'
        || source[4] != 2U
        || source[5] != 1U
        || source[6] != URP_ELF_VERSION_CURRENT
        || (elf_type != URP_FRAME_TYPE_DYN && elf_type != URP_ELF_TYPE_EXEC)
        || urp_read_u16_le(source + 18U) != URP_FRAME_MACHINE_AARCH64
        || urp_read_u32_le(source + 20U) != URP_ELF_VERSION_CURRENT
        || urp_read_u16_le(source + 52U) != 64U
        || urp_read_u16_le(source + 54U) != 56U) {
        return 0;
    }

    uint64_t program_header_offset = urp_read_u64_le(source + 32U);
    uint16_t program_header_count = urp_read_u16_le(source + 56U);
    uint64_t program_header_size;
    uint64_t program_header_end;
    if (program_header_count == 0U
        || !urp_checked_mul_u64(56U, program_header_count, &program_header_size)
        || !urp_checked_add_u64(program_header_offset, program_header_size, &program_header_end)
        || program_header_end > (uint64_t)source_size) {
        return 0;
    }

    uint64_t entry = urp_read_u64_le(source + 24U);
    int has_load = 0;
    int has_executable_entry = 0;
    int has_interpreter = 0;
    int has_dynamic = 0;
    for (uint16_t index = 0; index < program_header_count; ++index) {
        uint64_t current_offset;
        if (!urp_checked_add_u64(program_header_offset, (uint64_t)index * 56U, &current_offset)) {
            return 0;
        }
        size_t current_offset_size;
        if (!urp_u64_to_size(current_offset, &current_offset_size)) {
            return 0;
        }
        const uint8_t *program = source + current_offset_size;
        uint32_t type = urp_read_u32_le(program);
        uint32_t flags = urp_read_u32_le(program + 4U);
        uint64_t file_offset = urp_read_u64_le(program + 8U);
        uint64_t virtual_address = urp_read_u64_le(program + 16U);
        uint64_t file_size = urp_read_u64_le(program + 32U);
        uint64_t memory_size = urp_read_u64_le(program + 40U);
        uint64_t segment_end;
        if (type == URP_PT_LOAD) {
            has_load = 1;
            if (file_size > memory_size
                || !urp_checked_add_u64(file_offset, file_size, &segment_end)
                || segment_end > (uint64_t)source_size
                || !urp_checked_add_u64(virtual_address, memory_size, &segment_end)) {
                return 0;
            }
            if ((flags & URP_PF_X) != 0U
                && entry >= virtual_address
                && entry - virtual_address < file_size) {
                has_executable_entry = 1;
            }
        } else if (type == URP_PT_INTERP) {
            if (has_interpreter
                || !urp_range_in_file(source_size, file_offset, file_size, NULL, NULL)) {
                return 0;
            }
            size_t interpreter_offset;
            size_t interpreter_size;
            if (!urp_range_in_file(
                    source_size,
                    file_offset,
                    file_size,
                    &interpreter_offset,
                    &interpreter_size)
                || !urp_validate_interpreter(source + interpreter_offset, interpreter_size)) {
                return 0;
            }
            has_interpreter = 1;
        } else if (type == 2U) {
            has_dynamic = 1;
        }
    }
    if (elf_type == URP_ELF_TYPE_EXEC && (!has_dynamic || !has_interpreter)) {
        return 0;
    }

    return has_load && has_executable_entry && (!has_dynamic || has_interpreter);
}

static int urp_write_payload_and_exec(
    const urp_frame_view *frame,
    const uint8_t *source,
    size_t source_size,
    int argc,
    char *const argv[],
    char *const envp[])
{
    if (argc <= 0 || (uint32_t)argc > URP_MAX_ARGUMENTS) {
        return urp_report(URP_EXIT_VALIDATION, "InvalidArgument", "the command line is outside the supported bounds");
    }

    char source_name[URP_FRAME_MAX_SOURCE_NAME + 1U];
    memcpy(source_name, frame->source_name, frame->source_name_size);
    source_name[frame->source_name_size] = '\0';

    long memfd_result = urp_create_executable_memfd("urprotect-payload");
    if (memfd_result < 0L || memfd_result > (long)INT_MAX) {
        int error_number = memfd_result < 0L ? errno : EOVERFLOW;
        return urp_report_errno(
            URP_EXIT_FILE_SYSTEM,
            "OutputIoFailure",
            "could not create an anonymous payload image",
            error_number);
    }
    int payload_fd = (int)memfd_result;

    size_t offset = 0;
    int write_ok = 1;
    while (offset < source_size) {
        ssize_t written = write(payload_fd, source + offset, source_size - offset);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            write_ok = 0;
            break;
        }
        offset += (size_t)written;
    }
    if (write_ok && fchmod(payload_fd, 0700) != 0) {
        write_ok = 0;
    }
    if (write_ok && fsync(payload_fd) != 0) {
        write_ok = 0;
    }
    if (!write_ok) {
        (void)close(payload_fd);
        return urp_report(URP_EXIT_FILE_SYSTEM, "OutputIoFailure", "could not persist the anonymous payload image");
    }

    size_t argument_count = (size_t)argc;
    if (argument_count > (SIZE_MAX / sizeof(char *)) - 1U) {
        (void)close(payload_fd);
        return urp_report(URP_EXIT_VALIDATION, "InvalidArgument", "the command line size overflows the launcher bounds");
    }
    char **exec_argv = (char **)malloc((argument_count + 1U) * sizeof(char *));
    if (exec_argv == NULL) {
        (void)close(payload_fd);
        return urp_report(URP_EXIT_FILE_SYSTEM, "OutputIoFailure", "could not allocate the recovered argument vector");
    }
    exec_argv[0] = source_name;
    for (size_t index = 1U; index < argument_count; ++index) {
        exec_argv[index] = argv[index];
    }
    exec_argv[argument_count] = NULL;

    int primary_errno = 0;
    int fallback_invoked = 0;
    int fallback_errno = 0;
    (void)execveat_empty_path_with_proc_fd_fallback(
        payload_fd,
        exec_argv,
        envp,
        &primary_errno,
        &fallback_invoked,
        &fallback_errno);
    free(exec_argv);
    (void)close(payload_fd);
    if (fallback_invoked) {
        (void)urp_report_errno(
            URP_EXIT_FILE_SYSTEM,
            "OutputIoFailure",
            "execveat(AT_EMPTY_PATH) failed for the recovered payload",
            primary_errno);
        return urp_report_errno(
            URP_EXIT_FILE_SYSTEM,
            "OutputIoFailure",
            "execveat(/proc/self/fd) fallback failed for the recovered payload",
            fallback_errno);
    }
    return urp_report_errno(
        URP_EXIT_FILE_SYSTEM,
        "OutputIoFailure",
        "execveat failed for the recovered payload",
        primary_errno);
}

int main(int argc, char **argv, char **envp)
{
    if (!urp_launcher_abi_is_valid()) {
        return urp_report(URP_EXIT_VALIDATION, "LauncherAbiMismatch", "the native launcher ABI marker is invalid");
    }

    uint8_t *wrapper = NULL;
    size_t wrapper_size = 0;
    if (!urp_read_self(&wrapper, &wrapper_size)) {
        return urp_report(URP_EXIT_FILE_SYSTEM, "InputIoFailure", "could not inspect /proc/self/exe");
    }

    urp_frame_view frame;
    if (!urp_parse_frame(wrapper, wrapper_size, &frame)) {
        free(wrapper);
        return urp_report(URP_EXIT_VALIDATION, "WrapperMalformed", "the current payload frame or trailer is malformed");
    }

    uint8_t *source = NULL;
    size_t source_size = 0;
    int decode_result = urp_decode_frame(&frame, &source, &source_size);
    if (decode_result < 0) {
        free(wrapper);
        return urp_report(URP_EXIT_INTEGRITY, "PayloadIntegrityMismatch", "the payload digest does not match");
    }
    if (decode_result == 0 || source == NULL) {
        free(wrapper);
        return urp_report(URP_EXIT_VALIDATION, "PayloadMalformed", "the raw-deflate payload is invalid or exceeds its bounds");
    }
    if (!urp_validate_recovered_elf(source, source_size)) {
        free(source);
        free(wrapper);
        return urp_report(URP_EXIT_VALIDATION, "UnsupportedPackInput", "the recovered payload is not a supported AArch64 executable");
    }

    int result = urp_write_payload_and_exec(&frame, source, source_size, argc, argv, envp);
    free(source);
    free(wrapper);
    return result;
}
