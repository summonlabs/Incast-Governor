// Incast Governor - crash-safe durable store implementation.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include "incast/durable.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <optional>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "incast/state.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <io.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace incast {
namespace {

inline constexpr std::uint32_t kJournalRecordMagic = 0x31524749u;  // 'IGR1'
inline constexpr std::size_t kJournalRecordHeaderBytes = 16;
inline constexpr std::string_view kJournalFileHeader = "IGJRNL01";
inline constexpr std::size_t kJournalFileHeaderBytes = 12;
inline constexpr std::size_t kJournalSearchBlockBytes = 64 * 1024;

// A scanner or a backup may hold a file for a moment. It is asked for again
// this often before the operation is given up.
inline constexpr int kBusyAttempts = 100;
inline constexpr std::chrono::milliseconds kBusyPause{10};

// Opens by the path itself and never by a converted name: a directory outside
// the system code page has no narrow name on Windows.
[[nodiscard]] std::FILE* open_for_writing(const std::filesystem::path& path, bool append) {
#if defined(_WIN32)
    for (int attempt = 0;; ++attempt) {
        std::FILE* handle = _wfopen(path.c_str(), append ? L"ab" : L"wb");
        if (handle != nullptr || _doserrno != ERROR_SHARING_VIOLATION || attempt == kBusyAttempts) return handle;
        std::this_thread::sleep_for(kBusyPause);
    }
#else
    return std::fopen(path.c_str(), append ? "ab" : "wb");
#endif
}

[[nodiscard]] std::ifstream open_for_reading(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    for (int attempt = 0; !stream && attempt < kBusyAttempts; ++attempt) {
        std::this_thread::sleep_for(kBusyPause);
        stream.clear();
        stream.open(path, std::ios::binary);
    }
    return stream;
}

enum class Presence { Missing, Present, Unknown };

// A file that cannot be examined is not a missing file.
[[nodiscard]] Presence examine(const std::filesystem::path& path) {
#if defined(_WIN32)
    // Asked directly: std::filesystem may report a name it was denied as not found.
    if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) return Presence::Present;
    const DWORD reason = GetLastError();
    return reason == ERROR_FILE_NOT_FOUND || reason == ERROR_PATH_NOT_FOUND ? Presence::Missing
                                                                            : Presence::Unknown;
#else
    std::error_code error;
    const std::filesystem::file_status status = std::filesystem::status(path, error);
    if (status.type() == std::filesystem::file_type::not_found) return Presence::Missing;
    return std::filesystem::exists(status) ? Presence::Present : Presence::Unknown;
#endif
}

// Puts one file in the place of another in a single step. When it has to be
// durable, the exchange itself is written through before this returns.
[[nodiscard]] bool replace_file(const std::filesystem::path& from,
                                const std::filesystem::path& to,
                                bool durable) {
#if defined(_WIN32)
    const DWORD flags = MOVEFILE_REPLACE_EXISTING | (durable ? MOVEFILE_WRITE_THROUGH : 0u);
    for (int attempt = 0;; ++attempt) {
        if (MoveFileExW(from.c_str(), to.c_str(), flags) != FALSE) return true;
        const DWORD reason = GetLastError();
        const bool busy = reason == ERROR_SHARING_VIOLATION || reason == ERROR_ACCESS_DENIED;
        if (!busy || attempt == kBusyAttempts) return false;
        std::this_thread::sleep_for(kBusyPause);
    }
#else
    if (std::rename(from.c_str(), to.c_str()) != 0) return false;
    if (!durable) return true;
    const std::filesystem::path parent = to.has_parent_path() ? to.parent_path() : std::filesystem::path(".");
    const int directory = ::open(parent.c_str(), O_RDONLY | O_CLOEXEC);
    if (directory < 0) return false;
    // EINVAL: this file system has no separate flush for a directory.
    const bool synced = ::fsync(directory) == 0 || errno == EINVAL;
    ::close(directory);
    return synced;
#endif
}

[[nodiscard]] Status sync_file(std::FILE* handle) {
    if (handle == nullptr) return fail(ErrorCode::IoFailure, "no file handle to synchronise");
    if (std::fflush(handle) != 0) return fail(ErrorCode::IoFailure, "failed to flush the file buffer");
#if defined(_WIN32)
    if (_commit(_fileno(handle)) != 0) return fail(ErrorCode::IoFailure, "failed to commit the file to disk");
#else
    if (::fsync(::fileno(handle)) != 0) return fail(ErrorCode::IoFailure, "failed to fsync the file");
#endif
    return ok_status();
}

[[nodiscard]] Outcome<std::vector<std::byte>> read_file(const std::filesystem::path& path) {
    std::ifstream stream = open_for_reading(path);
    if (!stream) return Error{ErrorCode::IoFailure, "unable to open file for reading"};
    std::vector<std::byte> content;
    stream.seekg(0, std::ios::end);
    const std::streamoff size = stream.tellg();
    if (size < 0) return Error{ErrorCode::IoFailure, "unable to determine file size"};
    if (static_cast<std::uint64_t>(size) > (64ull << 20)) {
        return Error{ErrorCode::OversizedInput, "file exceeds the supported read bound"};
    }
    stream.seekg(0, std::ios::beg);
    content.resize(static_cast<std::size_t>(size));
    if (size > 0) {
        stream.read(reinterpret_cast<char*>(content.data()), size);
        if (!stream) return Error{ErrorCode::IoFailure, "short read while loading file"};
    }
    return content;
}

[[nodiscard]] std::uint32_t read_u32(std::span<const std::byte> bytes, std::size_t offset) {
    std::uint32_t value = 0;
    for (int index = 0; index < 4; ++index) {
        value |= static_cast<std::uint32_t>(static_cast<std::uint8_t>(bytes[offset + static_cast<std::size_t>(index)]))
                 << (index * 8);
    }
    return value;
}

[[nodiscard]] std::uint16_t read_u16(std::span<const std::byte> bytes, std::size_t offset) {
    std::uint16_t value = 0;
    for (int index = 0; index < 2; ++index) {
        value = static_cast<std::uint16_t>(
            value | (static_cast<std::uint8_t>(bytes[offset + static_cast<std::size_t>(index)])
                     << (index * 8)));
    }
    return value;
}

// The generation in the header of an encoded state container.
[[nodiscard]] std::uint64_t read_state_generation(std::span<const std::byte> encoded) {
    constexpr std::size_t kOffset = 6;  // behind the magic and the format version
    return static_cast<std::uint64_t>(read_u32(encoded, kOffset)) |
           (static_cast<std::uint64_t>(read_u32(encoded, kOffset + 4)) << 32);
}

// The rotation index in the name of a journal file, or nothing for a file of any
// other name. Only the exact names this store writes count: a copy somebody left
// beside them is neither replayed nor removed. The name is compared in its native
// form, because converting one outside the system code page would throw.
[[nodiscard]] std::optional<std::uint64_t> journal_index(const std::filesystem::path& path) {
    const std::filesystem::path name_path = path.filename();
    const auto& name = name_path.native();
    const std::filesystem::path prefix("governor.");
    const std::filesystem::path suffix(".journal");
    const std::size_t head = prefix.native().size();
    const std::size_t tail = suffix.native().size();
    if (name.size() <= head + tail || name.compare(0, head, prefix.native()) != 0 ||
        name.compare(name.size() - tail, tail, suffix.native()) != 0) {
        return std::nullopt;
    }
    std::string digits;
    for (std::size_t position = head; position < name.size() - tail; ++position) {
        if (name[position] < '0' || name[position] > '9') return std::nullopt;
        digits.push_back(static_cast<char>(name[position]));
    }
    const auto index = parse_u64(digits);
    if (!index || format_u64(*index) != digits) return std::nullopt;
    return index;
}

// The journals of a directory in the order they were written. Journals are
// ordered by their numeric rotation index, not by their file name:
// lexicographic ordering would place "governor.10.journal" before
// "governor.9.journal" and replay records out of order.
[[nodiscard]] std::vector<std::pair<std::uint64_t, std::filesystem::path>> list_journals(
    const std::filesystem::path& directory, std::error_code& error) {
    std::vector<std::pair<std::uint64_t, std::filesystem::path>> journals;
    std::filesystem::directory_iterator entry(directory, error);
    while (!error && entry != std::filesystem::directory_iterator{}) {
        if (const auto index = journal_index(entry->path())) journals.emplace_back(*index, entry->path());
        entry.increment(error);
    }
    std::sort(journals.begin(), journals.end(),
              [](const auto& left, const auto& right) { return left.first < right.first; });
    return journals;
}

[[nodiscard]] bool read_at(std::ifstream& stream, std::uint64_t offset, std::span<std::byte> destination) {
    stream.clear();
    stream.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    stream.read(reinterpret_cast<char*>(destination.data()), static_cast<std::streamsize>(destination.size()));
    return static_cast<std::size_t>(stream.gcount()) == destination.size();
}

// Loads the record that starts at an offset, as far as the file goes; judging it
// is left to the decoder. False means the file could not be read.
[[nodiscard]] bool load_record(std::ifstream& stream,
                               std::uint64_t offset,
                               std::uint64_t total,
                               std::vector<std::byte>& record) {
    const std::uint64_t remaining = total - offset;
    record.resize(static_cast<std::size_t>(std::min<std::uint64_t>(remaining, kJournalRecordHeaderBytes)));
    if (!read_at(stream, offset, record)) return false;
    if (record.size() < kJournalRecordHeaderBytes || read_u32(record, 0) != kJournalRecordMagic ||
        read_u16(record, 4) != kJournalFormatVersion || read_u32(record, 8) > kMaxJournalPayloadBytes) {
        return true;
    }
    // The header is believed about its payload length only once it has passed
    // the checks the decoder makes before it looks at a payload.
    record.resize(kJournalRecordHeaderBytes +
                  static_cast<std::size_t>(std::min<std::uint64_t>(read_u32(record, 8),
                                                                   remaining - kJournalRecordHeaderBytes)));
    return read_at(stream, offset + kJournalRecordHeaderBytes,
                   std::span<std::byte>(record).subspan(kJournalRecordHeaderBytes));
}

// Where the next intact record starts at or behind an offset, or the end of the
// file when there is none. Nothing means the file could not be read.
[[nodiscard]] std::optional<std::uint64_t> find_record(std::ifstream& stream,
                                                       std::uint64_t from,
                                                       std::uint64_t total) {
    std::vector<std::byte> block;
    std::vector<std::byte> record;
    while (from < total && total - from >= kJournalRecordHeaderBytes) {
        block.resize(static_cast<std::size_t>(std::min<std::uint64_t>(total - from, kJournalSearchBlockBytes)));
        if (!read_at(stream, from, block)) return std::nullopt;
        for (std::size_t position = 0; position + 4 <= block.size(); ++position) {
            if (read_u32(block, position) != kJournalRecordMagic) continue;
            if (!load_record(stream, from + position, total, record)) return std::nullopt;
            JournalRecordType type = JournalRecordType::StateCommit;
            std::span<const std::byte> payload{};
            std::size_t consumed = 0;
            if (decode_journal_record(record, type, payload, consumed)) return from + position;
        }
        // The last three bytes may be the start of the next record's magic.
        from += block.size() - 3;
    }
    return total;
}

// What reading one journal found.
struct JournalScan {
    bool readable = false;      // the file could be opened and read to its end
    bool header_valid = false;  // it starts with the journal file header
    bool tail_damaged = false;  // nothing intact follows the last good record
    ErrorCode damage = ErrorCode::None;
    std::uint64_t valid_bytes = 0;  // the end of the last good record
    std::uint64_t records = 0;      // intact records
};

// Reads one journal record by record and applies its committed states to the
// report. Only one record is held in memory at a time, so a journal is bounded
// by the records it may hold and not by what could be loaded at once: a journal
// the store was allowed to write is always one recovery can read.
//
// Every state record carries the complete state. A damaged record is therefore
// skipped when intact ones follow it: what they hold was acknowledged, and it is
// newer than what the damaged record held. Only damage nothing intact follows is
// a torn tail.
[[nodiscard]] JournalScan scan_journal(const std::filesystem::path& path, RecoveryReport& report) {
    JournalScan scan{};
    const std::string name = path.filename().string();

    std::error_code size_error;
    const std::uintmax_t file_size = std::filesystem::file_size(path, size_error);
    std::ifstream stream = open_for_reading(path);
    if (size_error || !stream) {
        report.notes.emplace_back("journal could not be read: " + name);
        return scan;
    }
    const std::uint64_t total = static_cast<std::uint64_t>(file_size);
    const auto unreadable = [&scan, &report, &name]() {
        scan.readable = false;
        report.notes.emplace_back("journal could not be read to its end: " + name);
        return scan;
    };

    scan.readable = true;
    std::uint64_t offset = kJournalFileHeaderBytes;
    std::array<std::byte, kJournalFileHeaderBytes> file_header{};
    if (total >= file_header.size() && !read_at(stream, 0, file_header)) return unreadable();
    // The name of the format is followed by its two-digit revision, and then by
    // the version of the records.
    const std::size_t family = kJournalFileHeader.size() - 2;
    if (total < file_header.size() || std::memcmp(file_header.data(), kJournalFileHeader.data(), family) != 0) {
        report.journal_tail_ambiguous = true;
        report.notes.emplace_back("journal header invalid: " + name);
        const auto next = find_record(stream, 0, total);
        if (!next) return unreadable();
        report.journal_tail_bytes_discarded += *next;
        offset = *next;
    } else if (std::memcmp(file_header.data(), kJournalFileHeader.data(), kJournalFileHeader.size()) != 0 ||
               read_u16(file_header, kJournalFileHeader.size()) != kJournalFormatVersion) {
        scan.damage = ErrorCode::UnsupportedVersion;
        report.notes.emplace_back("journal has a format this build does not read: " + name);
        return scan;
    } else {
        scan.header_valid = true;
        scan.valid_bytes = kJournalFileHeaderBytes;
    }

    std::vector<std::byte> record;
    while (offset < total) {
        if (!load_record(stream, offset, total, record)) return unreadable();
        JournalRecordType type = JournalRecordType::StateCommit;
        std::span<const std::byte> payload{};
        std::size_t consumed = 0;
        const Status decoded = decode_journal_record(record, type, payload, consumed);
        if (!decoded) {
            scan.damage = decoded.error().code;
            if (scan.damage == ErrorCode::UnsupportedVersion) {
                report.notes.emplace_back("journal holds a record of a format this build does not read: " + name);
                return scan;
            }
            const auto next = find_record(stream, offset + 1, total);
            if (!next) return unreadable();
            if (*next == total) {
                report.journal_tail_bytes_discarded += total - offset;
                report.journal_tail_ambiguous = true;
                report.notes.emplace_back("journal tail is ambiguous; discarded rather than trusted");
                scan.tail_damaged = true;
                return scan;
            }
            report.journal_records_rejected += 1;
            report.notes.emplace_back(std::string("damaged journal record skipped: ") +
                                      std::string(to_string(scan.damage)));
            offset = *next;
            continue;
        }
        if (type == JournalRecordType::StateCommit) {
            auto state = decode_state(payload);
            if (!state && state.error().code == ErrorCode::UnsupportedVersion) {
                scan.damage = ErrorCode::UnsupportedVersion;
                report.notes.emplace_back("journal holds a state of a format this build does not read: " + name);
                return scan;
            }
            if (!state) {
                report.journal_records_rejected += 1;
                report.notes.emplace_back(std::string("journal record rejected: ") +
                                          std::string(to_string(state.error().code)));
            } else if (!report.snapshot_loaded ||
                       state.value().generation.value() >= report.snapshot_generation) {
                report.state = state.value();
                report.recovered_committed_state = true;
                report.journal_records_applied += 1;
            }
            // Otherwise the snapshot is newer: it was installed, and the process
            // ended before this journal was rotated away.
        } else {
            report.journal_records_applied += 1;
        }
        offset += consumed;
        scan.valid_bytes = offset;
        scan.records += 1;
    }
    return scan;
}

}  // namespace

Status write_file_atomic(const std::filesystem::path& target,
                         std::span<const std::byte> content,
                         bool fsync) {
    std::filesystem::path temporary = target;
    temporary += ".tmp";
    std::FILE* handle = open_for_writing(temporary, false);
    if (handle == nullptr) {
        return fail(ErrorCode::IoFailure, "unable to create the temporary file");
    }
    bool written = true;
    if (!content.empty()) {
        written = std::fwrite(content.data(), 1, content.size(), handle) == content.size();
    }
    if (!written) {
        std::fclose(handle);
        std::error_code ignored;
        std::filesystem::remove(temporary, ignored);
        return fail(ErrorCode::IoFailure, "short write to the temporary file");
    }
    if (fsync) {
        const Status synced = sync_file(handle);
        if (!synced) {
            std::fclose(handle);
            std::error_code ignored;
            std::filesystem::remove(temporary, ignored);
            return synced;
        }
    }
    if (std::fclose(handle) != 0) {
        std::error_code ignored;
        std::filesystem::remove(temporary, ignored);
        return fail(ErrorCode::IoFailure, "failed to close the temporary file");
    }
    if (!replace_file(temporary, target, fsync)) {
        std::error_code ignored;
        std::filesystem::remove(temporary, ignored);
        return fail(ErrorCode::IoFailure, "failed to publish the file atomically");
    }
    return ok_status();
}

std::vector<std::byte> encode_journal_record(JournalRecordType type, std::span<const std::byte> payload) {
    std::vector<std::byte> record;
    record.reserve(kJournalRecordHeaderBytes + payload.size());
    const auto push_u16 = [&record](std::uint16_t value) {
        for (int shift = 0; shift < 16; shift += 8) {
            record.push_back(static_cast<std::byte>((value >> shift) & 0xFFu));
        }
    };
    const auto push_u32 = [&record](std::uint32_t value) {
        for (int shift = 0; shift < 32; shift += 8) {
            record.push_back(static_cast<std::byte>((value >> shift) & 0xFFu));
        }
    };
    push_u32(kJournalRecordMagic);
    push_u16(kJournalFormatVersion);
    push_u16(static_cast<std::uint16_t>(type));
    push_u32(static_cast<std::uint32_t>(payload.size()));
    push_u32(crc32c(payload.data(), payload.size()));
    record.insert(record.end(), payload.begin(), payload.end());
    return record;
}

Status decode_journal_record(std::span<const std::byte> bytes,
                             JournalRecordType& type,
                             std::span<const std::byte>& payload,
                             std::size_t& consumed) {
    consumed = 0;
    if (bytes.size() < kJournalRecordHeaderBytes) {
        return fail(ErrorCode::TruncatedInput, "journal record header is incomplete");
    }
    if (read_u32(bytes, 0) != kJournalRecordMagic) {
        return fail(ErrorCode::CorruptState, "journal record magic mismatch");
    }
    if (read_u16(bytes, 4) != kJournalFormatVersion) {
        return fail(ErrorCode::UnsupportedVersion, "unsupported journal record version");
    }
    const std::uint16_t raw_type = read_u16(bytes, 6);
    if (raw_type == 0 || raw_type > static_cast<std::uint16_t>(JournalRecordType::EpochAdvance)) {
        return fail(ErrorCode::CorruptState, "journal record type is outside the known set");
    }
    type = static_cast<JournalRecordType>(raw_type);
    const std::uint32_t length = read_u32(bytes, 8);
    const std::uint32_t checksum = read_u32(bytes, 12);
    if (length > kMaxJournalPayloadBytes) {
        return fail(ErrorCode::OversizedInput, "journal record exceeds the supported bound");
    }
    if (bytes.size() < kJournalRecordHeaderBytes + length) {
        return fail(ErrorCode::TruncatedInput, "journal record payload is incomplete");
    }
    const auto body = bytes.subspan(kJournalRecordHeaderBytes, length);
    if (crc32c(body.data(), body.size()) != checksum) {
        return fail(ErrorCode::ChecksumMismatch, "journal record failed its integrity check");
    }
    payload = body;
    consumed = kJournalRecordHeaderBytes + length;
    return ok_status();
}

DurableStore::~DurableStore() { close(); }

Status DurableStore::ensure_directory() const {
    std::error_code error;
    std::filesystem::create_directories(config_.directory, error);
    if (error) return fail(ErrorCode::IoFailure, "unable to create the durable state directory");
    return ok_status();
}

Status DurableStore::open(const DurableConfig& config) {
    const std::lock_guard<std::mutex> guard(mutex_);
    if (open_) return fail(ErrorCode::AlreadyExists, "durable store is already open");
    if (config.directory.empty()) return fail(ErrorCode::InvalidArgument, "durable store directory is empty");
    config_ = config;
    config_.max_journal_records_before_snapshot =
        std::min(config_.max_journal_records_before_snapshot, kMaxJournalRecordsBeforeSnapshot);
    const Status directory = ensure_directory();
    if (!directory) return directory;

    snapshot_path_ = config_.directory / "governor.snapshot";
    // The journal path is established by recovery or by the first rotation, so
    // that every journal file carries the file header; open() never fabricates
    // a path.
    forget_position();
    open_ = true;
    return ok_status();
}

void DurableStore::close() {
    const std::lock_guard<std::mutex> guard(mutex_);
    if (!open_) return;
    open_ = false;
    forget_position();
}

void DurableStore::forget_position() {
    journal_path_.clear();
    journal_epoch_ = 0;
    records_since_snapshot_ = 0;
    checkpoint_due_ = 0;
    durable_generation_ = 0;
    refused_append_at_.reset();
    recovered_ = false;
}

// Nothing is written before the directory has been read: the journals in it may
// hold committed state, end in a torn record, or belong to a newer build. The
// same holds when the journal that was appended to is no longer there.
Status DurableStore::ensure_recovered() {
    if (recovered_ && !journal_path_.empty() && examine(journal_path_) == Presence::Missing) forget_position();
    if (recovered_) return ok_status();
    const auto report = recover_directory();
    return report ? ok_status() : Status(report.error());
}

// Takes back what an append left in the journal that was refused to its caller.
// Otherwise a restart would apply it, or stop at it and lose what follows.
Status DurableStore::undo_refused_append() {
    if (!refused_append_at_) return ok_status();
    std::error_code error;
    std::filesystem::resize_file(journal_path_, *refused_append_at_, error);
    if (error) return fail(ErrorCode::IoFailure, "unable to remove a refused record from the journal");
    refused_append_at_.reset();
    return ok_status();
}

Status DurableStore::check_state(std::span<const std::byte> encoded) const {
    if (encoded.size() > config_.max_state_bytes) {
        return fail(ErrorCode::OversizedInput, "encoded state exceeds the configured bound");
    }
    // Read back the way recovery reads it: a state that could not be loaded
    // again must not be acknowledged.
    const auto state = decode_state(encoded);
    if (!state) return Status(state.error());
    if (state.value().generation.value() < durable_generation_) {
        return fail(ErrorCode::StaleGeneration, "a newer state generation is already durable");
    }
    return ok_status();
}

Status DurableStore::rotate_journal(std::span<const std::byte> first_record) {
    if (journal_epoch_ == std::numeric_limits<std::uint64_t>::max()) {
        return fail(ErrorCode::Overflow, "the journal rotation index is exhausted");
    }
    journal_epoch_ += 1;
    const std::filesystem::path next =
        config_.directory / ("governor." + std::to_string(journal_epoch_) + ".journal");
    std::array<std::byte, kJournalFileHeaderBytes> header{};  // ends in two reserved zero bytes
    std::memcpy(header.data(), kJournalFileHeader.data(), kJournalFileHeader.size());
    header[kJournalFileHeader.size()] = static_cast<std::byte>(kJournalFormatVersion & 0xFFu);
    header[kJournalFileHeader.size() + 1] = static_cast<std::byte>((kJournalFormatVersion >> 8) & 0xFFu);
    std::vector<std::byte> content(header.begin(), header.end());
    content.insert(content.end(), first_record.begin(), first_record.end());
    const Status written = write_file_atomic(next, content, config_.fsync_on_commit);
    if (!written) {
        // It may be in place although it was not flushed. An unused journal above
        // the one still in use would hide that one from recovery.
        std::error_code ignored;
        std::filesystem::remove(next, ignored);
        return written;
    }
    journal_path_ = next;
    records_since_snapshot_ = 0;
    checkpoint_due_ = 0;
    refused_append_at_.reset();
    return ok_status();
}

Status DurableStore::write_record(std::span<const std::byte> record) const {
    std::FILE* handle = open_for_writing(journal_path_, true);
    if (handle == nullptr) return fail(ErrorCode::IoFailure, "unable to open the journal for append");
    const bool written = std::fwrite(record.data(), 1, record.size(), handle) == record.size();
    if (!written) {
        std::fclose(handle);
        return fail(ErrorCode::IoFailure, "short write to the journal");
    }
    if (config_.fsync_on_commit) {
        const Status synced = sync_file(handle);
        if (!synced) {
            std::fclose(handle);
            return synced;
        }
    } else if (std::fflush(handle) != 0) {
        std::fclose(handle);
        return fail(ErrorCode::IoFailure, "failed to flush the journal");
    }
    if (std::fclose(handle) != 0) return fail(ErrorCode::IoFailure, "failed to close the journal");
    return ok_status();
}

Status DurableStore::append(JournalRecordType type, std::span<const std::byte> payload) {
    const std::lock_guard<std::mutex> guard(mutex_);
    return append_record(type, payload);
}

Status DurableStore::append_record(JournalRecordType type, std::span<const std::byte> payload) {
    if (!open_) return fail(ErrorCode::Closed, "durable store is not open");
    if (type < JournalRecordType::StateCommit || type > JournalRecordType::EpochAdvance) {
        return fail(ErrorCode::InvalidArgument, "journal record type is outside the known set");
    }
    // The bound is the one recovery reads a record back under. A smaller one
    // here would refuse every state that outgrew it, for good, while the state
    // bound still called that state acceptable.
    if (payload.size() > kMaxJournalPayloadBytes) {
        return fail(ErrorCode::OversizedInput, "journal payload exceeds the supported bound");
    }
    const Status ready = ensure_recovered();
    if (!ready) return ready;
    if (type == JournalRecordType::StateCommit) {
        const Status checked = check_state(payload);
        if (!checked) return checked;
    }
    const auto record = encode_journal_record(type, payload);
    if (journal_path_.empty()) {
        // The file appears together with its first record, so that a crash never
        // leaves an empty journal above one whose records still count.
        const Status rotated = rotate_journal(record);
        if (!rotated) return rotated;
    } else {
        const Status undone = undo_refused_append();
        if (!undone) return undone;
        std::error_code error;
        const std::uintmax_t end = std::filesystem::file_size(journal_path_, error);
        if (error) return fail(ErrorCode::IoFailure, "unable to determine the journal size");
        const Status written = write_record(record);
        if (!written) {
            refused_append_at_ = end;
            static_cast<void>(undo_refused_append());  // tried again before the next use
            return written;
        }
    }
    records_since_snapshot_ += 1;
    if (type == JournalRecordType::StateCommit) durable_generation_ = read_state_generation(payload);
    return ok_status();
}

Status DurableStore::commit(const GovernorState& state) {
    const std::lock_guard<std::mutex> guard(mutex_);
    const auto encoded = encode_state(state);
    const Status appended = append_record(JournalRecordType::StateCommit, encoded);
    if (!appended) return appended;
    if (records_since_snapshot_ >= config_.max_journal_records_before_snapshot &&
        records_since_snapshot_ >= checkpoint_due_) {
        // The state is durable with its record. A snapshot that cannot be written
        // now does not take that back: the journal stays and grows, and the
        // snapshot is tried again some records later.
        if (!install_snapshot(encoded)) {
            checkpoint_due_ = records_since_snapshot_ + config_.max_journal_records_before_snapshot / 8 + 1;
        }
    }
    return ok_status();
}

Status DurableStore::checkpoint(const GovernorState& state) {
    const std::lock_guard<std::mutex> guard(mutex_);
    if (!open_) return fail(ErrorCode::Closed, "durable store is not open");
    const Status ready = ensure_recovered();
    if (!ready) return ready;
    const auto encoded = encode_state(state);
    const Status checked = check_state(encoded);
    if (!checked) return checked;
    return install_snapshot(encoded);
}

Status DurableStore::install_snapshot(std::span<const std::byte> encoded) {
    // Order matters: the snapshot must be durable before the journal that
    // preceded it is retired, otherwise a crash could lose committed state.
    const Status snapshot = write_file_atomic(snapshot_path_, encoded, config_.fsync_on_commit);
    if (!snapshot) return snapshot;
    durable_generation_ = read_state_generation(encoded);
    const Status rotated = rotate_journal({});
    if (!rotated) return rotated;
    // Every journal below the new one is superseded by the snapshot. All of
    // them are removed, not only the one that was open: a journal whose removal
    // failed at an earlier checkpoint, or was cut short by a crash, is retried
    // here instead of being left behind for good.
    std::error_code error;
    for (const auto& [rotation, path] : list_journals(config_.directory, error)) {
        if (rotation >= journal_epoch_ || path == journal_path_) continue;
        std::error_code ignored;
        std::filesystem::remove(path, ignored);
    }
    return ok_status();
}

// Every commit is on the device when it returns, unless the store was opened
// without fsync_on_commit. Then this is what brings the files there.
Status DurableStore::flush() {
    const std::lock_guard<std::mutex> guard(mutex_);
    if (!open_) return fail(ErrorCode::Closed, "durable store is not open");
    if (config_.fsync_on_commit) return ok_status();
    const Status undone = undo_refused_append();
    if (!undone) return undone;
    for (const std::filesystem::path& path : {snapshot_path_, journal_path_}) {
        if (path.empty()) continue;
        const Presence presence = examine(path);
        if (presence == Presence::Missing && path == snapshot_path_) continue;
        std::FILE* handle = presence == Presence::Present ? open_for_writing(path, true) : nullptr;
        if (handle == nullptr) return fail(ErrorCode::IoFailure, "unable to open a store file to flush it");
        const Status synced = sync_file(handle);
        const bool closed = std::fclose(handle) == 0;
        if (!synced) return synced;
        if (!closed) return fail(ErrorCode::IoFailure, "failed to close a flushed store file");
    }
    return ok_status();
}

Outcome<RecoveryReport> DurableStore::recover() {
    const std::lock_guard<std::mutex> guard(mutex_);
    if (!open_) return Error{ErrorCode::Closed, "durable store is not open"};
    return recover_directory();
}

Outcome<RecoveryReport> DurableStore::recover_directory() {
    if (examine(journal_path_) != Presence::Missing) {
        const Status undone = undo_refused_append();
        if (!undone) return undone.error();
    }
    forget_position();
    RecoveryReport report{};

    // A snapshot that is there but cannot be read, or that a newer build wrote,
    // may hold the only copy of the committed state. It is neither passed over
    // nor replaced. One that is damaged is reported, and the journal is what is
    // left.
    const Presence snapshot = examine(snapshot_path_);
    if (snapshot == Presence::Unknown) {
        return Error{ErrorCode::IoFailure, "unable to examine the snapshot"};
    }
    if (snapshot == Presence::Present) {
        report.snapshot_present = true;
        auto content = read_file(snapshot_path_);
        if (!content && content.error().code == ErrorCode::IoFailure) {
            return Error{ErrorCode::IoFailure,
                         "the snapshot could not be read; the state it holds cannot be recovered"};
        }
        auto state = content ? decode_state(content.value()) : Outcome<GovernorState>(content.error());
        if (!state) {
            if (state.error().code == ErrorCode::UnsupportedVersion) {
                return Error{ErrorCode::UnsupportedVersion,
                             "the snapshot has a format this build does not read"};
            }
            report.snapshot_corrupt = true;
            report.notes.emplace_back(std::string("snapshot rejected: ") + std::string(to_string(state.error().code)));
        } else {
            report.snapshot_loaded = true;
            report.snapshot_generation = state.value().generation.value();
            report.state = state.value();
            report.recovered_committed_state = true;
        }
    }

    std::error_code error;
    const auto journals = list_journals(config_.directory, error);
    if (error) return Error{ErrorCode::IoFailure, "unable to enumerate the durable state directory"};
    if (!journals.empty()) report.journal_present = true;

    // A snapshot is written by a checkpoint, and the checkpoint starts a new
    // journal right after it. Every journal below the newest one was therefore
    // already complete when the snapshot was taken: the snapshot supersedes it,
    // and it is only still here because its removal failed or was cut short.
    // Replaying one would put a state back that is older than the snapshot, and
    // it would stay in force whenever the newest journal holds no state yet.
    std::size_t first = 0;
    if (report.snapshot_loaded && journals.size() > 1) {
        first = journals.size() - 1;
        report.notes.emplace_back("journals superseded by the snapshot were not replayed");
    }

    JournalScan newest{};
    bool append_cut_short = false;
    for (std::size_t index = first; index < journals.size(); ++index) {
        newest = scan_journal(journals[index].second, report);
        if (!newest.readable) {
            return Error{ErrorCode::IoFailure,
                         "a journal could not be read; the state it holds cannot be recovered"};
        }
        if (newest.damage == ErrorCode::UnsupportedVersion) {
            return Error{ErrorCode::UnsupportedVersion,
                         "a journal holds records in a format this build does not read"};
        }
        append_cut_short = newest.tail_damaged && newest.damage == ErrorCode::TruncatedInput;
    }

    if (!journals.empty()) {
        journal_epoch_ = journals.back().first;
        // The newest journal is the one later commits are appended to. One whose
        // file header is damaged is not: the next commit starts a new one above it.
        if (newest.header_valid) {
            journal_path_ = journals.back().second;
            records_since_snapshot_ = newest.records;
        }
        if (newest.header_valid && newest.tail_damaged) {
            // The discarded tail is removed, so the journal ends with its last
            // good record and the next commit follows it directly.
            std::error_code resize_error;
            std::filesystem::resize_file(journal_path_, newest.valid_bytes, resize_error);
            if (resize_error) {
                return Error{ErrorCode::IoFailure, "unable to remove the discarded journal tail"};
            }
        }
    }
    durable_generation_ = report.state.generation.value();
    recovered_ = true;

    // Durable state never restores liveness, authority or freshness. Live
    // interventions become revalidation candidates instead.
    std::uint32_t live = 0;
    for (auto& intervention : report.state.interventions) {
        if (!intervention.live()) continue;
        live += 1;
        intervention.state = InterventionState::Revalidating;
    }
    report.interventions_requiring_revalidation = live;
    report.interventions_dropped_as_stale = live;
    report.stale_live_authority_dropped = live > 0;
    // A record that was cut short is a commit that never finished.
    report.has_unfinished_attempts = live > 0 || append_cut_short;
    report.has_ambiguous_outcomes = report.journal_tail_ambiguous || report.snapshot_corrupt ||
                                    report.journal_records_rejected > 0;
    report.state.requires_revalidation = true;
    report.state.epoch = EpochId{};
    report.state.boot = BootIncarnation{};
    // The governor counts the restore when it takes this state over.
    report.state.restored_from_durable = true;
    report.state.recovery.reset();
    report.state.incident_streak = 0;
    report.state.clean_streak = 0;
    return report;
}

}  // namespace incast
