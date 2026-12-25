// Incast Governor - crash-safe durable store: journal, snapshot and recovery.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#ifndef INCAST_DURABLE_HPP
#define INCAST_DURABLE_HPP

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "incast/core.hpp"
#include "incast/governor.hpp"

namespace incast {

enum class JournalRecordType : std::uint16_t {
    StateCommit = 1,
    InterventionTransition = 2,
    PolicyChange = 3,
    AuthorityBinding = 4,
    Checkpoint = 5,
    Shutdown = 6,
    EpochAdvance = 7,
};

// A journal record carries one whole encoded state, so its payload is bounded
// as the state container is. kMaxJournalRecordBytes bounds one intervention
// inside that state; a state holds up to kMaxInterventions of them.
inline constexpr std::size_t kMaxJournalPayloadBytes = kMaxJournalRecordBytes * 64;

[[nodiscard]] constexpr std::string_view to_string(JournalRecordType type) noexcept {
    switch (type) {
        case JournalRecordType::StateCommit: return "StateCommit";
        case JournalRecordType::InterventionTransition: return "InterventionTransition";
        case JournalRecordType::PolicyChange: return "PolicyChange";
        case JournalRecordType::AuthorityBinding: return "AuthorityBinding";
        case JournalRecordType::Checkpoint: return "Checkpoint";
        case JournalRecordType::Shutdown: return "Shutdown";
        case JournalRecordType::EpochAdvance: return "EpochAdvance";
    }
    return "Unknown";
}

// ---------------------------------------------------------------------------
// Recovery report. Recovery distinguishes durable configuration and history,
// committed authoritative state, unfinished attempts, ambiguous outcomes, stale
// live authority and evidence requiring revalidation.
// ---------------------------------------------------------------------------

struct RecoveryReport {
    bool snapshot_present = false;
    bool snapshot_loaded = false;
    bool snapshot_corrupt = false;
    std::uint64_t snapshot_generation = 0;

    bool journal_present = false;
    std::uint64_t journal_records_applied = 0;
    std::uint64_t journal_records_rejected = 0;
    std::uint64_t journal_tail_bytes_discarded = 0;
    bool journal_tail_ambiguous = false;

    bool recovered_committed_state = false;
    bool has_unfinished_attempts = false;
    bool has_ambiguous_outcomes = false;
    bool stale_live_authority_dropped = false;
    std::uint32_t interventions_requiring_revalidation = 0;
    std::uint32_t interventions_dropped_as_stale = 0;

    GovernorState state{};
    std::vector<std::string> notes{};
};

struct DurableConfig {
    std::filesystem::path directory{};
    // Never above kMaxJournalRecordsBeforeSnapshot; a larger value counts as that.
    std::size_t max_journal_records_before_snapshot = kMaxJournalRecordsBeforeSnapshot;
    bool fsync_on_commit = true;
    std::size_t max_state_bytes = kMaxStateBytes;
};

// ---------------------------------------------------------------------------
// DurableStore: validate -> bind authority -> plan -> journal -> verify ->
// commit -> cleanup. A commit is only acknowledged after the record is durable.
//
// A state that recovery could not load again, or whose generation is older than
// the durable one, is refused. A refused commit leaves nothing in the journal.
// The operations are serialised by an internal mutex, so that two commits made
// at once are both whole.
// ---------------------------------------------------------------------------

class DurableStore {
public:
    DurableStore() = default;
    ~DurableStore();

    DurableStore(const DurableStore&) = delete;
    DurableStore& operator=(const DurableStore&) = delete;

    [[nodiscard]] Status open(const DurableConfig& config);
    void close();

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    // Recovers durable state. Never restores liveness or authority. Fails, and
    // changes nothing, when a file is there but cannot be read or was written in
    // a newer format. The first write reads the directory the same way when this
    // was not called before.
    [[nodiscard]] Outcome<RecoveryReport> recover();

    [[nodiscard]] Status commit(const GovernorState& state);
    [[nodiscard]] Status append(JournalRecordType type, std::span<const std::byte> payload);
    [[nodiscard]] Status checkpoint(const GovernorState& state);
    [[nodiscard]] Status flush();

    [[nodiscard]] std::uint64_t journal_record_count() const noexcept { return records_since_snapshot_; }
    [[nodiscard]] const std::filesystem::path& snapshot_path() const noexcept { return snapshot_path_; }
    [[nodiscard]] const std::filesystem::path& journal_path() const noexcept { return journal_path_; }

private:
    // All of these expect the mutex to be held.
    [[nodiscard]] Outcome<RecoveryReport> recover_directory();
    [[nodiscard]] Status ensure_recovered();
    [[nodiscard]] Status check_state(std::span<const std::byte> encoded) const;
    [[nodiscard]] Status append_record(JournalRecordType type, std::span<const std::byte> payload);
    [[nodiscard]] Status write_record(std::span<const std::byte> record) const;
    [[nodiscard]] Status undo_refused_append();
    [[nodiscard]] Status install_snapshot(std::span<const std::byte> encoded);
    [[nodiscard]] Status rotate_journal(std::span<const std::byte> first_record);
    [[nodiscard]] Status ensure_directory() const;
    void forget_position();

    std::mutex mutex_{};
    DurableConfig config_{};
    std::filesystem::path snapshot_path_{};
    std::filesystem::path journal_path_{};
    std::uint64_t journal_epoch_ = 0;
    std::uint64_t records_since_snapshot_ = 0;
    std::uint64_t checkpoint_due_ = 0;       // record count at which a failed snapshot is tried again
    std::uint64_t durable_generation_ = 0;   // generation of the newest durable state
    std::optional<std::uintmax_t> refused_append_at_{};  // journal length before a refused append
    bool recovered_ = false;                 // the directory was read, the members above hold
    bool open_ = false;
};

// Low-level helpers, exposed for tests.
[[nodiscard]] std::vector<std::byte> encode_journal_record(JournalRecordType type,
                                                           std::span<const std::byte> payload);
[[nodiscard]] Status decode_journal_record(std::span<const std::byte> bytes,
                                           JournalRecordType& type,
                                           std::span<const std::byte>& payload,
                                           std::size_t& consumed);

[[nodiscard]] Status write_file_atomic(const std::filesystem::path& target,
                                       std::span<const std::byte> content,
                                       bool fsync);

}  // namespace incast

#endif  // INCAST_DURABLE_HPP
