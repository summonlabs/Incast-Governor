// Incast Governor - the durability promises of the journal, the snapshot and the state codec.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

#include "incast/codec.hpp"
#include "incast/core.hpp"
#include "incast/durable.hpp"
#include "incast/governor.hpp"
#include "incast/ids.hpp"
#include "incast/state.hpp"
#include "test_framework.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <signal.h>
#include <sys/resource.h>
#include <unistd.h>
#endif

using namespace incast;

namespace {

// A folder of its own for every process and every use.
class StoreFolder {
public:
    explicit StoreFolder(const std::filesystem::path& leaf = "store") {
#if defined(_WIN32)
        const unsigned long process = GetCurrentProcessId();
#else
        const long process = static_cast<long>(::getpid());
#endif
        static int counter = 0;
        counter += 1;
        root_ = std::filesystem::temp_directory_path() /
                ("incast-contract-storage-" + std::to_string(process) + "-" + std::to_string(counter));
        path_ = root_ / leaf;
        std::error_code ignored;
        std::filesystem::remove_all(root_, ignored);
        std::filesystem::create_directories(path_);
    }
    ~StoreFolder() {
        std::error_code ignored;
        std::filesystem::remove_all(root_, ignored);
    }
    StoreFolder(const StoreFolder&) = delete;
    StoreFolder& operator=(const StoreFolder&) = delete;

    [[nodiscard]] std::filesystem::path file(const char* name) const { return path_ / name; }
    [[nodiscard]] DurableConfig config(std::size_t records = 1'000) const {
        DurableConfig result{};
        result.directory = path_;
        result.max_journal_records_before_snapshot = records;
        return result;
    }

private:
    std::filesystem::path root_{};
    std::filesystem::path path_{};
};

Intervention retired_intervention(std::uint64_t id, std::size_t penalized) {
    Intervention intervention{};
    intervention.id = InterventionId{id};
    intervention.generation = InterventionGeneration{id};
    intervention.state = InterventionState::Retired;
    for (std::size_t index = 0; index < penalized; ++index) {
        intervention.intent.penalized_senders.push_back(
            SenderIdentity{SenderId{index + 1}, BootIncarnation{7}, FlowId{index + 1}});
    }
    return intervention;
}

GovernorState make_state(std::uint64_t generation, std::size_t interventions = 1, std::size_t penalized = 8) {
    GovernorState state{};
    state.generation = StateGeneration{generation};
    state.destination = DestinationId{3};
    state.evaluation_count = generation;
    for (std::size_t index = 0; index < interventions; ++index) {
        state.interventions.push_back(retired_intervention(index + 1, penalized));
    }
    state.next_intervention_generation = InterventionGeneration{interventions + 1};
    return state;
}

void must_open(DurableStore& store, const DurableConfig& config) {
    IG_REQUIRE(static_cast<bool>(store.open(config)));
}

void must_commit(DurableStore& store, const GovernorState& state) {
    const Status committed = store.commit(state);
    IG_REQUIRE(static_cast<bool>(committed));
}

RecoveryReport recovered(const DurableConfig& config) {
    DurableStore store;
    must_open(store, config);
    auto report = store.recover();
    IG_REQUIRE(report.has_value());
    return report.value();
}

std::string contents(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    std::ostringstream text;
    text << stream.rdbuf();
    return text.str();
}

void overwrite(const std::filesystem::path& path, const std::string& text) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << text;
    stream.close();
    IG_REQUIRE(stream.good());
}

std::string text_of(std::span<const std::byte> bytes) {
    return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

std::string journal_header() { return std::string("IGJRNL01\x01\x00\x00\x00", 12); }

std::string journal_record(const GovernorState& state) {
    return text_of(encode_journal_record(JournalRecordType::StateCommit, encode_state(state)));
}

// Lets writes into a file succeed in front of an offset and fail from there on.
class WriteObstacle {
public:
    WriteObstacle(const std::filesystem::path& path, std::uint64_t from) {
#if defined(_WIN32)
        handle_ = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
        IG_REQUIRE(handle_ != INVALID_HANDLE_VALUE);
        OVERLAPPED where{};
        where.Offset = static_cast<DWORD>(from);
        IG_REQUIRE(LockFileEx(handle_, LOCKFILE_EXCLUSIVE_LOCK, 0, 1u << 20, 0, &where) != FALSE);
#else
        static_cast<void>(path);
        ::signal(SIGXFSZ, SIG_IGN);
        IG_REQUIRE(::getrlimit(RLIMIT_FSIZE, &before_) == 0);
        rlimit limited = before_;
        limited.rlim_cur = static_cast<rlim_t>(from);
        IG_REQUIRE(::setrlimit(RLIMIT_FSIZE, &limited) == 0);
#endif
    }
    ~WriteObstacle() {
#if defined(_WIN32)
        CloseHandle(handle_);
#else
        static_cast<void>(::setrlimit(RLIMIT_FSIZE, &before_));
#endif
    }
    WriteObstacle(const WriteObstacle&) = delete;
    WriteObstacle& operator=(const WriteObstacle&) = delete;

private:
#if defined(_WIN32)
    HANDLE handle_ = INVALID_HANDLE_VALUE;
#else
    rlimit before_{};
#endif
};

// A state container around a payload that was changed by hand.
std::vector<std::byte> seal(std::span<const std::byte> payload, std::uint64_t generation) {
    codec::Writer writer;
    writer.u32(kStateMagic);
    writer.u16(kSnapshotFormatVersion);
    writer.u64(generation);
    writer.u32(static_cast<std::uint32_t>(payload.size()));
    writer.u32(crc32c(payload.data(), payload.size()));
    writer.raw(payload.data(), payload.size());
    return writer.take();
}

}  // namespace

IG_TEST(contract_storage, a_commit_that_failed_leaves_nothing_in_the_journal) {
    StoreFolder folder;
    {
        DurableStore store;
        must_open(store, folder.config());
        must_commit(store, make_state(1));
        const auto length = std::filesystem::file_size(store.journal_path());
        {
            // Only the end of the record is refused, so the larger part of it reaches the file.
            const GovernorState refused = make_state(2, 4, 1'000);
            const WriteObstacle obstacle(store.journal_path(), length + journal_record(refused).size() - 1);
            IG_REQUIRE(!store.commit(refused));
        }
        IG_CHECK(std::filesystem::file_size(store.journal_path()) == length);
        must_commit(store, make_state(3));
    }
    const RecoveryReport report = recovered(folder.config());
    IG_CHECK_EQ(report.state.generation.value(), 3u);
    IG_CHECK_EQ(report.journal_records_applied, 2u);
    IG_CHECK(!report.journal_tail_ambiguous);
}

IG_TEST(contract_storage, a_failed_snapshot_does_not_refuse_a_durable_commit) {
    // Once the snapshot cannot be written, once the journal cannot be rotated.
    for (const char* obstacle : {"governor.snapshot.tmp", "governor.2.journal.tmp"}) {
        StoreFolder folder;
        std::filesystem::create_directory(folder.file(obstacle));
        DurableStore store;
        must_open(store, folder.config(2));
        must_commit(store, make_state(1));
        const Status committed = store.commit(make_state(2));
        IG_CHECK(static_cast<bool>(committed));
        must_commit(store, make_state(3));
        IG_CHECK_EQ(recovered(folder.config(2)).state.generation.value(), 3u);

        // The snapshot is made up for as soon as it can be.
        std::filesystem::remove(folder.file(obstacle));
        for (std::uint64_t generation = 4; generation <= 6; ++generation) must_commit(store, make_state(generation));
        IG_CHECK(std::filesystem::exists(folder.file("governor.snapshot")));
        IG_CHECK(!std::filesystem::exists(folder.file("governor.1.journal")));
        IG_CHECK_EQ(recovered(folder.config(2)).state.generation.value(), 6u);
    }
}

IG_TEST(contract_storage, a_snapshot_held_open_for_a_moment_is_replaced) {
    StoreFolder folder;
    DurableStore store;
    must_open(store, folder.config());
    must_commit(store, make_state(1));
    IG_REQUIRE(static_cast<bool>(store.checkpoint(make_state(1))));

    std::ifstream reader(folder.file("governor.snapshot"), std::ios::binary);
    IG_REQUIRE(reader.good());
    std::thread release([&reader]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        reader.close();
    });
    const Status done = store.checkpoint(make_state(2));
    release.join();
    IG_CHECK(static_cast<bool>(done));
    IG_CHECK_EQ(recovered(folder.config()).snapshot_generation, 2u);
}

IG_TEST(contract_storage, a_store_that_was_not_read_first_keeps_what_is_there) {
    StoreFolder folder;
    {
        DurableStore store;
        must_open(store, folder.config());
        for (std::uint64_t generation = 1; generation <= 5; ++generation) must_commit(store, make_state(generation));
    }
    {
        DurableStore store;
        must_open(store, folder.config());
        const Status committed = store.commit(make_state(1));
        IG_CHECK(committed.error().code == ErrorCode::StaleGeneration);
    }
    IG_CHECK_EQ(recovered(folder.config()).state.generation.value(), 5u);
    {
        DurableStore store;
        must_open(store, folder.config());
        must_commit(store, make_state(6));
        IG_CHECK_EQ(store.journal_record_count(), 6u);
    }
    const RecoveryReport report = recovered(folder.config());
    IG_CHECK_EQ(report.state.generation.value(), 6u);
    IG_CHECK_EQ(report.journal_records_applied, 6u);
}

IG_TEST(contract_storage, an_older_state_never_replaces_a_newer_one) {
    StoreFolder folder;
    {
        DurableStore store;
        must_open(store, folder.config());
        must_commit(store, make_state(5));
        IG_CHECK(store.commit(make_state(4)).error().code == ErrorCode::StaleGeneration);
        IG_CHECK(store.checkpoint(make_state(4)).error().code == ErrorCode::StaleGeneration);
        must_commit(store, make_state(5));
    }
    IG_CHECK_EQ(recovered(folder.config()).state.generation.value(), 5u);
}

IG_TEST(contract_storage, a_snapshot_newer_than_the_journal_wins) {
    // The process ended after the snapshot was installed and before the journal was rotated.
    StoreFolder folder;
    {
        DurableStore store;
        must_open(store, folder.config());
        must_commit(store, make_state(1));
        must_commit(store, make_state(2));
    }
    IG_REQUIRE(static_cast<bool>(
        write_file_atomic(folder.file("governor.snapshot"), encode_state(make_state(4)), true)));
    const RecoveryReport report = recovered(folder.config());
    IG_CHECK(report.snapshot_loaded);
    IG_CHECK_EQ(report.state.generation.value(), 4u);
}

IG_TEST(contract_storage, damage_in_the_middle_keeps_the_commits_behind_it) {
    // A damaged payload, a damaged record length and a damaged magic.
    for (const std::size_t offset : {std::size_t{40}, std::size_t{9}, std::size_t{0}}) {
        StoreFolder folder;
        const std::string first = journal_header() + journal_record(make_state(1));
        std::string second = journal_record(make_state(2));
        second[offset] = static_cast<char>(second[offset] ^ 0x55);
        const auto journal = folder.file("governor.1.journal");
        overwrite(journal, first + second + journal_record(make_state(3)) + journal_record(make_state(4)));

        for (int round = 0; round < 2; ++round) {
            const RecoveryReport report = recovered(folder.config());
            IG_CHECK_EQ(report.state.generation.value(), 4u);
            IG_CHECK_EQ(report.journal_records_applied, 3u);
            IG_CHECK_EQ(report.journal_records_rejected, 1u);
            IG_CHECK(report.has_ambiguous_outcomes);
            IG_CHECK(!report.journal_tail_ambiguous);
        }
        DurableStore store;
        must_open(store, folder.config());
        must_commit(store, make_state(5));
        IG_CHECK_EQ(recovered(folder.config()).state.generation.value(), 5u);
    }
}

IG_TEST(contract_storage, every_damaged_tail_is_reported_as_ambiguous) {
    const std::string record = journal_record(make_state(2));
    // Cut inside the header, cut inside the payload, and space that was never written.
    for (const std::string& tail : {record.substr(0, 7), record.substr(0, 60), std::string(64, '\0')}) {
        StoreFolder folder;
        overwrite(folder.file("governor.1.journal"), journal_header() + journal_record(make_state(1)) + tail);
        const RecoveryReport report = recovered(folder.config());
        IG_CHECK_EQ(report.state.generation.value(), 1u);
        IG_CHECK(report.journal_tail_ambiguous);
        IG_CHECK(report.has_ambiguous_outcomes);
        IG_CHECK_EQ(report.journal_tail_bytes_discarded, tail.size());
        // Nothing live is in the state: what never finished is the commit itself.
        IG_CHECK(report.has_unfinished_attempts == (tail[0] != '\0'));
        IG_CHECK_EQ(report.interventions_requiring_revalidation, 0u);
        IG_CHECK(!recovered(folder.config()).journal_tail_ambiguous);
    }
}

IG_TEST(contract_storage, records_behind_a_damaged_file_header_are_recovered) {
    StoreFolder folder;
    std::string header = journal_header();
    header[1] = '?';
    const std::string journal = header + journal_record(make_state(1)) + journal_record(make_state(2));
    overwrite(folder.file("governor.1.journal"), journal);
    const RecoveryReport report = recovered(folder.config());
    IG_CHECK_EQ(report.state.generation.value(), 2u);
    IG_CHECK(report.has_ambiguous_outcomes);

    DurableStore store;
    must_open(store, folder.config());
    must_commit(store, make_state(3));
    IG_CHECK(contents(folder.file("governor.1.journal")) == journal);
    IG_CHECK_EQ(recovered(folder.config()).state.generation.value(), 3u);
}

IG_TEST(contract_storage, a_newer_format_is_refused_and_left_alone) {
    std::string snapshot = text_of(encode_state(make_state(9)));
    snapshot[4] = 2;  // state format version
    std::string header = journal_header();
    header[8] = 2;  // journal format version
    std::string record = journal_record(make_state(9));
    record[4] = 2;  // record format version
    auto container = encode_state(make_state(9));
    container[4] = std::byte{2};
    const std::string inner = text_of(encode_journal_record(JournalRecordType::StateCommit, container));

    struct Variant {
        const char* name;
        std::string text;
    };
    const std::string known = journal_header() + journal_record(make_state(1));
    const std::vector<Variant> variants{
        {"governor.snapshot", snapshot},
        {"governor.1.journal", header + journal_record(make_state(9))},
        {"governor.1.journal", known + record},
        {"governor.1.journal", known + inner},
    };
    for (const Variant& variant : variants) {
        StoreFolder folder;
        overwrite(folder.file(variant.name), variant.text);
        DurableStore store;
        must_open(store, folder.config(1));
        const auto report = store.recover();
        IG_CHECK(report.error().code == ErrorCode::UnsupportedVersion);
        IG_CHECK(!store.commit(make_state(10)));
        IG_CHECK(!store.checkpoint(make_state(10)));
        IG_CHECK(contents(folder.file(variant.name)) == variant.text);
    }
}

#if defined(_WIN32)
IG_TEST(contract_storage, a_snapshot_that_cannot_be_read_is_not_a_missing_one) {
    StoreFolder folder;
    {
        DurableStore store;
        must_open(store, folder.config());
        must_commit(store, make_state(7));
        IG_REQUIRE(static_cast<bool>(store.checkpoint(make_state(7))));
    }
    DurableStore store;
    must_open(store, folder.config());
    const HANDLE held = CreateFileW(folder.file("governor.snapshot").c_str(), GENERIC_READ, 0, nullptr,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    IG_REQUIRE(held != INVALID_HANDLE_VALUE);
    const auto refused = store.recover();
    CloseHandle(held);
    IG_CHECK(refused.error().code == ErrorCode::IoFailure);

    const auto report = store.recover();
    IG_REQUIRE(report.has_value());
    IG_CHECK_EQ(report.value().state.generation.value(), 7u);
}
#endif

IG_TEST(contract_storage, a_state_that_could_not_be_loaded_again_is_refused) {
    StoreFolder folder;
    DurableConfig config = folder.config();
    config.max_state_bytes = 16u << 20;
    DurableStore store;
    must_open(store, config);
    must_commit(store, make_state(1));

    GovernorState history = make_state(2);
    history.history.resize(kMaxWindowHistory + 1);
    GovernorState nameless = make_state(2);
    nameless.interventions.front().id = InterventionId{};
    GovernorState twice = make_state(2, 2);
    twice.interventions.back().id = twice.interventions.front().id;
    GovernorState exhausted = make_state(2);
    exhausted.next_intervention_generation = InterventionGeneration{};
    for (const GovernorState& state :
         {make_state(2, kMaxInterventions + 1), make_state(2, 1, kMaxPenalizedSenders + 1), history, nameless,
          twice, exhausted}) {
        IG_CHECK(!store.commit(state));
        IG_CHECK(!store.checkpoint(state));
    }
    const std::vector<std::byte> garbage(32, std::byte{1});
    IG_CHECK(!store.append(JournalRecordType::StateCommit, garbage));
    IG_CHECK(!store.append(static_cast<JournalRecordType>(99), garbage));
    IG_CHECK(static_cast<bool>(store.append(JournalRecordType::Shutdown, garbage)));
    IG_CHECK_EQ(recovered(config).state.generation.value(), 1u);

    // Everything at its bound is accepted, and comes back from the journal and from the snapshot.
    GovernorState full = make_state(3, kMaxInterventions, kMaxPenalizedSenders);
    full.history.resize(kMaxWindowHistory);
    must_commit(store, full);
    RecoveryReport report = recovered(config);
    IG_CHECK_EQ(report.state.generation.value(), 3u);
    IG_REQUIRE(static_cast<bool>(store.checkpoint(full)));
    report = recovered(config);
    IG_CHECK(report.snapshot_loaded);
    IG_CHECK_EQ(report.state.interventions.size(), kMaxInterventions);
    IG_CHECK_EQ(report.state.history.size(), kMaxWindowHistory);
}

IG_TEST(contract_storage, only_files_with_a_rotation_index_are_journals) {
    StoreFolder folder;
    const std::string copy = journal_header() + journal_record(make_state(8));
    overwrite(folder.file("governor.backup.journal"), copy);
    IG_CHECK(!recovered(folder.config()).recovered_committed_state);

    DurableStore store;
    must_open(store, folder.config());
    must_commit(store, make_state(1));
    IG_REQUIRE(static_cast<bool>(store.checkpoint(make_state(1))));
    IG_CHECK(contents(folder.file("governor.backup.journal")) == copy);
    IG_CHECK_EQ(recovered(folder.config()).state.generation.value(), 1u);
}

IG_TEST(contract_storage, names_outside_the_code_page_are_usable) {
    // The store's own folder, and a file that has nothing to do with it.
    StoreFolder folder{std::filesystem::path(u"\u65e5\u672c\u03a9")};
    {
        std::ofstream stream(folder.config().directory / std::filesystem::path(u"\u65e5\u672c.txt"));
        IG_REQUIRE(stream.good());
    }
    {
        DurableStore store;
        must_open(store, folder.config());
        must_commit(store, make_state(1));
        IG_REQUIRE(static_cast<bool>(store.checkpoint(make_state(1))));
        must_commit(store, make_state(2));
    }
    IG_CHECK_EQ(recovered(folder.config()).state.generation.value(), 2u);
}

IG_TEST(contract_storage, commits_made_at_once_are_all_whole) {
    StoreFolder folder;
    DurableConfig config = folder.config(16);
    config.fsync_on_commit = false;
    DurableStore store;
    must_open(store, config);
    must_commit(store, make_state(1));

    std::atomic<std::uint64_t> next{2};
    std::atomic<std::uint64_t> newest{1};
    std::atomic<int> other_errors{0};
    std::atomic<int> waiting{4};
    std::vector<std::thread> writers;
    for (int writer = 0; writer < 4; ++writer) {
        writers.emplace_back([&]() {
            waiting -= 1;
            while (waiting != 0) std::this_thread::yield();
            for (int round = 0; round < 60; ++round) {
                const std::uint64_t generation = next++;
                const Status committed = store.commit(make_state(generation, 4, 500));
                if (committed) {
                    std::uint64_t seen = newest;
                    while (seen < generation && !newest.compare_exchange_weak(seen, generation)) {
                    }
                } else if (committed.error().code != ErrorCode::StaleGeneration) {
                    other_errors += 1;
                }
            }
        });
    }
    for (auto& writer : writers) writer.join();
    IG_CHECK_EQ(other_errors.load(), 0);
    const RecoveryReport report = recovered(config);
    IG_CHECK_EQ(report.state.generation.value(), newest.load());
    IG_CHECK(!report.has_ambiguous_outcomes);
}

IG_TEST(contract_storage, a_journal_that_vanished_is_started_again_with_its_header) {
    StoreFolder folder;
    DurableStore store;
    must_open(store, folder.config());
    must_commit(store, make_state(1));
    std::filesystem::remove(store.journal_path());
    must_commit(store, make_state(2));
    IG_CHECK_EQ(recovered(folder.config()).state.generation.value(), 2u);
}

IG_TEST(contract_storage, a_restart_counts_as_one_restore) {
    StoreFolder folder;
    {
        DurableStore store;
        must_open(store, folder.config());
        must_commit(store, make_state(1));
    }
    for (std::uint32_t restart = 1; restart <= 3; ++restart) {
        DurableStore store;
        must_open(store, folder.config());
        const auto report = store.recover();
        IG_REQUIRE(report.has_value());
        Governor governor(GovernorConfig{});
        IG_REQUIRE(static_cast<bool>(governor.restore_state(report.value().state)));
        IG_CHECK_EQ(governor.snapshot_state().restore_count, restart);
        must_commit(store, governor.snapshot_state());
    }
}

IG_TEST(contract_storage, flush_reports_a_journal_it_could_not_flush) {
    StoreFolder folder;
    DurableConfig config = folder.config();
    config.fsync_on_commit = false;
    DurableStore store;
    must_open(store, config);
    must_commit(store, make_state(1));
    IG_CHECK(static_cast<bool>(store.flush()));
    std::filesystem::remove(store.journal_path());
    IG_CHECK(!store.flush());
}

IG_TEST(contract_storage, the_journal_is_compacted_at_the_documented_bound) {
    StoreFolder folder;
    std::string journal = journal_header();
    for (std::uint64_t generation = 1; generation < kMaxJournalRecordsBeforeSnapshot; ++generation) {
        journal += journal_record(make_state(generation, 0));
    }
    overwrite(folder.file("governor.1.journal"), journal);
    DurableStore store;
    must_open(store, folder.config(1'000'000));
    IG_REQUIRE(store.recover().has_value());
    IG_CHECK_EQ(store.journal_record_count(), kMaxJournalRecordsBeforeSnapshot - 1);
    must_commit(store, make_state(kMaxJournalRecordsBeforeSnapshot, 0));
    IG_CHECK_EQ(store.journal_record_count(), 0u);
    IG_CHECK(std::filesystem::exists(folder.file("governor.snapshot")));
    IG_CHECK_EQ(recovered(folder.config()).state.generation.value(), kMaxJournalRecordsBeforeSnapshot);
}

IG_TEST(contract_storage, malformed_state_content_is_refused) {
    GovernorState state = make_state(1, 1, 0);
    state.history.resize(1);
    const auto encoded = encode_state(state);
    const std::vector<std::byte> payload(encoded.begin() + static_cast<std::ptrdiff_t>(kStateHeaderBytes),
                                         encoded.end());
    IG_REQUIRE(decode_state(seal(payload, 1)).has_value());

    auto longer = encoded;
    longer.push_back(std::byte{0});
    IG_CHECK(!decode_state(longer).has_value());

    auto padded = payload;
    padded.push_back(std::byte{0});
    IG_CHECK(!decode_state(seal(padded, 1)).has_value());

    // Thirteen 64-bit values stand in front of the first flag.
    auto flagged = payload;
    flagged[104] = std::byte{2};
    IG_CHECK(!decode_state(seal(flagged, 1)).has_value());

    // The flags of an intent are its last two bytes; six of the bits have a meaning.
    auto intent = encode_intent(state.interventions.front().intent);
    IG_REQUIRE(decode_intent(intent).has_value());
    intent.back() = std::byte{0x80};
    IG_CHECK(!decode_intent(intent).has_value());

    // The first ratio of an intent follows two bytes and seventeen 64-bit values.
    intent = encode_intent(state.interventions.front().intent);
    intent[2 + 17 * 8 + 3] = std::byte{0x7F};
    IG_CHECK(!decode_intent(intent).has_value());

    const std::vector<std::byte> flag{std::byte{2}};
    codec::Reader reader(flag);
    IG_CHECK(!reader.boolean().has_value());
}

IG_TEST(contract_storage, a_wider_type_takes_every_signed_value) {
    IG_CHECK(narrow<std::int64_t>(std::int32_t{-5}) == std::optional<std::int64_t>(-5));
    IG_CHECK(narrow<std::int64_t>(std::int32_t{5}) == std::optional<std::int64_t>(5));
    IG_CHECK(narrow<std::int32_t>(std::int8_t{127}) == std::optional<std::int32_t>(127));
    IG_CHECK(!narrow<std::int32_t>(std::numeric_limits<std::int64_t>::max()).has_value());
}

IG_TEST(contract_storage, a_number_with_spaces_or_a_base_prefix_is_malformed) {
    IG_CHECK(parse_double("-1.5e3") == std::optional<double>(-1500.0));
    IG_CHECK(!parse_double(" 1.5").has_value());
    IG_CHECK(!parse_double("0x10").has_value());
}
