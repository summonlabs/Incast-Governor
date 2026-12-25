// Incast Governor - documented promises of the coordinator, its worker client and the transport.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <limits>
#include <span>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#include "governor_fixture.hpp"
#include "incast/codec.hpp"
#include "incast/coordinator.hpp"
#include "incast/synthetic.hpp"
#include "incast/transport.hpp"
#include "test_framework.hpp"

using namespace incast;

namespace {

constexpr Duration kLongLease{600'000'000'000};

struct RunningCoordinator {
    Coordinator coordinator;
    std::thread thread;

    explicit RunningCoordinator(CoordinatorConfig config) : coordinator(std::move(config)) {}
    ~RunningCoordinator() { shutdown(); }

    bool start() {
        if (!coordinator.start()) return false;
        thread = std::thread([this]() { static_cast<void>(coordinator.run()); });
        return true;
    }

    void shutdown() {
        coordinator.stop();
        if (thread.joinable()) thread.join();
    }
};

// A folder of its own for every run, because several builds may test at once.
class WorkFolder {
public:
    WorkFolder()
        : path_(std::filesystem::temp_directory_path() /
                ("incast-governor-network-" + std::to_string(mint_boot_incarnation().value()))) {
        std::error_code error;
        std::filesystem::create_directories(path_, error);
    }
    ~WorkFolder() {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
    }
    WorkFolder(const WorkFolder&) = delete;
    WorkFolder& operator=(const WorkFolder&) = delete;

    [[nodiscard]] const std::filesystem::path& path() const { return path_; }
    [[nodiscard]] std::filesystem::path ledger() const { return path_ / "coordinator.epoch"; }

private:
    std::filesystem::path path_{};
};

std::string file_bytes(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream text;
    text << in.rdbuf();
    return text.str();
}

void write_bytes(const std::filesystem::path& path, const std::vector<std::byte>& bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    for (const std::byte value : bytes) out.put(static_cast<char>(value));
}

std::vector<std::byte> ledger_record(std::uint64_t epoch) {
    codec::Writer body;
    body.u32(0x50454749u);
    body.u16(kSnapshotFormatVersion);
    body.u64(epoch);
    codec::Writer record;
    record.raw(body.buffer().data(), body.size());
    record.u32(crc32c(body.buffer().data(), body.size()));
    return record.take();
}

// Why the last request was denied; a version of the client without that answer never says.
template <class Worker>
RefusalReason last_refusal(const Worker& worker) {
    if constexpr (requires { worker.refusal(); }) {
        return worker.refusal();
    } else {
        return RefusalReason::MalformedBundle;
    }
}

// A peer that speaks frames without the rules of GovernorWorker.
struct Peer {
    FramedChannel channel{};

    bool open(std::uint16_t port) {
        net::Connection connection;
        if (!net::initialize() || !connection.connect_loopback(port)) return false;
        channel = FramedChannel(std::move(connection));
        return true;
    }

    Outcome<Frame> ask(FrameType type, std::vector<std::byte> payload) {
        Frame frame{};
        frame.type = type;
        frame.payload = std::move(payload);
        const Status sent = channel.send(frame);
        if (!sent) return sent.error();
        return channel.receive();
    }

    ErrorCode refusal(FrameType type, std::vector<std::byte> payload) {
        return error_code(ask(type, std::move(payload)));
    }

    static ErrorCode error_code(const Outcome<Frame>& reply) {
        if (!reply || reply.value().type != FrameType::Error) return ErrorCode::None;
        const auto error = decode_error(reply.value().payload);
        return error ? error.value().code : ErrorCode::None;
    }

    Outcome<MessageLeaseGrant> lease(const MessageLeaseRequest& request, RefusalReason& reason) {
        return grant_of(ask(FrameType::LeaseRequest, encode_lease_request(request)), reason);
    }

    Outcome<MessageLeaseGrant> renew(const MessageLeaseRenew& request, RefusalReason& reason) {
        return grant_of(ask(FrameType::LeaseRenew, encode_lease_renew(request)), reason);
    }

    MessageDecisionAck publish(const MessageDecisionPublish& decision) {
        const auto reply = ask(FrameType::DecisionPublish, encode_decision_publish(decision));
        if (!reply || reply.value().type != FrameType::DecisionAck) return MessageDecisionAck{};
        const auto ack = decode_decision_ack(reply.value().payload);
        return ack ? ack.value() : MessageDecisionAck{};
    }

private:
    static Outcome<MessageLeaseGrant> grant_of(const Outcome<Frame>& reply, RefusalReason& reason) {
        reason = RefusalReason::None;
        if (!reply) return reply.error();
        if (reply.value().type == FrameType::LeaseDenied) {
            const auto denied = decode_lease_denied(reply.value().payload);
            if (denied) reason = denied.value().reason;
            return Error{ErrorCode::NotAuthorized, "denied"};
        }
        return decode_lease_grant(reply.value().payload);
    }
};

MessageLeaseRequest request_for(std::uint64_t destination, std::uint64_t worker, std::uint64_t generation = 1) {
    MessageLeaseRequest request{};
    request.worker = WorkerId{worker};
    request.boot = BootIncarnation{worker * 1000 + 1};
    request.destination = DestinationId{destination};
    request.destination_generation = DestinationGeneration{generation};
    request.policy = PolicyId{1};
    request.policy_generation = PolicyGeneration{1};
    return request;
}

MessageDecisionPublish decision_under(const MessageLeaseGrant& grant, std::uint64_t sequence) {
    MessageDecisionPublish decision{};
    decision.lease = grant.lease;
    decision.epoch = grant.epoch;
    decision.boot = grant.boot;
    decision.worker = grant.worker;
    decision.destination = grant.destination;
    decision.window = WindowId{sequence};
    decision.window_generation = WindowGeneration{sequence};
    decision.sequence = sequence;
    return decision;
}

MessageLeaseRenew renewal_of(const MessageLeaseGrant& grant) {
    MessageLeaseRenew renew{};
    renew.lease = grant.lease;
    renew.epoch = grant.epoch;
    renew.boot = grant.boot;
    renew.worker = grant.worker;
    return renew;
}

WorkerConfig worker_for(std::uint16_t port, const std::string& name, std::uint64_t destination) {
    WorkerConfig config{};
    config.coordinator_port = port;
    config.name = name;
    config.boot = mint_boot_incarnation();
    config.worker = mint_worker_id(name);
    config.destination = DestinationId{destination};
    config.destination_generation = DestinationGeneration{1};
    return config;
}

// What a governor bound to this grant decides about one window.
Decision decide(const MessageLeaseGrant& grant) {
    auto spec = synthetic::synchronized_burst(48);
    spec.destination = grant.destination;
    spec.epoch = grant.epoch;
    spec.boot = grant.boot;
    spec.worker = grant.worker;
    spec.lease = grant.lease;
    auto governor = igfixture::make_governor(spec, true);
    return governor.evaluate(synthetic::build(spec));
}

void wait_past(Timestamp instant) {
    while (monotonic_now() <= instant) std::this_thread::sleep_for(std::chrono::milliseconds(1));
}

}  // namespace

// --- Epoch ledger and start ------------------------------------------------

IG_TEST(contract_network, a_damaged_ledger_never_restarts_the_epochs) {
    auto longer = ledger_record(9);
    longer.push_back(std::byte{0});
    for (const auto& damaged : {longer, ledger_record(0)}) {
        WorkFolder folder;
        write_bytes(folder.ledger(), damaged);
        const std::string before = file_bytes(folder.ledger());
        CoordinatorConfig config{};
        config.directory = folder.path();
        Coordinator coordinator(config);
        IG_CHECK(!coordinator.start());
        IG_CHECK(file_bytes(folder.ledger()) == before);
    }
}

#if defined(_WIN32)
IG_TEST(contract_network, a_ledger_that_cannot_be_examined_refuses_the_start) {
    WorkFolder folder;
    write_bytes(folder.ledger(), ledger_record(9));
    // Marked for deletion while a handle is open: the name exists, and every
    // attempt to look at the file is denied.
    const HANDLE held = CreateFileW(folder.ledger().c_str(), DELETE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    IG_REQUIRE(held != INVALID_HANDLE_VALUE);
    FILE_DISPOSITION_INFO disposition{};
    disposition.DeleteFile = TRUE;
    const BOOL marked = SetFileInformationByHandle(held, FileDispositionInfo, &disposition, sizeof(disposition));
    bool refused = false;
    bool escaped = false;
    try {
        CoordinatorConfig config{};
        config.directory = folder.path();
        Coordinator coordinator(config);
        refused = !coordinator.start();
    } catch (const std::exception&) {
        escaped = true;
    }
    CloseHandle(held);
    IG_CHECK(marked != FALSE);
    IG_CHECK(refused);
    IG_CHECK(!escaped);
}

IG_TEST(contract_network, sockets_are_not_handed_to_child_processes) {
    IG_REQUIRE(static_cast<bool>(net::initialize()));
    net::Listener listener;
    IG_REQUIRE(static_cast<bool>(listener.bind_loopback(0)));
    net::Connection client;
    IG_REQUIRE(static_cast<bool>(client.connect_loopback(listener.bound_port())));
    auto served = listener.accept();
    IG_REQUIRE(served.has_value());
    for (const std::uintptr_t handle : {client.native_handle(), served.value().native_handle()}) {
        DWORD flags = 0;
        IG_REQUIRE(GetHandleInformation(reinterpret_cast<HANDLE>(handle), &flags) != FALSE);
        IG_CHECK((flags & HANDLE_FLAG_INHERIT) == 0);
    }
}
#endif

IG_TEST(contract_network, the_last_epoch_is_not_followed_by_an_earlier_one) {
    CoordinatorConfig config{};
    config.initial_epoch = EpochId{std::numeric_limits<std::uint64_t>::max()};
    Coordinator coordinator(config);
    IG_REQUIRE(static_cast<bool>(coordinator.start()));
    IG_CHECK(!coordinator.advance_epoch("nothing is left"));
    IG_CHECK(coordinator.epoch() == config.initial_epoch);
}

IG_TEST(contract_network, two_coordinators_over_one_ledger_never_issue_the_same_epoch) {
    WorkFolder folder;
    CoordinatorConfig config{};
    config.directory = folder.path();
    Coordinator first(config);
    Coordinator second(config);
    IG_REQUIRE(static_cast<bool>(first.start()));
    IG_REQUIRE(static_cast<bool>(second.start()));
    IG_REQUIRE(static_cast<bool>(first.advance_epoch("first")));
    IG_CHECK(first.epoch() > second.epoch());
    const EpochId issued = first.epoch();
    IG_REQUIRE(static_cast<bool>(second.advance_epoch("second")));
    IG_CHECK(second.epoch() > issued);

    EpochLedger ledger;
    IG_CHECK(!ledger.store(EpochId{1}));   // not open: nothing would be stored
    IG_REQUIRE(static_cast<bool>(ledger.open(folder.path())));
    IG_CHECK(!ledger.store(EpochId{1}));
    const auto held = ledger.load();
    IG_CHECK(held.has_value() && held.value() == second.epoch());
}

IG_TEST(contract_network, a_port_in_use_costs_no_epoch) {
    CoordinatorConfig config{};
    RunningCoordinator serving(config);
    IG_REQUIRE(serving.start());

    WorkFolder folder;
    write_bytes(folder.ledger(), ledger_record(9));
    const std::string before = file_bytes(folder.ledger());
    config.port = serving.coordinator.port();
    config.directory = folder.path();
    Coordinator late(config);
    IG_CHECK(!late.start());
    IG_CHECK(file_bytes(folder.ledger()) == before);
    serving.shutdown();
}

IG_TEST(contract_network, a_started_or_stopped_coordinator_is_not_started_again) {
    WorkFolder folder;
    CoordinatorConfig config{};
    config.directory = folder.path();
    Coordinator coordinator(config);
    IG_REQUIRE(static_cast<bool>(coordinator.start()));
    const std::string before = file_bytes(folder.ledger());
    const std::uint16_t port = coordinator.port();
    IG_CHECK(!coordinator.start());
    IG_CHECK_EQ(coordinator.port(), port);
    coordinator.stop();
    IG_CHECK(static_cast<bool>(coordinator.run()));
    IG_CHECK(!coordinator.start());
    IG_CHECK(file_bytes(folder.ledger()) == before);
}

IG_TEST(contract_network, a_second_run_returns_while_the_first_one_serves) {
    CoordinatorConfig config{};
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    // A session that is served proves that the first run() is under way.
    Peer peer;
    IG_REQUIRE(peer.open(running.coordinator.port()));
    IG_REQUIRE(peer.ask(FrameType::Heartbeat, {}).has_value());
    IG_CHECK(!running.coordinator.run());
    IG_CHECK(peer.ask(FrameType::Heartbeat, {}).has_value());
    peer.channel.close();
    running.shutdown();
}

IG_TEST(contract_network, lease_durations_that_cannot_work_are_refused_and_long_ones_do_not_wrap) {
    CoordinatorConfig config{};
    config.lease_duration = Duration{0};
    {
        Coordinator coordinator(config);
        IG_CHECK(!coordinator.start());
    }
    config.lease_duration = Duration{std::numeric_limits<std::int64_t>::max()};
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    Peer peer;
    IG_REQUIRE(peer.open(running.coordinator.port()));
    RefusalReason reason = RefusalReason::None;
    const auto grant = peer.lease(request_for(1, 1), reason);
    IG_REQUIRE(grant.has_value());
    IG_CHECK(grant.value().expires_at > grant.value().granted_at);
    IG_CHECK(peer.publish(decision_under(grant.value(), 1)).accepted);
    peer.channel.close();
    running.shutdown();
}

// --- Leases ----------------------------------------------------------------

IG_TEST(contract_network, a_publish_after_a_denied_renewal_is_still_fenced) {
    CoordinatorConfig config{};
    config.lease_duration = kLongLease;
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());

    GovernorWorker worker(worker_for(running.coordinator.port(), "denied", 1));
    IG_REQUIRE(static_cast<bool>(worker.connect_and_handshake()));
    const auto grant = worker.acquire_lease();
    IG_REQUIRE(grant.has_value());
    IG_CHECK(last_refusal(worker) == RefusalReason::None);
    const Decision decision = decide(grant.value());
    IG_REQUIRE(static_cast<bool>(running.coordinator.advance_epoch("fence")));

    // The denial tells the worker the epoch in force. It must not lend that
    // epoch to a decision made before it, nor to the lease on a second attempt.
    IG_CHECK(!worker.renew_lease());
    IG_CHECK(last_refusal(worker) == RefusalReason::EpochMismatch);
    IG_CHECK(worker.epoch() == running.coordinator.epoch());
    IG_CHECK(!worker.renew_lease());
    const auto ack = worker.publish(decision);
    IG_REQUIRE(ack.has_value());
    IG_CHECK(!ack.value().accepted);
    IG_CHECK(ack.value().reason == RefusalReason::EpochMismatch);
    IG_CHECK(worker.fenced());
    IG_CHECK_EQ(running.coordinator.statistics().decisions_accepted, 0u);

    // A lost connection is not a denial.
    running.shutdown();
    IG_CHECK(!worker.renew_lease());
    IG_CHECK(last_refusal(worker) == RefusalReason::None);
    worker.close();
}

IG_TEST(contract_network, a_lease_of_an_earlier_epoch_is_refused_whatever_epoch_is_named) {
    CoordinatorConfig config{};
    config.lease_duration = kLongLease;
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    Peer peer;
    IG_REQUIRE(peer.open(running.coordinator.port()));
    RefusalReason reason = RefusalReason::None;
    const auto grant = peer.lease(request_for(1, 1), reason);
    IG_REQUIRE(grant.has_value());
    IG_REQUIRE(static_cast<bool>(running.coordinator.advance_epoch("fence")));
    IG_CHECK_EQ(running.coordinator.live_lease_count(), 0u);

    MessageLeaseRenew renew = renewal_of(grant.value());
    renew.epoch = running.coordinator.epoch();
    IG_CHECK(!peer.renew(renew, reason));
    IG_CHECK(reason == RefusalReason::EpochMismatch);
    MessageDecisionPublish decision = decision_under(grant.value(), 1);
    decision.epoch = running.coordinator.epoch();
    const auto ack = peer.publish(decision);
    IG_CHECK(!ack.accepted);
    IG_CHECK(ack.reason == RefusalReason::EpochMismatch);
    IG_CHECK_EQ(running.coordinator.statistics().decisions_accepted, 0u);
    peer.channel.close();
    running.shutdown();
}

IG_TEST(contract_network, an_expired_lease_is_not_live_and_is_not_renewed) {
    CoordinatorConfig config{};
    config.control_token = "expiry";
    config.lease_duration = Duration{1'000'000};
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    Peer peer;
    IG_REQUIRE(peer.open(running.coordinator.port()));
    RefusalReason reason = RefusalReason::None;
    const auto grant = peer.lease(request_for(1, 1), reason);
    IG_REQUIRE(grant.has_value());
    wait_past(grant.value().expires_at);

    IG_CHECK_EQ(running.coordinator.live_lease_count(), 0u);
    ControlRequest status{};
    status.token = "expiry";
    const auto answer = send_control(running.coordinator.port(), status);
    IG_REQUIRE(answer.has_value());
    IG_CHECK(answer.value().ok);
    IG_CHECK_EQ(answer.value().lease_count, 0u);
    IG_CHECK(!peer.renew(renewal_of(grant.value()), reason));
    IG_CHECK(reason == RefusalReason::LeaseExpired);
    peer.channel.close();
    running.shutdown();
}

IG_TEST(contract_network, only_the_holder_renews_a_lease) {
    CoordinatorConfig config{};
    config.lease_duration = kLongLease;
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    Peer peer;
    IG_REQUIRE(peer.open(running.coordinator.port()));
    RefusalReason reason = RefusalReason::None;
    const auto grant = peer.lease(request_for(1, 1), reason);
    IG_REQUIRE(grant.has_value());
    MessageLeaseRenew renew = renewal_of(grant.value());
    renew.worker = WorkerId{2};
    IG_CHECK(!peer.renew(renew, reason));
    IG_CHECK(reason != RefusalReason::None);
    IG_CHECK(peer.renew(renewal_of(grant.value()), reason).has_value());
    peer.channel.close();
    running.shutdown();
}

IG_TEST(contract_network, a_lease_is_bound_to_the_generations_it_was_requested_for) {
    CoordinatorConfig config{};
    config.lease_duration = kLongLease;
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    Peer peer;
    IG_REQUIRE(peer.open(running.coordinator.port()));
    RefusalReason reason = RefusalReason::None;
    const auto first = peer.lease(request_for(1, 1, 1), reason);
    IG_REQUIRE(first.has_value());
    const auto second = peer.lease(request_for(1, 1, 2), reason);
    IG_REQUIRE(second.has_value());
    IG_CHECK_EQ(second.value().destination_generation.value(), 2u);
    IG_CHECK(second.value().lease != first.value().lease);
    IG_CHECK(peer.publish(decision_under(first.value(), 1)).reason == RefusalReason::LeaseMissing);
    IG_CHECK(peer.publish(decision_under(second.value(), 1)).accepted);

    // The destination has moved on: a claim for its earlier generation neither
    // rebinds the holder nor supersedes it.
    IG_CHECK(!peer.lease(request_for(1, 1, 1), reason));
    IG_CHECK(reason == RefusalReason::StaleEvidence);
    IG_CHECK(!peer.lease(request_for(1, 2, 1), reason));
    IG_CHECK(reason == RefusalReason::StaleEvidence);
    IG_CHECK(peer.publish(decision_under(second.value(), 2)).accepted);
    peer.channel.close();
    running.shutdown();
}

IG_TEST(contract_network, a_decision_for_another_destination_is_refused) {
    CoordinatorConfig config{};
    config.lease_duration = kLongLease;
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    Peer peer;
    IG_REQUIRE(peer.open(running.coordinator.port()));
    RefusalReason reason = RefusalReason::None;
    const auto grant = peer.lease(request_for(1, 1), reason);
    IG_REQUIRE(grant.has_value());
    MessageDecisionPublish decision = decision_under(grant.value(), 5);
    decision.destination = DestinationId{2};
    const auto ack = peer.publish(decision);
    IG_CHECK(!ack.accepted);
    IG_CHECK(ack.reason == RefusalReason::DestinationMismatch);
    // The refused publish has not used up its sequence number.
    IG_CHECK(peer.publish(decision_under(grant.value(), 5)).accepted);
    peer.channel.close();
    running.shutdown();
}

IG_TEST(contract_network, a_decision_from_before_the_lease_was_lost_is_refused) {
    CoordinatorConfig config{};
    config.lease_duration = kLongLease;
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    GovernorWorker worker(worker_for(running.coordinator.port(), "regained", 1));
    IG_REQUIRE(static_cast<bool>(worker.connect_and_handshake()));
    const auto before = worker.acquire_lease();
    IG_REQUIRE(before.has_value());
    const Decision old_decision = decide(before.value());
    IG_REQUIRE(static_cast<bool>(running.coordinator.advance_epoch("fence")));
    const auto after = worker.acquire_lease();
    IG_REQUIRE(after.has_value());
    IG_REQUIRE(after.value().epoch > before.value().epoch);

    const auto refused = worker.publish(old_decision);
    IG_REQUIRE(refused.has_value());
    IG_CHECK(!refused.value().accepted);
    IG_CHECK(refused.value().reason == RefusalReason::EpochMismatch);
    // The lease that is held now is untouched by it.
    IG_CHECK(!worker.fenced());
    const auto accepted = worker.publish(decide(after.value()));
    IG_REQUIRE(accepted.has_value());
    IG_CHECK(accepted.value().accepted);
    worker.close();
    running.shutdown();
}

IG_TEST(contract_network, a_worker_whose_lease_was_taken_knows_that_it_is_fenced) {
    CoordinatorConfig config{};
    config.lease_duration = kLongLease;
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    GovernorWorker first(worker_for(running.coordinator.port(), "taken-from", 1));
    IG_REQUIRE(static_cast<bool>(first.connect_and_handshake()));
    const auto grant = first.acquire_lease();
    IG_REQUIRE(grant.has_value());
    GovernorWorker second(worker_for(running.coordinator.port(), "taken-by", 1));
    IG_REQUIRE(static_cast<bool>(second.connect_and_handshake()));
    IG_REQUIRE(second.acquire_lease().has_value());

    const auto ack = first.publish(decide(grant.value()));
    IG_REQUIRE(ack.has_value());
    IG_CHECK(!ack.value().accepted);
    IG_CHECK(ack.value().reason == RefusalReason::LeaseMissing);
    IG_CHECK(first.fenced());
    first.close();
    second.close();
    running.shutdown();
}

IG_TEST(contract_network, the_lease_table_is_bounded_and_dead_leases_give_their_place_back) {
    CoordinatorConfig config{};
    config.lease_duration = kLongLease;
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    Peer peer;
    IG_REQUIRE(peer.open(running.coordinator.port()));
    constexpr std::uint64_t kDocumentedBound = 4096;   // kMaxLeases, ARCHITECTURE section 8
    RefusalReason reason = RefusalReason::None;
    for (std::uint64_t destination = 1; destination <= kDocumentedBound; ++destination) {
        IG_REQUIRE(peer.lease(request_for(destination, 1), reason).has_value());
    }
    IG_CHECK(!peer.lease(request_for(kDocumentedBound + 1, 1), reason));
    IG_CHECK(reason == RefusalReason::BoundsExceeded);
    // A holder renews and a claimant supersedes in a full table as in any other.
    IG_CHECK(peer.lease(request_for(1, 1), reason).has_value());
    IG_CHECK(peer.lease(request_for(1, 2), reason).has_value());
    // That fenced all the others, so there is room again.
    IG_CHECK(peer.lease(request_for(kDocumentedBound + 1, 1), reason).has_value());
    IG_CHECK_EQ(running.coordinator.live_lease_count(), 2u);
    peer.channel.close();
    running.shutdown();
}

// --- Frames and answers ----------------------------------------------------

IG_TEST(contract_network, a_frame_cut_inside_its_header_is_not_a_clean_close) {
    IG_REQUIRE(static_cast<bool>(net::initialize()));
    net::Listener listener;
    IG_REQUIRE(static_cast<bool>(listener.bind_loopback(0)));
    net::Connection client;
    IG_REQUIRE(static_cast<bool>(client.connect_loopback(listener.bound_port())));
    auto served = listener.accept();
    IG_REQUIRE(served.has_value());
    const auto whole = encode_frame(Frame{});
    IG_REQUIRE(whole.has_value());
    IG_REQUIRE(static_cast<bool>(client.send_all(std::span<const std::byte>(whole.value().data(), 7))));
    client.shutdown_send();
    FramedChannel channel(std::move(served.value()));
    const auto frame = channel.receive();
    IG_CHECK(!frame);
    IG_CHECK(frame.error().code == ErrorCode::TruncatedInput);
    IG_CHECK_EQ(channel.protocol_errors(), 1u);
}

IG_TEST(contract_network, a_malformed_message_is_answered_with_its_reason) {
    CoordinatorConfig config{};
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    const std::vector<std::pair<FrameType, std::vector<std::byte>>> messages{
        {FrameType::Hello, encode_hello(MessageHello{})},
        {FrameType::LeaseRequest, encode_lease_request(MessageLeaseRequest{})},
        {FrameType::LeaseRenew, encode_lease_renew(MessageLeaseRenew{})},
        {FrameType::DecisionPublish, encode_decision_publish(MessageDecisionPublish{})},
        {FrameType::Heartbeat, {}},
        {FrameType::ControlRequest, encode_control_request(ControlRequest{})}};
    for (const auto& [type, payload] : messages) {
        Peer peer;
        IG_REQUIRE(peer.open(running.coordinator.port()));
        auto trailing = payload;
        trailing.push_back(std::byte{0});
        IG_CHECK(peer.refusal(type, trailing) == ErrorCode::MalformedInput);
        peer.channel.close();
    }
    // The reason also arrives when the peer had already sent more than was read.
    for (int round = 0; round < 20; ++round) {
        net::Connection connection;
        IG_REQUIRE(static_cast<bool>(connection.connect_loopback(running.coordinator.port())));
        const std::vector<std::byte> noise(64 * 1024, std::byte{0x5A});
        IG_REQUIRE(static_cast<bool>(connection.send_all(noise)));
        FramedChannel channel(std::move(connection));
        IG_CHECK(Peer::error_code(channel.receive()) == ErrorCode::ProtocolViolation);
    }
    running.shutdown();
}

IG_TEST(contract_network, a_connection_over_the_bound_is_told_why) {
    CoordinatorConfig config{};
    config.max_connections = 1;
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    Peer served;
    IG_REQUIRE(served.open(running.coordinator.port()));
    IG_REQUIRE(served.ask(FrameType::Heartbeat, {}).has_value());

    // A peer that has not said anything yet.
    Peer silent;
    IG_REQUIRE(silent.open(running.coordinator.port()));
    IG_CHECK(Peer::error_code(silent.channel.receive()) == ErrorCode::CapacityExceeded);

    GovernorWorker worker(worker_for(running.coordinator.port(), "one-too-many", 1));
    const Status refused = worker.connect_and_handshake();
    IG_CHECK(!refused);
    IG_CHECK(refused.error().code == ErrorCode::CapacityExceeded);
    IG_CHECK(!worker.handshaken());
    served.channel.close();
    running.shutdown();
}

IG_TEST(contract_network, undefined_values_in_answers_are_refused) {
    auto ack = encode_decision_ack(MessageDecisionAck{});
    ack[0] = std::byte{2};
    IG_CHECK(!decode_decision_ack(ack));
    auto response = encode_control_response(ControlResponse{});
    response[0] = std::byte{2};
    IG_CHECK(!decode_control_response(response));
    MessageError unknown{};
    unknown.code = static_cast<ErrorCode>(9999);
    IG_CHECK(!decode_error(encode_error(unknown)));
}

IG_TEST(contract_network, an_answer_to_another_request_ends_the_connection) {
    IG_REQUIRE(static_cast<bool>(net::initialize()));
    for (const bool foreign_grant : {false, true}) {
        net::Listener listener;
        IG_REQUIRE(static_cast<bool>(listener.bind_loopback(0)));
        std::thread server([&listener, foreign_grant]() {
            auto connection = listener.accept();
            if (!connection) return;
            FramedChannel channel(std::move(connection.value()));
            Frame answer{};
            static_cast<void>(channel.receive());
            answer.type = FrameType::HelloAck;
            answer.payload = encode_hello_ack(MessageHelloAck{1, EpochId{1}, BootIncarnation{1}});
            static_cast<void>(channel.send(answer));
            static_cast<void>(channel.receive());
            MessageLeaseGrant grant{};
            grant.lease = LeaseId{1};
            grant.epoch = EpochId{1};
            grant.worker = WorkerId{77};
            answer.type = foreign_grant ? FrameType::LeaseGrant : FrameType::HeartbeatAck;
            answer.payload = foreign_grant ? encode_lease_grant(grant) : encode_epoch_advance(MessageEpochAdvance{});
            static_cast<void>(channel.send(answer));
            static_cast<void>(channel.receive());
        });
        GovernorWorker worker(worker_for(listener.bound_port(), "answered-wrongly", 1));
        const bool greeted = static_cast<bool>(worker.connect_and_handshake());
        const bool leased = worker.acquire_lease().has_value();
        const bool still_open = worker.handshaken();
        worker.close();
        server.join();
        IG_CHECK(greeted);
        IG_CHECK(!leased);
        IG_CHECK(!still_open);
    }
}

IG_TEST(contract_network, a_coordinator_outside_loopback_is_refused) {
    CoordinatorConfig config{};
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    WorkerConfig worker_config = worker_for(running.coordinator.port(), "elsewhere", 1);
    worker_config.coordinator_host = "192.0.2.1";
    GovernorWorker worker(worker_config);
    IG_CHECK(!worker.connect_and_handshake());
    worker.close();
    running.shutdown();
}

// --- Control plane, stopping, statistics -----------------------------------

IG_TEST(contract_network, only_the_token_stops_the_coordinator) {
    CoordinatorConfig config{};
    config.control_token = "secret";
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    Peer peer;
    IG_REQUIRE(peer.open(running.coordinator.port()));
    IG_CHECK(peer.refusal(FrameType::Shutdown, {}) != ErrorCode::None);
    IG_CHECK(peer.ask(FrameType::Heartbeat, {}).has_value());
    peer.channel.close();
    running.shutdown();
}

IG_TEST(contract_network, a_coordinator_without_a_token_is_not_stopped_by_an_empty_one) {
    CoordinatorConfig config{};
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    // The request and what follows it travel on connections of their own. The
    // wait for the end of the first one shows whatever it caused.
    Peer control;
    IG_REQUIRE(control.open(running.coordinator.port()));
    ControlRequest request{};
    request.opcode = ControlOpcode::Shutdown;
    const auto reply = control.ask(FrameType::ControlRequest, encode_control_request(request));
    IG_REQUIRE(reply.has_value());
    IG_REQUIRE(reply.value().type == FrameType::ControlResponse);
    const auto answer = decode_control_response(reply.value().payload);
    IG_REQUIRE(answer.has_value());
    IG_CHECK(!answer.value().ok);
    IG_CHECK(!control.channel.receive());
    control.channel.close();
    Peer after;
    const bool open = after.open(running.coordinator.port());
    IG_CHECK(open && after.ask(FrameType::Heartbeat, {}).has_value());
    after.channel.close();
    running.shutdown();
}

IG_TEST(contract_network, control_texts_are_carried_whole_or_refused) {
    CoordinatorConfig config{};
    config.control_token = std::string(kMaxIdentifierChars * 8, 'k');
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    ControlRequest request{};
    request.token = config.control_token;
    request.argument = std::string(500, 'r');
    const auto long_reason = send_control(running.coordinator.port(), request);
    IG_CHECK(long_reason.has_value() && long_reason.value().ok);
    // One character more is another token, not the same one cut short.
    request.argument.clear();
    request.token += "x";
    const auto other_token = send_control(running.coordinator.port(), request);
    IG_CHECK(!other_token || !other_token.value().ok);
    running.shutdown();
}

IG_TEST(contract_network, stopping_ends_the_one_session_of_serve_one) {
    CoordinatorConfig config{};
    Coordinator coordinator(config);
    IG_REQUIRE(static_cast<bool>(coordinator.start()));
    std::thread server([&coordinator]() { static_cast<void>(coordinator.serve_one()); });
    net::Connection peer;
    const bool open = static_cast<bool>(peer.connect_loopback(coordinator.port()));
    // The largest frame except for its last byte. It is more than the sockets
    // hold, so once it is sent the session is inside its receive; the peer then
    // stays connected and silent.
    Frame frame{};
    frame.type = FrameType::Heartbeat;
    frame.payload.resize(kMaxFrameBytes);
    const auto whole = encode_frame(frame);
    const bool sent = open && whole.has_value() &&
                      static_cast<bool>(peer.send_all(
                          std::span<const std::byte>(whole.value().data(), whole.value().size() - 1)));
    coordinator.stop();
    server.join();
    IG_CHECK(sent);
}

IG_TEST(contract_network, statistics_count_every_answer_and_only_real_connections) {
    CoordinatorConfig config{};
    config.lease_duration = kLongLease;
    RunningCoordinator running(config);
    IG_REQUIRE(running.start());
    Peer peer;
    IG_REQUIRE(peer.open(running.coordinator.port()));
    MessageHello hello{};
    hello.worker = WorkerId{1};
    hello.boot = BootIncarnation{1};
    IG_REQUIRE(peer.ask(FrameType::Hello, encode_hello(hello)).has_value());
    RefusalReason reason = RefusalReason::None;
    const auto grant = peer.lease(request_for(1, 1), reason);
    IG_REQUIRE(grant.has_value());
    IG_REQUIRE(peer.renew(renewal_of(grant.value()), reason).has_value());
    IG_REQUIRE(peer.ask(FrameType::Heartbeat, {}).has_value());
    IG_REQUIRE(peer.refusal(FrameType::FenceNotice, {}) == ErrorCode::ProtocolViolation);
    running.shutdown();
    const auto statistics = running.coordinator.statistics();
    IG_CHECK_EQ(statistics.connections, 1u);
    IG_CHECK_EQ(statistics.frames_in, 5u);
    IG_CHECK_EQ(statistics.frames_out, 5u);
}

IG_TEST(contract_network, every_minted_incarnation_is_a_new_one) {
    std::unordered_set<std::uint64_t> seen;
    constexpr std::size_t kMinted = 100'000;
    for (std::size_t index = 0; index < kMinted; ++index) seen.insert(mint_boot_incarnation().value());
    IG_CHECK_EQ(seen.size(), kMinted);
}
