// Incast Governor - coordinator/worker implementation.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include "incast/coordinator.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <deque>
#include <exception>
#include <fstream>
#include <limits>
#include <memory>
#include <system_error>
#include <utility>

#if defined(_WIN32)
#include <process.h>
#else
#include <unistd.h>
#endif

#include "incast/codec.hpp"
#include "incast/durable.hpp"

namespace incast {
namespace {

inline constexpr std::uint32_t kLeaseLedgerMagic = 0x50454749u;  // 'IGEP'

// Peers that were turned away and may still have to read why.
inline constexpr std::size_t kMaxRefusedPeers = 64;

// The longest text that one field of a control request carries.
inline constexpr std::size_t kMaxControlText = kMaxIdentifierChars * 8;

[[nodiscard]] Timestamp coordinator_now() noexcept { return monotonic_now(); }

[[nodiscard]] bool same_binding(const MessageLeaseGrant& grant, const MessageLeaseRequest& request) {
    return grant.destination_generation == request.destination_generation && grant.policy == request.policy &&
           grant.policy_generation == request.policy_generation;
}

[[nodiscard]] RefusalReason denial_reason(ErrorCode code) noexcept {
    if (code == ErrorCode::StaleGeneration) return RefusalReason::StaleEvidence;
    if (code == ErrorCode::CapacityExceeded) return RefusalReason::BoundsExceeded;
    return RefusalReason::MissingEvidence;
}

}  // namespace

// ---------------------------------------------------------------------------
// Message codecs
// ---------------------------------------------------------------------------

std::vector<std::byte> encode_hello(const MessageHello& message) {
    codec::Writer writer;
    writer.u64(message.worker.value());
    writer.u64(message.boot.value());
    writer.str(message.name);
    return writer.take();
}

Outcome<MessageHello> decode_hello(std::span<const std::byte> bytes) {
    codec::Reader reader(bytes);
    MessageHello message{};
    auto worker = reader.u64();
    if (!worker) return worker.error();
    message.worker = WorkerId{worker.value()};
    auto boot = reader.u64();
    if (!boot) return boot.error();
    message.boot = BootIncarnation{boot.value()};
    auto name = reader.str();
    if (!name) return name.error();
    message.name = name.value();
    if (!reader.exhausted()) return Error{ErrorCode::MalformedInput, "trailing bytes in Hello"};
    return message;
}

std::vector<std::byte> encode_hello_ack(const MessageHelloAck& message) {
    codec::Writer writer;
    writer.u64(message.session);
    writer.u64(message.epoch.value());
    writer.u64(message.coordinator_boot.value());
    return writer.take();
}

Outcome<MessageHelloAck> decode_hello_ack(std::span<const std::byte> bytes) {
    codec::Reader reader(bytes);
    MessageHelloAck message{};
    auto session = reader.u64();
    if (!session) return session.error();
    message.session = session.value();
    auto epoch = reader.u64();
    if (!epoch) return epoch.error();
    message.epoch = EpochId{epoch.value()};
    auto boot = reader.u64();
    if (!boot) return boot.error();
    message.coordinator_boot = BootIncarnation{boot.value()};
    if (!reader.exhausted()) return Error{ErrorCode::MalformedInput, "trailing bytes in HelloAck"};
    return message;
}

std::vector<std::byte> encode_lease_request(const MessageLeaseRequest& message) {
    codec::Writer writer;
    writer.u64(message.worker.value());
    writer.u64(message.boot.value());
    writer.u64(message.destination.value());
    writer.u64(message.destination_generation.value());
    writer.u64(message.policy.value());
    writer.u64(message.policy_generation.value());
    writer.u64(message.attempt);
    return writer.take();
}

Outcome<MessageLeaseRequest> decode_lease_request(std::span<const std::byte> bytes) {
    codec::Reader reader(bytes);
    MessageLeaseRequest message{};
    std::uint64_t raw = 0;
    const auto take = [&reader, &raw]() -> Status {
        auto value = reader.u64();
        if (!value) return fail(value.error().code, value.error().detail);
        raw = value.value();
        return ok_status();
    };
    Status status = take(); if (!status) return status.error();
    message.worker = WorkerId{raw};
    status = take(); if (!status) return status.error();
    message.boot = BootIncarnation{raw};
    status = take(); if (!status) return status.error();
    message.destination = DestinationId{raw};
    status = take(); if (!status) return status.error();
    message.destination_generation = DestinationGeneration{raw};
    status = take(); if (!status) return status.error();
    message.policy = PolicyId{raw};
    status = take(); if (!status) return status.error();
    message.policy_generation = PolicyGeneration{raw};
    status = take(); if (!status) return status.error();
    message.attempt = raw;
    if (!reader.exhausted()) return Error{ErrorCode::MalformedInput, "trailing bytes in LeaseRequest"};
    return message;
}

std::vector<std::byte> encode_lease_grant(const MessageLeaseGrant& message) {
    codec::Writer writer;
    writer.u64(message.lease.value());
    writer.u64(message.destination.value());
    writer.u64(message.destination_generation.value());
    writer.u64(message.epoch.value());
    writer.u64(message.boot.value());
    writer.u64(message.worker.value());
    writer.u64(message.policy.value());
    writer.u64(message.policy_generation.value());
    writer.i64(message.granted_at.nanos());
    writer.i64(message.expires_at.nanos());
    writer.u64(message.attempt);
    return writer.take();
}

Outcome<MessageLeaseGrant> decode_lease_grant(std::span<const std::byte> bytes) {
    codec::Reader reader(bytes);
    MessageLeaseGrant message{};
    std::uint64_t raw = 0;
    const auto take = [&reader, &raw]() -> Status {
        auto value = reader.u64();
        if (!value) return fail(value.error().code, value.error().detail);
        raw = value.value();
        return ok_status();
    };
    Status status = take(); if (!status) return status.error();
    message.lease = LeaseId{raw};
    status = take(); if (!status) return status.error();
    message.destination = DestinationId{raw};
    status = take(); if (!status) return status.error();
    message.destination_generation = DestinationGeneration{raw};
    status = take(); if (!status) return status.error();
    message.epoch = EpochId{raw};
    status = take(); if (!status) return status.error();
    message.boot = BootIncarnation{raw};
    status = take(); if (!status) return status.error();
    message.worker = WorkerId{raw};
    status = take(); if (!status) return status.error();
    message.policy = PolicyId{raw};
    status = take(); if (!status) return status.error();
    message.policy_generation = PolicyGeneration{raw};
    auto granted = reader.i64();
    if (!granted) return granted.error();
    message.granted_at = Timestamp{granted.value()};
    auto expires = reader.i64();
    if (!expires) return expires.error();
    message.expires_at = Timestamp{expires.value()};
    status = take(); if (!status) return status.error();
    message.attempt = raw;
    if (!reader.exhausted()) return Error{ErrorCode::MalformedInput, "trailing bytes in LeaseGrant"};
    return message;
}

std::vector<std::byte> encode_lease_denied(const MessageLeaseDenied& message) {
    codec::Writer writer;
    writer.u8(static_cast<std::uint8_t>(message.reason));
    writer.str(message.detail);
    writer.u64(message.current_epoch.value());
    return writer.take();
}

Outcome<MessageLeaseDenied> decode_lease_denied(std::span<const std::byte> bytes) {
    codec::Reader reader(bytes);
    MessageLeaseDenied message{};
    auto reason = reader.u8();
    if (!reason) return reason.error();
    if (reason.value() > static_cast<std::uint8_t>(RefusalReason::CapacityNotRevalidated)) {
        return Error{ErrorCode::ProtocolViolation, "lease denial carries an unknown refusal reason"};
    }
    message.reason = static_cast<RefusalReason>(reason.value());
    auto detail = reader.str();
    if (!detail) return detail.error();
    message.detail = detail.value();
    auto epoch = reader.u64();
    if (!epoch) return epoch.error();
    message.current_epoch = EpochId{epoch.value()};
    if (!reader.exhausted()) return Error{ErrorCode::MalformedInput, "trailing bytes in LeaseDenied"};
    return message;
}

std::vector<std::byte> encode_lease_renew(const MessageLeaseRenew& message) {
    codec::Writer writer;
    writer.u64(message.lease.value());
    writer.u64(message.epoch.value());
    writer.u64(message.boot.value());
    writer.u64(message.worker.value());
    writer.u64(message.attempt);
    return writer.take();
}

Outcome<MessageLeaseRenew> decode_lease_renew(std::span<const std::byte> bytes) {
    codec::Reader reader(bytes);
    MessageLeaseRenew message{};
    std::uint64_t raw = 0;
    const auto take = [&reader, &raw]() -> Status {
        auto value = reader.u64();
        if (!value) return fail(value.error().code, value.error().detail);
        raw = value.value();
        return ok_status();
    };
    Status status = take(); if (!status) return status.error();
    message.lease = LeaseId{raw};
    status = take(); if (!status) return status.error();
    message.epoch = EpochId{raw};
    status = take(); if (!status) return status.error();
    message.boot = BootIncarnation{raw};
    status = take(); if (!status) return status.error();
    message.worker = WorkerId{raw};
    status = take(); if (!status) return status.error();
    message.attempt = raw;
    if (!reader.exhausted()) return Error{ErrorCode::MalformedInput, "trailing bytes in LeaseRenew"};
    return message;
}

std::vector<std::byte> encode_epoch_advance(const MessageEpochAdvance& message) {
    codec::Writer writer;
    writer.u64(message.epoch.value());
    writer.str(message.reason);
    return writer.take();
}

Outcome<MessageEpochAdvance> decode_epoch_advance(std::span<const std::byte> bytes) {
    codec::Reader reader(bytes);
    MessageEpochAdvance message{};
    auto epoch = reader.u64();
    if (!epoch) return epoch.error();
    message.epoch = EpochId{epoch.value()};
    auto reason = reader.str();
    if (!reason) return reason.error();
    message.reason = reason.value();
    if (!reader.exhausted()) return Error{ErrorCode::MalformedInput, "trailing bytes in EpochAdvance"};
    return message;
}

std::vector<std::byte> encode_decision_publish(const MessageDecisionPublish& message) {
    codec::Writer writer;
    writer.u64(message.lease.value());
    writer.u64(message.epoch.value());
    writer.u64(message.boot.value());
    writer.u64(message.worker.value());
    writer.u64(message.destination.value());
    writer.u64(message.window.value());
    writer.u64(message.window_generation.value());
    writer.u8(static_cast<std::uint8_t>(message.kind));
    writer.u8(static_cast<std::uint8_t>(message.severity));
    writer.u8(static_cast<std::uint8_t>(message.outcome));
    writer.u8(static_cast<std::uint8_t>(message.mitigation));
    writer.u64(message.intervention.value());
    writer.u32(message.reduction_bp.value());
    writer.u64(message.state_generation.value());
    writer.i64(message.decided_at.nanos());
    writer.u64(message.sequence);
    return writer.take();
}

Outcome<MessageDecisionPublish> decode_decision_publish(std::span<const std::byte> bytes) {
    codec::Reader reader(bytes);
    MessageDecisionPublish message{};
    std::uint64_t raw = 0;
    const auto take = [&reader, &raw]() -> Status {
        auto value = reader.u64();
        if (!value) return fail(value.error().code, value.error().detail);
        raw = value.value();
        return ok_status();
    };
    Status status = take(); if (!status) return status.error();
    message.lease = LeaseId{raw};
    status = take(); if (!status) return status.error();
    message.epoch = EpochId{raw};
    status = take(); if (!status) return status.error();
    message.boot = BootIncarnation{raw};
    status = take(); if (!status) return status.error();
    message.worker = WorkerId{raw};
    status = take(); if (!status) return status.error();
    message.destination = DestinationId{raw};
    status = take(); if (!status) return status.error();
    message.window = WindowId{raw};
    status = take(); if (!status) return status.error();
    message.window_generation = WindowGeneration{raw};

    auto kind = reader.u8();
    if (!kind) return kind.error();
    if (kind.value() > static_cast<std::uint8_t>(IncidentKind::Recovery)) {
        return Error{ErrorCode::ProtocolViolation, "publish carries an unknown incident kind"};
    }
    message.kind = static_cast<IncidentKind>(kind.value());
    auto severity = reader.u8();
    if (!severity) return severity.error();
    if (severity.value() > static_cast<std::uint8_t>(Severity::Critical)) {
        return Error{ErrorCode::ProtocolViolation, "publish carries an unknown severity"};
    }
    message.severity = static_cast<Severity>(severity.value());
    auto outcome = reader.u8();
    if (!outcome) return outcome.error();
    if (outcome.value() > static_cast<std::uint8_t>(DecisionOutcome::InterventionFenced)) {
        return Error{ErrorCode::ProtocolViolation, "publish carries an unknown decision outcome"};
    }
    message.outcome = static_cast<DecisionOutcome>(outcome.value());
    auto mitigation = reader.u8();
    if (!mitigation) return mitigation.error();
    if (mitigation.value() > static_cast<std::uint8_t>(MitigationKind::CongestionEscalation)) {
        return Error{ErrorCode::ProtocolViolation, "publish carries an unknown mitigation kind"};
    }
    message.mitigation = static_cast<MitigationKind>(mitigation.value());

    status = take(); if (!status) return status.error();
    message.intervention = InterventionId{raw};
    auto reduction = reader.u32();
    if (!reduction) return reduction.error();
    message.reduction_bp = BasisPoints{reduction.value()};
    status = take(); if (!status) return status.error();
    message.state_generation = StateGeneration{raw};
    auto decided = reader.i64();
    if (!decided) return decided.error();
    message.decided_at = Timestamp{decided.value()};
    status = take(); if (!status) return status.error();
    message.sequence = raw;
    if (!reader.exhausted()) return Error{ErrorCode::MalformedInput, "trailing bytes in DecisionPublish"};
    return message;
}

std::vector<std::byte> encode_decision_ack(const MessageDecisionAck& message) {
    codec::Writer writer;
    writer.u8(message.accepted ? 1u : 0u);
    writer.u8(static_cast<std::uint8_t>(message.reason));
    writer.str(message.detail);
    writer.u64(message.current_epoch.value());
    return writer.take();
}

Outcome<MessageDecisionAck> decode_decision_ack(std::span<const std::byte> bytes) {
    codec::Reader reader(bytes);
    MessageDecisionAck message{};
    auto accepted = reader.u8();
    if (!accepted) return accepted.error();
    if (accepted.value() > 1) {
        return Error{ErrorCode::ProtocolViolation, "ack carries an undefined acceptance value"};
    }
    message.accepted = accepted.value() != 0;
    auto reason = reader.u8();
    if (!reason) return reason.error();
    if (reason.value() > static_cast<std::uint8_t>(RefusalReason::CapacityNotRevalidated)) {
        return Error{ErrorCode::ProtocolViolation, "ack carries an unknown refusal reason"};
    }
    message.reason = static_cast<RefusalReason>(reason.value());
    auto detail = reader.str();
    if (!detail) return detail.error();
    message.detail = detail.value();
    auto epoch = reader.u64();
    if (!epoch) return epoch.error();
    message.current_epoch = EpochId{epoch.value()};
    if (!reader.exhausted()) return Error{ErrorCode::MalformedInput, "trailing bytes in DecisionAck"};
    return message;
}

std::vector<std::byte> encode_error(const MessageError& message) {
    codec::Writer writer;
    writer.u16(static_cast<std::uint16_t>(message.code));
    writer.str(message.detail);
    return writer.take();
}

Outcome<MessageError> decode_error(std::span<const std::byte> bytes) {
    codec::Reader reader(bytes);
    MessageError message{};
    auto code = reader.u16();
    if (!code) return code.error();
    if (code.value() > static_cast<std::uint16_t>(ErrorCode::Cancelled)) {
        return Error{ErrorCode::ProtocolViolation, "error message carries an unknown code"};
    }
    message.code = static_cast<ErrorCode>(code.value());
    auto detail = reader.str();
    if (!detail) return detail.error();
    message.detail = detail.value();
    if (!reader.exhausted()) return Error{ErrorCode::MalformedInput, "trailing bytes in Error"};
    return message;
}

std::vector<std::byte> encode_control_request(const ControlRequest& message) {
    codec::Writer writer;
    writer.u32(static_cast<std::uint32_t>(message.opcode));
    writer.str(message.token);
    writer.str(message.argument);
    return writer.take();
}

Outcome<ControlRequest> decode_control_request(std::span<const std::byte> bytes) {
    codec::Reader reader(bytes);
    ControlRequest message{};
    auto opcode = reader.u32();
    if (!opcode) return opcode.error();
    if (opcode.value() == 0 ||
        opcode.value() > static_cast<std::uint32_t>(ControlOpcode::RevokeAll)) {
        return Error{ErrorCode::ProtocolViolation, "control opcode is outside the known set"};
    }
    message.opcode = static_cast<ControlOpcode>(opcode.value());
    auto token = reader.str();
    if (!token) return token.error();
    message.token = token.value();
    auto argument = reader.str();
    if (!argument) return argument.error();
    message.argument = argument.value();
    if (!reader.exhausted()) return Error{ErrorCode::MalformedInput, "trailing bytes in ControlRequest"};
    return message;
}

std::vector<std::byte> encode_control_response(const ControlResponse& message) {
    codec::Writer writer;
    writer.u8(message.ok ? 1u : 0u);
    writer.str(message.detail);
    writer.u64(message.epoch.value());
    writer.u64(message.lease_count);
    writer.u64(message.decisions_accepted);
    writer.u64(message.decisions_rejected);
    return writer.take();
}

Outcome<ControlResponse> decode_control_response(std::span<const std::byte> bytes) {
    codec::Reader reader(bytes);
    ControlResponse message{};
    auto ok = reader.u8();
    if (!ok) return ok.error();
    if (ok.value() > 1) {
        return Error{ErrorCode::ProtocolViolation, "control response carries an undefined result value"};
    }
    message.ok = ok.value() != 0;
    auto detail = reader.str();
    if (!detail) return detail.error();
    message.detail = detail.value();
    auto epoch = reader.u64();
    if (!epoch) return epoch.error();
    message.epoch = EpochId{epoch.value()};
    auto leases = reader.u64();
    if (!leases) return leases.error();
    message.lease_count = leases.value();
    auto accepted = reader.u64();
    if (!accepted) return accepted.error();
    message.decisions_accepted = accepted.value();
    auto rejected = reader.u64();
    if (!rejected) return rejected.error();
    message.decisions_rejected = rejected.value();
    if (!reader.exhausted()) return Error{ErrorCode::MalformedInput, "trailing bytes in ControlResponse"};
    return message;
}

// ---------------------------------------------------------------------------
// Epoch ledger
// ---------------------------------------------------------------------------

Status EpochLedger::open(const std::filesystem::path& directory) {
    if (directory.empty()) return fail(ErrorCode::InvalidArgument, "epoch ledger directory is empty");
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    if (error) return fail(ErrorCode::IoFailure, "unable to create the epoch ledger directory");
    path_ = directory / "coordinator.epoch";
    return ok_status();
}

Outcome<EpochId> EpochLedger::load() {
    if (path_.empty()) return Error{ErrorCode::InvalidArgument, "epoch ledger is not open"};
    std::ifstream stream(path_, std::ios::binary);
    if (!stream) {
        // Only a name that the directory does not hold is a missing ledger. One
        // that is there and cannot be read must not start the epochs over.
        std::error_code error;
        for (auto entry = std::filesystem::directory_iterator(path_.parent_path(), error);
             !error && entry != std::filesystem::directory_iterator(); entry.increment(error)) {
            if (entry->path().filename() == path_.filename()) {
                return Error{ErrorCode::IoFailure, "unable to read the epoch ledger"};
            }
        }
        if (error) return Error{ErrorCode::IoFailure, "unable to examine the epoch ledger directory"};
        return EpochId{0};
    }
    std::array<std::byte, 18> buffer{};
    stream.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
    if (stream.gcount() != static_cast<std::streamsize>(buffer.size())) {
        return Error{ErrorCode::TruncatedInput, "epoch ledger is truncated"};
    }
    if (stream.peek() != std::ifstream::traits_type::eof()) {
        return Error{ErrorCode::CorruptState, "epoch ledger is longer than its record"};
    }
    codec::Reader reader(std::span<const std::byte>(buffer.data(), buffer.size()));
    auto magic = reader.u32();
    if (!magic || magic.value() != kLeaseLedgerMagic) {
        return Error{ErrorCode::CorruptState, "epoch ledger magic mismatch"};
    }
    auto version = reader.u16();
    if (!version || version.value() != kSnapshotFormatVersion) {
        return Error{ErrorCode::UnsupportedVersion, "unsupported epoch ledger version"};
    }
    auto epoch = reader.u64();
    if (!epoch) return epoch.error();
    auto checksum = reader.u32();
    if (!checksum) return checksum.error();
    const std::array<std::byte, 14> protected_bytes{buffer[0],  buffer[1],  buffer[2],  buffer[3],
                                                    buffer[4],  buffer[5],  buffer[6],  buffer[7],
                                                    buffer[8],  buffer[9],  buffer[10], buffer[11],
                                                    buffer[12], buffer[13]};
    if (crc32c(protected_bytes.data(), protected_bytes.size()) != checksum.value()) {
        return Error{ErrorCode::ChecksumMismatch, "epoch ledger failed its integrity check"};
    }
    if (epoch.value() == 0) {
        return Error{ErrorCode::CorruptState, "epoch ledger holds no epoch"};
    }
    return EpochId{epoch.value()};
}

Status EpochLedger::store(EpochId epoch) {
    if (path_.empty()) return fail(ErrorCode::InvalidArgument, "epoch ledger is not open");
    if (!epoch.valid()) return fail(ErrorCode::InvalidArgument, "refusing to persist an absent epoch");
    // The ledger only moves forward: what it holds may have been issued.
    const auto held = load();
    if (!held) return fail(held.error().code, held.error().detail);
    if (held.value() >= epoch) {
        return fail(ErrorCode::StaleGeneration, "the epoch ledger already holds this epoch or a newer one");
    }
    codec::Writer writer;
    writer.u32(kLeaseLedgerMagic);
    writer.u16(kSnapshotFormatVersion);
    writer.u64(epoch.value());
    const auto body = writer.buffer();
    codec::Writer container;
    container.raw(body.data(), body.size());
    container.u32(crc32c(body.data(), body.size()));
    return write_file_atomic(path_, container.buffer(), true);
}

// ---------------------------------------------------------------------------
// Coordinator
// ---------------------------------------------------------------------------

Coordinator::Coordinator(CoordinatorConfig config) : config_(std::move(config)) {
    epoch_ = config_.initial_epoch.valid() ? config_.initial_epoch : EpochId{1};
}

Coordinator::~Coordinator() { stop(); }

Status Coordinator::start() {
    if (stopping_.load()) return fail(ErrorCode::Closed, "the coordinator has been stopped");
    if (running_.load()) return fail(ErrorCode::IllegalTransition, "the coordinator is already started");
    if (!config_.lease_duration.positive()) {
        return fail(ErrorCode::InvalidArgument, "the lease duration must be positive");
    }
    if (config_.control_token.size() > kMaxControlText) {
        return fail(ErrorCode::InvalidArgument, "the control token is longer than a control request can carry");
    }
    const Status networking = net::initialize();
    if (!networking) return networking;
    const Status bound = listener_.bind_loopback(config_.port);
    if (!bound) return bound;
    port_ = listener_.bound_port();
    boot_ = mint_boot_incarnation();

    const Status opened = open_ledger();
    if (!opened) {
        // Nobody will serve this port.
        listener_.close();
        port_ = 0;
        return opened;
    }
    running_ = true;
    return ok_status();
}

Status Coordinator::open_ledger() {
    if (config_.directory.empty()) return ok_status();
    ledger_ = EpochLedger{};
    const Status opened = ledger_.open(config_.directory);
    if (!opened) return opened;
    // A corrupt or unreadable ledger must not silently restart the epoch
    // sequence; only a missing one is loaded as "none".
    const auto persisted = ledger_.load();
    if (!persisted) return fail(persisted.error().code, persisted.error().detail);

    const std::lock_guard<std::mutex> guard(mutex_);
    EpochId first = epoch_;
    if (persisted.value().valid() && persisted.value() >= first) {
        if (persisted.value().value() == std::numeric_limits<std::uint64_t>::max()) {
            return fail(ErrorCode::Overflow, "the epoch sequence is exhausted");
        }
        first = persisted.value().next();
    }
    const Status stored = ledger_.store(first);
    if (!stored) return stored;
    epoch_ = first;
    ledger_open_ = true;
    return ok_status();
}

void Coordinator::stop() {
    if (stopping_.exchange(true)) return;
    // Wake the accept loop with a throwaway connection. The listener itself is
    // closed by run() after the loop exits, so no thread ever closes a handle
    // that another thread is blocked on.
    if (running_.load()) {
        net::Connection wake;
        static_cast<void>(wake.connect_loopback(port_));
        wake.close();
    }
    // Unblock any session waiting on a frame. shutdown() is the only socket
    // operation that is safe against a concurrent recv on the same handle.
    std::vector<std::shared_ptr<FramedChannel>> snapshot;
    {
        const std::lock_guard<std::mutex> guard(sessions_mutex_);
        snapshot = sessions_;
    }
    for (auto& session : snapshot) {
        if (session) session->shutdown();
    }
}

void Coordinator::reap_finished_sessions() {
    std::vector<std::thread::id> finished;
    {
        const std::lock_guard<std::mutex> guard(sessions_mutex_);
        finished.swap(finished_);
    }
    if (finished.empty()) return;
    for (auto iterator = workers_.begin(); iterator != workers_.end();) {
        if (std::find(finished.begin(), finished.end(), iterator->get_id()) != finished.end()) {
            // The thread has left its session and released sessions_mutex_; the
            // join only waits for it to return.
            iterator->join();
            iterator = workers_.erase(iterator);
        } else {
            ++iterator;
        }
    }
}

void Coordinator::end_session(const std::shared_ptr<FramedChannel>& channel) {
    const std::lock_guard<std::mutex> guard(sessions_mutex_);
    sessions_.erase(std::remove(sessions_.begin(), sessions_.end(), channel), sessions_.end());
}

Status Coordinator::run() {
    if (serving_.exchange(true)) {
        return fail(ErrorCode::IllegalTransition, "the coordinator is already being served");
    }
    Status result = ok_status();
    const std::size_t bound = std::max<std::size_t>(config_.max_connections, 1);
    // Peers that were turned away. Their sockets stay open for a while: one that
    // is closed before the peer's greeting was read is reset, and the reset takes
    // the reason with it.
    std::deque<std::shared_ptr<FramedChannel>> refused;
    const auto turn_away = [this, &refused](std::shared_ptr<FramedChannel> channel, const char* reason) {
        static_cast<void>(refuse(*channel, Error{ErrorCode::CapacityExceeded, reason}));
        channel->finish_sending();
        refused.push_back(std::move(channel));
        if (refused.size() > kMaxRefusedPeers) refused.pop_front();
    };
    while (!stopping_.load()) {
        auto connection = listener_.accept();
        // The connection that stop() wakes this loop with is not a session.
        if (stopping_.load()) break;
        if (!connection) {
            if (connection.error().code == ErrorCode::CapacityExceeded) {
                // No handle is free for one more connection. Sessions that end
                // give theirs back; until then the loop must neither end nor spin.
                reap_finished_sessions();
                refused.clear();
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                continue;
            }
            // The sessions already being served are ended and joined below
            // either way; a failed accept only decides what run() reports.
            result = fail(connection.error().code, connection.error().detail);
            break;
        }
        reap_finished_sessions();
        auto channel = std::make_shared<FramedChannel>(std::move(connection.value()));
        bool admitted = false;
        {
            const std::lock_guard<std::mutex> guard(sessions_mutex_);
            if (sessions_.size() < bound) {
                sessions_.push_back(channel);
                admitted = true;
            }
        }
        if (!admitted) {
            // The bound on concurrent sessions is reached. The peer is turned
            // away at once instead of being given a thread of its own.
            turn_away(std::move(channel), "the coordinator serves its maximum number of connections");
            continue;
        }
        try {
            workers_.emplace_back([this, channel]() {
                try {
                    static_cast<void>(handle_connection(*channel));
                } catch (const std::exception&) {
                    // What went wrong in one session, such as memory that ran
                    // out, ends that session and not the coordinator.
                    channel->shutdown();
                }
                const std::lock_guard<std::mutex> guard(sessions_mutex_);
                sessions_.erase(std::remove(sessions_.begin(), sessions_.end(), channel), sessions_.end());
                finished_.push_back(std::this_thread::get_id());
            });
        } catch (const std::system_error&) {
            end_session(channel);
            turn_away(std::move(channel), "the coordinator cannot serve another connection");
        }
    }
    listener_.close();
    // Join only after every lock has been released: a worker never needs
    // mutex_ or sessions_mutex_ to finish once its socket is shut down.
    std::vector<std::shared_ptr<FramedChannel>> snapshot;
    {
        const std::lock_guard<std::mutex> guard(sessions_mutex_);
        snapshot = sessions_;
    }
    for (auto& session : snapshot) {
        if (session) session->shutdown();
    }
    for (auto& worker : workers_) {
        if (worker.joinable()) worker.join();
    }
    workers_.clear();
    {
        const std::lock_guard<std::mutex> guard(sessions_mutex_);
        sessions_.clear();
        finished_.clear();
    }
    running_ = false;
    serving_ = false;
    return result;
}

Status Coordinator::serve_one() {
    auto connection = listener_.accept();
    if (!connection) return fail(connection.error().code, connection.error().detail);
    const auto channel = std::make_shared<FramedChannel>(std::move(connection.value()));
    {
        // Registered like every other session, so that stop() ends it.
        const std::lock_guard<std::mutex> guard(sessions_mutex_);
        sessions_.push_back(channel);
    }
    const Status served = handle_connection(*channel);
    end_session(channel);
    return served;
}

EpochId Coordinator::epoch() const {
    const std::lock_guard<std::mutex> guard(mutex_);
    return epoch_;
}

Status Coordinator::advance_epoch_locked() {
    // An epoch is issued only once the ledger holds it. Written the other way
    // round, a ledger that cannot be written leaves an epoch in use that a
    // restarted coordinator does not know about and hands out a second time.
    EpochId highest = epoch_;
    if (ledger_open_) {
        // The ledger may hold more than this coordinator has issued: a store
        // that failed late, or another coordinator over the same directory.
        const auto persisted = ledger_.load();
        if (!persisted) return fail(persisted.error().code, persisted.error().detail);
        highest = std::max(highest, persisted.value());
    }
    if (highest.value() == std::numeric_limits<std::uint64_t>::max()) {
        return fail(ErrorCode::Overflow, "the epoch sequence is exhausted");
    }
    const EpochId next = highest.next();
    if (ledger_open_) {
        const Status stored = ledger_.store(next);
        if (!stored) return stored;
    }
    epoch_ = next;
    statistics_.epoch_advances += 1;
    return ok_status();
}

Status Coordinator::advance_epoch(std::string reason) {
    static_cast<void>(reason);
    const std::lock_guard<std::mutex> guard(mutex_);
    return advance_epoch_locked();
}

Coordinator::Statistics Coordinator::statistics() const {
    const std::lock_guard<std::mutex> guard(mutex_);
    return statistics_;
}

bool Coordinator::live_locked(const LeaseRecord& record, Timestamp now) const {
    return !record.revoked && record.grant.epoch == epoch_ && now <= record.grant.expires_at;
}

std::size_t Coordinator::live_lease_count() const {
    const std::lock_guard<std::mutex> guard(mutex_);
    const Timestamp now = coordinator_now();
    std::size_t count = 0;
    for (const auto& [id, record] : leases_) {
        if (live_locked(record, now)) count += 1;
    }
    return count;
}

Timestamp Coordinator::lease_end(Timestamp now) const {
    const std::int64_t latest = std::numeric_limits<std::int64_t>::max();
    const std::int64_t duration = config_.lease_duration.nanos();
    return Timestamp{now.nanos() > latest - duration ? latest : now.nanos() + duration};
}

Outcome<MessageLeaseGrant> Coordinator::grant_lease(const MessageLeaseRequest& request, Timestamp now) {
    if (!request.worker.valid() || !request.boot.valid()) {
        return Error{ErrorCode::InvalidArgument, "lease request carries no worker incarnation"};
    }
    if (!request.destination.valid()) {
        return Error{ErrorCode::InvalidArgument, "lease request carries no destination"};
    }

    const std::lock_guard<std::mutex> guard(mutex_);
    const auto holds = [&request](const LeaseRecord& record) {
        return record.grant.boot == request.boot && record.grant.worker == request.worker;
    };
    LeaseRecord* held = nullptr;
    bool contested = false;
    for (auto& [id, record] : leases_) {
        if (record.grant.destination != request.destination) continue;
        if (record.revoked) continue;
        if (request.destination_generation.valid() && record.grant.destination_generation.valid() &&
            request.destination_generation < record.grant.destination_generation) {
            return Error{ErrorCode::StaleGeneration, "lease request presents a regressed destination generation"};
        }
        if (holds(record)) {
            held = &record;
        } else {
            contested = true;
        }
    }
    // A lease is bound to its generations. The same holder asking for others
    // gets a new lease, and the one it held ends.
    LeaseRecord* rebound = nullptr;
    if (held != nullptr && !same_binding(held->grant, request)) std::swap(held, rebound);

    if (held == nullptr && leases_.size() >= kMaxLeases) {
        // Leases that carry no authority any more give their place back first.
        std::erase_if(leases_, [this, now, &request](const auto& entry) {
            return entry.second.grant.destination != request.destination && !live_locked(entry.second, now);
        });
        std::erase_if(leases_, [](const auto& entry) { return entry.second.revoked; });
        if (leases_.size() >= kMaxLeases && !contested && rebound == nullptr) {
            return Error{ErrorCode::CapacityExceeded, "the lease table is full"};
        }
    }

    if (contested) {
        // A different live incarnation claims the same destination: the
        // previous holder is fenced by an epoch advance. The epoch moves first.
        // If it cannot, nothing is revoked and the claim is refused: a holder is
        // only superseded into an epoch that exists.
        const Status advanced = advance_epoch_locked();
        if (!advanced) return Error{advanced.error().code, advanced.error().detail};
        for (auto& [id, record] : leases_) {
            if (record.grant.destination != request.destination) continue;
            if (record.revoked || holds(record)) continue;
            record.revoked = true;
        }
    }
    if (rebound != nullptr) rebound->revoked = true;

    if (held != nullptr) {
        held->grant.attempt = request.attempt;
        held->grant.granted_at = now;
        held->grant.expires_at = lease_end(now);
        held->grant.epoch = epoch_;
        statistics_.leases_renewed += 1;
        return held->grant;
    }

    if (leases_.size() >= kMaxLeases) {
        // The lease that has just been superseded makes room for its successor.
        std::erase_if(leases_, [](const auto& entry) { return entry.second.revoked; });
    }
    MessageLeaseGrant grant{};
    grant.lease = LeaseId{next_lease_++};
    grant.destination = request.destination;
    grant.destination_generation = request.destination_generation;
    grant.epoch = epoch_;
    grant.boot = request.boot;
    grant.worker = request.worker;
    grant.policy = request.policy;
    grant.policy_generation = request.policy_generation;
    grant.granted_at = now;
    grant.expires_at = lease_end(now);
    grant.attempt = request.attempt;

    LeaseRecord record{};
    record.grant = grant;
    leases_.emplace(grant.lease.value(), record);
    statistics_.leases_granted += 1;
    return grant;
}

Status Coordinator::reply(FramedChannel& channel, const Frame& frame) {
    const Status sent = channel.send(frame);
    if (!sent) return sent;
    const std::lock_guard<std::mutex> guard(mutex_);
    statistics_.frames_out += 1;
    return ok_status();
}

Status Coordinator::refuse(FramedChannel& channel, const Error& error) {
    Frame frame{};
    frame.type = FrameType::Error;
    frame.payload = encode_error(MessageError{error.code, error.detail});
    return reply(channel, frame);
}

Status Coordinator::handle_control(FramedChannel& channel, const ControlRequest& request) {
    ControlResponse response{};
    // A coordinator without a token has no control plane: an empty token is not
    // its token.
    const bool authorized = !config_.control_token.empty() && request.token == config_.control_token;
    if (!authorized) {
        response.ok = false;
        response.detail.assign("control token rejected");
    } else {
        switch (request.opcode) {
            case ControlOpcode::Status: {
                const std::lock_guard<std::mutex> guard(mutex_);
                response.ok = true;
                response.detail.assign("ok");
                response.epoch = epoch_;
                response.lease_count = 0;
                const Timestamp now = coordinator_now();
                for (const auto& [id, record] : leases_) {
                    if (live_locked(record, now)) response.lease_count += 1;
                }
                response.decisions_accepted = statistics_.decisions_accepted;
                response.decisions_rejected = statistics_.decisions_rejected;
                break;
            }
            case ControlOpcode::AdvanceEpoch: {
                const Status advanced = advance_epoch(request.argument);
                response.ok = static_cast<bool>(advanced);
                response.detail = advanced ? std::string("epoch advanced") : advanced.error().detail;
                response.epoch = epoch();
                break;
            }
            case ControlOpcode::RevokeAll: {
                Status advanced = ok_status();
                {
                    const std::lock_guard<std::mutex> guard(mutex_);
                    // Leases granted from here on carry the new epoch, so it is
                    // made durable like every other advance. A coordinator that
                    // is killed after this must restart above it.
                    advanced = advance_epoch_locked();
                    if (advanced) {
                        for (auto& [id, record] : leases_) record.revoked = true;
                    }
                }
                response.ok = static_cast<bool>(advanced);
                response.detail = advanced ? std::string("all leases revoked; epoch advanced")
                                           : advanced.error().detail;
                response.epoch = epoch();
                break;
            }
            case ControlOpcode::Shutdown: {
                response.ok = true;
                response.detail.assign("shutdown accepted");
                response.epoch = epoch();
                break;
            }
        }
    }

    Frame answer{};
    answer.type = FrameType::ControlResponse;
    answer.payload = encode_control_response(response);
    const Status sent = reply(channel, answer);
    if (!sent) return sent;

    if (request.opcode == ControlOpcode::Shutdown && authorized) {
        stop();
    }
    return ok_status();
}

Status Coordinator::handle_connection(FramedChannel& channel) {
    {
        const std::lock_guard<std::mutex> guard(mutex_);
        statistics_.connections += 1;
    }
    const Status served = serve_frames(channel);
    // The last answer has to reach the peer before the socket is closed.
    if (!stopping_.load()) channel.finish();
    return served;
}

Status Coordinator::serve_frames(FramedChannel& channel) {
    bool control_session = false;
    while (!stopping_.load()) {
        auto frame = channel.receive();
        if (!frame) {
            const auto code = frame.error().code;
            if (code == ErrorCode::Closed || code == ErrorCode::IoFailure) return ok_status();
            if (code != ErrorCode::TruncatedInput) {
                const std::lock_guard<std::mutex> guard(mutex_);
                statistics_.frames_in += 1;
            }
            static_cast<void>(refuse(channel, frame.error()));
            return ok_status();
        }
        {
            const std::lock_guard<std::mutex> guard(mutex_);
            statistics_.frames_in += 1;
        }

        switch (frame.value().type) {
            case FrameType::Hello: {
                auto hello = decode_hello(frame.value().payload);
                if (!hello) {
                    static_cast<void>(refuse(channel, hello.error()));
                    return fail(hello.error().code, hello.error().detail);
                }
                MessageHelloAck ack{};
                ack.session = next_session_.fetch_add(1);
                ack.epoch = epoch();
                ack.coordinator_boot = boot_;
                Frame answer{};
                answer.type = FrameType::HelloAck;
                answer.payload = encode_hello_ack(ack);
                const Status sent = reply(channel, answer);
                if (!sent) return sent;
                break;
            }
            case FrameType::LeaseRequest: {
                auto request = decode_lease_request(frame.value().payload);
                if (!request) {
                    static_cast<void>(refuse(channel, request.error()));
                    return fail(request.error().code, request.error().detail);
                }
                auto grant = grant_lease(request.value(), coordinator_now());
                Frame answer{};
                if (grant) {
                    answer.type = FrameType::LeaseGrant;
                    answer.payload = encode_lease_grant(grant.value());
                } else {
                    MessageLeaseDenied denied{};
                    denied.reason = denial_reason(grant.error().code);
                    denied.detail = grant.error().detail;
                    denied.current_epoch = epoch();
                    answer.type = FrameType::LeaseDenied;
                    answer.payload = encode_lease_denied(denied);
                    const std::lock_guard<std::mutex> guard(mutex_);
                    statistics_.leases_denied += 1;
                }
                const Status sent = reply(channel, answer);
                if (!sent) return sent;
                break;
            }
            case FrameType::LeaseRenew: {
                auto renew = decode_lease_renew(frame.value().payload);
                if (!renew) {
                    static_cast<void>(refuse(channel, renew.error()));
                    return fail(renew.error().code, renew.error().detail);
                }
                Frame answer{};
                {
                    const std::lock_guard<std::mutex> guard(mutex_);
                    const auto deny = [this, &answer](RefusalReason reason, const char* detail) {
                        MessageLeaseDenied denied{};
                        denied.reason = reason;
                        denied.detail.assign(detail);
                        denied.current_epoch = epoch_;
                        answer.type = FrameType::LeaseDenied;
                        answer.payload = encode_lease_denied(denied);
                        statistics_.leases_denied += 1;
                    };
                    const Timestamp now = coordinator_now();
                    const auto iterator = leases_.find(renew.value().lease.value());
                    if (iterator == leases_.end() || iterator->second.revoked) {
                        deny(RefusalReason::LeaseMissing, "lease is unknown or revoked");
                    } else if (iterator->second.grant.boot != renew.value().boot) {
                        deny(RefusalReason::BootMismatch, "renewal presented a previous boot incarnation");
                    } else if (iterator->second.grant.worker != renew.value().worker) {
                        deny(RefusalReason::EpochMismatch, "renewal was sent by a different worker");
                    } else if (renew.value().epoch != epoch_ || iterator->second.grant.epoch != epoch_) {
                        // The epoch the lease was granted under counts as well: a
                        // holder that has merely heard of the new epoch is fenced.
                        deny(RefusalReason::EpochMismatch, "renewal presented a superseded epoch");
                    } else if (now > iterator->second.grant.expires_at) {
                        deny(RefusalReason::LeaseExpired, "lease expired before it was renewed");
                    } else {
                        iterator->second.grant.granted_at = now;
                        iterator->second.grant.expires_at = lease_end(now);
                        statistics_.leases_renewed += 1;
                        answer.type = FrameType::LeaseGrant;
                        answer.payload = encode_lease_grant(iterator->second.grant);
                    }
                }
                const Status sent = reply(channel, answer);
                if (!sent) return sent;
                break;
            }
            case FrameType::DecisionPublish: {
                auto publish = decode_decision_publish(frame.value().payload);
                if (!publish) {
                    static_cast<void>(refuse(channel, publish.error()));
                    return fail(publish.error().code, publish.error().detail);
                }
                MessageDecisionAck ack{};
                {
                    const std::lock_guard<std::mutex> guard(mutex_);
                    ack.current_epoch = epoch_;
                    const auto iterator = leases_.find(publish.value().lease.value());
                    const Timestamp now = coordinator_now();
                    if (iterator == leases_.end()) {
                        ack.accepted = false;
                        ack.reason = RefusalReason::LeaseMissing;
                        ack.detail.assign("decision references an unknown lease");
                    } else if (iterator->second.revoked) {
                        ack.accepted = false;
                        ack.reason = RefusalReason::LeaseMissing;
                        ack.detail.assign("decision references a revoked lease");
                    } else if (iterator->second.grant.boot != publish.value().boot) {
                        // Who is publishing is settled before anything is done
                        // to the lease. A publish that only names a lease is
                        // not its holder: a worker left over from an earlier
                        // coordinator can name a lease number that has since
                        // been granted to someone else.
                        ack.accepted = false;
                        ack.reason = RefusalReason::BootMismatch;
                        ack.detail.assign("decision was produced by a previous boot incarnation");
                    } else if (iterator->second.grant.worker != publish.value().worker) {
                        ack.accepted = false;
                        ack.reason = RefusalReason::EpochMismatch;
                        ack.detail.assign("decision was produced by a different worker");
                    } else if (iterator->second.grant.epoch != epoch_) {
                        // The holder itself is behind the epoch: its lease is
                        // fenced, whichever epoch the decision names.
                        ack.accepted = false;
                        ack.reason = RefusalReason::EpochMismatch;
                        ack.detail.assign("decision was produced under a superseded epoch");
                        iterator->second.revoked = true;
                    } else if (publish.value().epoch != epoch_) {
                        // An old decision of a holder whose lease is current.
                        ack.accepted = false;
                        ack.reason = RefusalReason::EpochMismatch;
                        ack.detail.assign("decision was produced under a different epoch than its lease");
                    } else if (iterator->second.grant.destination != publish.value().destination) {
                        ack.accepted = false;
                        ack.reason = RefusalReason::DestinationMismatch;
                        ack.detail.assign("decision concerns a destination the lease does not cover");
                    } else if (now > iterator->second.grant.expires_at) {
                        ack.accepted = false;
                        ack.reason = RefusalReason::LeaseExpired;
                        ack.detail.assign("lease expired before the decision was published");
                    } else if (publish.value().sequence <= iterator->second.lease_sequence) {
                        ack.accepted = false;
                        ack.reason = RefusalReason::ReorderedEvidence;
                        ack.detail.assign("decision sequence is not newer than the last accepted one");
                    } else {
                        iterator->second.lease_sequence = publish.value().sequence;
                        iterator->second.last_decision_at = publish.value().decided_at;
                        iterator->second.last_kind = publish.value().kind;
                        ack.accepted = true;
                        ack.reason = RefusalReason::None;
                        ack.detail.assign("accepted");
                    }
                    if (ack.accepted) {
                        statistics_.decisions_accepted += 1;
                    } else {
                        statistics_.decisions_rejected += 1;
                    }
                }
                Frame answer{};
                answer.type = FrameType::DecisionAck;
                answer.payload = encode_decision_ack(ack);
                const Status sent = reply(channel, answer);
                if (!sent) return sent;
                break;
            }
            case FrameType::Heartbeat: {
                if (!frame.value().payload.empty()) {
                    const Error error{ErrorCode::MalformedInput, "trailing bytes in Heartbeat"};
                    static_cast<void>(refuse(channel, error));
                    return fail(error.code, error.detail);
                }
                MessageEpochAdvance advance{};
                advance.epoch = epoch();
                advance.reason.assign("heartbeat");
                Frame answer{};
                answer.type = FrameType::HeartbeatAck;
                answer.payload = encode_epoch_advance(advance);
                const Status sent = reply(channel, answer);
                if (!sent) return sent;
                break;
            }
            case FrameType::ControlRequest: {
                auto request = decode_control_request(frame.value().payload);
                if (!request) {
                    static_cast<void>(refuse(channel, request.error()));
                    return fail(request.error().code, request.error().detail);
                }
                control_session = true;
                const Status handled = handle_control(channel, request.value());
                if (!handled) return handled;
                break;
            }
            default: {
                // Among them Shutdown: only a control request that carries the
                // token stops the coordinator.
                const Status sent = refuse(channel, Error{ErrorCode::ProtocolViolation, "unsupported frame type"});
                if (!sent) return sent;
                break;
            }
        }
        if (control_session) return ok_status();
    }
    return ok_status();
}

// ---------------------------------------------------------------------------
// Worker
// ---------------------------------------------------------------------------

GovernorWorker::GovernorWorker(WorkerConfig config) : config_(std::move(config)) {
    if (!config_.boot.valid()) config_.boot = mint_boot_incarnation();
    if (!config_.worker.valid()) config_.worker = mint_worker_id(config_.name);
}

GovernorWorker::~GovernorWorker() { close(); }

Status GovernorWorker::connect_and_handshake() {
    // Nothing of an earlier connection is used again, whatever becomes of this
    // attempt.
    close();
    refusal_ = RefusalReason::None;
    if (config_.coordinator_host != "127.0.0.1" && config_.coordinator_host != "localhost") {
        return fail(ErrorCode::InvalidArgument, "the coordinator is reached over loopback only");
    }
    const Status networking = net::initialize();
    if (!networking) return networking;
    net::Connection connection;
    const Status connected = connection.connect_loopback(config_.coordinator_port);
    if (!connected) return connected;
    channel_ = FramedChannel(std::move(connection));

    MessageHello hello{};
    hello.worker = config_.worker;
    hello.boot = config_.boot;
    hello.name = config_.name;
    Frame request{};
    request.type = FrameType::Hello;
    request.payload = encode_hello(hello);
    auto reply = exchange(request, FrameType::HelloAck, FrameType::HelloAck);
    if (!reply) return fail(reply.error().code, reply.error().detail);
    auto ack = decode_hello_ack(reply.value().payload);
    if (!ack) {
        close();
        return fail(ack.error().code, ack.error().detail);
    }
    epoch_ = ack.value().epoch;
    handshaken_ = true;
    // A lease from before the reconnect is still held only in its own epoch.
    fenced_ = lease_.lease.valid() && lease_.epoch != epoch_;
    return ok_status();
}

Outcome<Frame> GovernorWorker::exchange(const Frame& request, FrameType answer, FrameType other) {
    refusal_ = RefusalReason::None;
    // After a failure the next frame on this connection could be the answer to
    // an earlier request, so the connection is not used again.
    const Status sent = channel_.send(request);
    if (!sent) {
        close();
        return sent.error();
    }
    auto reply = channel_.receive();
    if (!reply) {
        close();
        return reply.error();
    }
    const FrameType type = reply.value().type;
    if (type == answer || type == other) return reply;
    close();
    if (type == FrameType::Error) {
        const auto error = decode_error(reply.value().payload);
        if (!error) return error.error();
        return Error{error.value().code, error.value().detail};
    }
    return Error{ErrorCode::ProtocolViolation,
                 "unexpected reply from the coordinator: " + std::string(to_string(type))};
}

Outcome<MessageLeaseGrant> GovernorWorker::exchange_for_lease(const Frame& request) {
    auto reply = exchange(request, FrameType::LeaseGrant, FrameType::LeaseDenied);
    if (!reply) return reply.error();
    if (reply.value().type == FrameType::LeaseDenied) {
        auto denied = decode_lease_denied(reply.value().payload);
        if (!denied) {
            close();
            return denied.error();
        }
        fenced_ = true;
        refusal_ = denied.value().reason;
        epoch_ = denied.value().current_epoch;
        return Error{ErrorCode::FencedEpoch, denied.value().detail};
    }
    auto grant = decode_lease_grant(reply.value().payload);
    if (!grant) {
        close();
        return grant.error();
    }
    const MessageLeaseGrant& granted = grant.value();
    if (!granted.lease.valid() || granted.worker != config_.worker || granted.boot != config_.boot ||
        granted.destination != config_.destination ||
        granted.destination_generation != config_.destination_generation) {
        close();
        return Error{ErrorCode::ProtocolViolation, "the granted lease is not the one that was requested"};
    }
    return grant;
}

Outcome<MessageLeaseGrant> GovernorWorker::acquire_lease() {
    if (!handshaken_) return Error{ErrorCode::NotAuthorized, "worker has not completed the handshake"};
    MessageLeaseRequest request{};
    request.worker = config_.worker;
    request.boot = config_.boot;
    request.destination = config_.destination;
    request.destination_generation = config_.destination_generation;
    request.policy = config_.policy;
    request.policy_generation = config_.policy_generation;
    request.attempt = 1;

    Frame frame{};
    frame.type = FrameType::LeaseRequest;
    frame.payload = encode_lease_request(request);
    auto grant = exchange_for_lease(frame);
    if (!grant) return grant;
    lease_ = grant.value();
    epoch_ = grant.value().epoch;
    fenced_ = false;
    return grant;
}

Outcome<MessageLeaseGrant> GovernorWorker::renew_lease() {
    if (!handshaken_) return Error{ErrorCode::NotAuthorized, "worker has not completed the handshake"};
    if (!lease_.lease.valid()) return Error{ErrorCode::NotAuthorized, "worker holds no lease"};
    MessageLeaseRenew renew{};
    renew.lease = lease_.lease;
    // The epoch the lease was granted under, not the newest one heard of.
    renew.epoch = lease_.epoch;
    renew.boot = config_.boot;
    renew.worker = config_.worker;
    renew.attempt = lease_.attempt;

    Frame frame{};
    frame.type = FrameType::LeaseRenew;
    frame.payload = encode_lease_renew(renew);
    auto grant = exchange_for_lease(frame);
    if (!grant) return grant;
    if (grant.value().lease != lease_.lease || grant.value().epoch != lease_.epoch) {
        close();
        return Error{ErrorCode::ProtocolViolation, "the renewed lease is not the one that is held"};
    }
    lease_ = grant.value();
    epoch_ = grant.value().epoch;
    fenced_ = false;
    return grant;
}

Outcome<MessageDecisionAck> GovernorWorker::publish(const Decision& decision) {
    if (!handshaken_) return Error{ErrorCode::NotAuthorized, "worker has not completed the handshake"};
    MessageDecisionPublish publish{};
    // The binding the decision was made under. A decision from before the lease
    // was lost must not pass as one made under the lease that is held now.
    publish.lease = decision.lease;
    publish.epoch = decision.epoch;
    publish.boot = decision.boot;
    publish.worker = decision.worker;
    publish.destination = config_.destination;
    publish.window = decision.window;
    publish.window_generation = decision.window_generation;
    publish.kind = decision.kind;
    publish.severity = decision.severity;
    publish.outcome = decision.outcome;
    publish.mitigation = decision.intent.kind;
    publish.intervention = decision.intent.intervention;
    publish.reduction_bp = decision.intent.reduction_bp;
    publish.state_generation = decision.state_generation;
    publish.decided_at = decision.decided_at;
    publish.sequence = ++sequence_;

    Frame frame{};
    frame.type = FrameType::DecisionPublish;
    frame.payload = encode_decision_publish(publish);
    auto reply = exchange(frame, FrameType::DecisionAck, FrameType::EpochAdvance);
    if (!reply) return reply.error();
    if (reply.value().type == FrameType::EpochAdvance) {
        auto advance = decode_epoch_advance(reply.value().payload);
        if (!advance) {
            close();
            return advance.error();
        }
        epoch_ = advance.value().epoch;
        fenced_ = true;
        refusal_ = RefusalReason::EpochMismatch;
        MessageDecisionAck ack{};
        ack.accepted = false;
        ack.reason = RefusalReason::EpochMismatch;
        ack.detail = advance.value().reason;
        ack.current_epoch = epoch_;
        return ack;
    }
    auto ack = decode_decision_ack(reply.value().payload);
    if (!ack) {
        close();
        return ack.error();
    }
    refusal_ = ack.value().accepted ? RefusalReason::None : ack.value().reason;
    if (!ack.value().accepted) {
        // The lease is gone when the coordinator has moved on or no longer knows
        // it. A refusal of a decision that belongs to another lease says nothing
        // about the one that is held.
        const RefusalReason reason = ack.value().reason;
        const bool held_lease = publish.lease == lease_.lease && publish.epoch == lease_.epoch;
        if (ack.value().current_epoch != lease_.epoch ||
            (held_lease && (reason == RefusalReason::EpochMismatch || reason == RefusalReason::BootMismatch ||
                            reason == RefusalReason::LeaseMissing))) {
            fenced_ = true;
            epoch_ = ack.value().current_epoch;
        }
    }
    return ack;
}

Status GovernorWorker::send_heartbeat() {
    if (!handshaken_) return fail(ErrorCode::NotAuthorized, "worker has not completed the handshake");
    Frame frame{};
    frame.type = FrameType::Heartbeat;
    auto reply = exchange(frame, FrameType::HeartbeatAck, FrameType::HeartbeatAck);
    if (!reply) return fail(reply.error().code, reply.error().detail);
    auto advance = decode_epoch_advance(reply.value().payload);
    if (!advance) {
        close();
        return fail(advance.error().code, advance.error().detail);
    }
    if (advance.value().epoch != epoch_) {
        epoch_ = advance.value().epoch;
        fenced_ = true;
    }
    return ok_status();
}

void GovernorWorker::close() {
    channel_.close();
    handshaken_ = false;
}

Outcome<ControlResponse> send_control(std::uint16_t port, const ControlRequest& request) {
    if (request.token.size() > kMaxControlText || request.argument.size() > kMaxControlText) {
        // A text that is cut on the way is a different token or argument.
        return Error{ErrorCode::OversizedInput, "control token or argument exceeds the supported length"};
    }
    const Status networking = net::initialize();
    if (!networking) return Error{networking.error().code, networking.error().detail};
    net::Connection connection;
    const Status connected = connection.connect_loopback(port);
    if (!connected) return Error{connected.error().code, connected.error().detail};
    FramedChannel channel(std::move(connection));
    Frame frame{};
    frame.type = FrameType::ControlRequest;
    frame.payload = encode_control_request(request);
    const Status sent = channel.send(frame);
    if (!sent) return Error{sent.error().code, sent.error().detail};
    auto reply = channel.receive();
    if (!reply) return reply.error();
    if (reply.value().type == FrameType::Error) {
        const auto error = decode_error(reply.value().payload);
        if (!error) return error.error();
        return Error{error.value().code, error.value().detail};
    }
    if (reply.value().type != FrameType::ControlResponse) {
        return Error{ErrorCode::ProtocolViolation, "unexpected reply to a control request"};
    }
    return decode_control_response(reply.value().payload);
}

BootIncarnation mint_boot_incarnation() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    const auto nanos = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
    const auto ticks = static_cast<std::uint64_t>(std::chrono::high_resolution_clock::now().time_since_epoch().count());
    // The clock alone repeats: two processes, or two calls, can read the same
    // tick, and incarnations that are equal cannot fence each other.
    static std::atomic<std::uint64_t> minted{0};
#if defined(_WIN32)
    const auto process = static_cast<std::uint64_t>(::_getpid());
#else
    const auto process = static_cast<std::uint64_t>(::getpid());
#endif
    DeterministicRng identity((process << 32) ^ minted.fetch_add(1));
    DeterministicRng rng(nanos ^ (ticks * 0x9E3779B97F4A7C15ULL) ^ identity.next());
    std::uint64_t value = rng.next();
    if (value == 0) value = 1;
    return BootIncarnation{value};
}

WorkerId mint_worker_id(std::string_view name) {
    std::size_t seed = 0xCBF29CE484222325ULL;
    for (const char character : name) {
        seed ^= static_cast<std::size_t>(static_cast<unsigned char>(character));
        seed *= 0x100000001B3ULL;
    }
    std::uint64_t value = static_cast<std::uint64_t>(seed);
    if (value == 0) value = 1;
    return WorkerId{value};
}

}  // namespace incast
