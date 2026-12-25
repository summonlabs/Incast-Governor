// Incast Governor worker process.
//
// Connects to a coordinator, acquires a destination lease, evaluates synthetic
// evidence windows through the governor and publishes every decision back to
// the coordinator. Rejections are reported, never hidden.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

#include "command_line.hpp"
#include "incast/coordinator.hpp"
#include "incast/durable.hpp"
#include "incast/governor.hpp"
#include "incast/synthetic.hpp"

namespace {

using namespace incast;

struct WorkerOptions {
    WorkerConfig worker{};
    synthetic::FanInSpec spec{};
    std::uint32_t cycles = 3;
    std::int64_t sleep_ms = 0;
    bool recovery = false;
    bool durable = false;
    DurableConfig durable_config{};
};

synthetic::FanInSpec build_spec(const tools::Arguments& arguments) {
    // The scenario supplies the values, the options that are given replace them.
    const auto senders = static_cast<std::uint32_t>(arguments.u64("--senders", 128));
    synthetic::FanInSpec spec = arguments.value("--scenario") == "unsynchronized"
                                    ? synthetic::unsynchronized_many_to_one(senders)
                                    : synthetic::synchronized_burst(senders);
    spec.destination = DestinationId{arguments.u64("--destination", 1)};
    spec.destination_generation = DestinationGeneration{arguments.u64("--destination-generation", 1)};
    spec.arrival_spread = Duration{arguments.i64("--spread-ns", spec.arrival_spread.nanos())};
    spec.window_width = Duration{arguments.i64("--window-ns", spec.window_width.nanos())};
    spec.per_sender_rate = Rate{arguments.u64("--per-sender-bps", spec.per_sender_rate.bytes_per_second())};
    spec.service_rate = Rate{arguments.u64("--service-bps", spec.service_rate.bytes_per_second())};
    spec.queue_pressure_bp =
        static_cast<std::uint32_t>(arguments.u64("--queue-pressure-bp", spec.queue_pressure_bp));
    spec.drops = arguments.u64("--drops", spec.drops);
    spec.protected_senders = static_cast<std::uint32_t>(arguments.u64("--protected-senders", 0));
    spec.seed = arguments.u64("--seed", spec.seed);
    return spec;
}

// A line the caller waits for has to leave the program.
bool report_written() {
    if (tools::output_written()) return true;
    std::fprintf(stderr, "incast-governor-worker: the output could not be written\n");
    return false;
}

// The moment at which half of a lease that was just granted has passed.
Timestamp renewal_time(const MessageLeaseGrant& grant) {
    return Timestamp{monotonic_now().nanos() + (grant.expires_at.nanos() - grant.granted_at.nanos()) / 2};
}

}  // namespace

int main(int argc, char** argv) {
    const tools::Arguments arguments = tools::parse_arguments(argc, argv);
    // A window holds kMaxSendersPerWindow rows, a queue at most its capacity.
    const std::vector<tools::Option> known{
        tools::number("--port", 1, 65'535),
        tools::text("--name"),
        tools::number("--destination", 1, UINT64_MAX),
        tools::number("--destination-generation", 1, UINT64_MAX),
        tools::number("--cycles", 0, UINT32_MAX),
        tools::number("--sleep-ms", 0, tools::kMaxMilliseconds),
        tools::number("--senders", 0, kMaxSendersPerWindow),
        tools::number("--spread-ns", 0, tools::kMaxSigned),
        tools::number("--window-ns", 0, tools::kMaxSigned),
        tools::number("--per-sender-bps", 0, UINT64_MAX),
        tools::number("--service-bps", 0, UINT64_MAX),
        tools::number("--queue-pressure-bp", 0, 10'000),
        tools::number("--drops", 0, UINT64_MAX),
        tools::number("--protected-senders", 0, kMaxSendersPerWindow),
        tools::number("--seed", 0, UINT64_MAX),
        tools::text("--scenario"),
        tools::text("--state-dir"),
        tools::flag("--recovery"),
        tools::flag("--help")};
    std::vector<std::string> words;
    std::string problem = tools::check_arguments(arguments, known, 0, words);
    const std::string scenario = arguments.value("--scenario").value_or("synchronized-burst");
    if (problem.empty() && scenario != "synchronized-burst" && scenario != "unsynchronized") {
        problem = "unknown scenario " + scenario;
    }
    if (problem.empty() && !arguments.has("--port") && !arguments.has("--help")) problem = "--port is missing";
    if (!problem.empty()) {
        std::fprintf(stderr, "incast-governor-worker: %s\n", problem.c_str());
        return 1;
    }
    if (arguments.has("--help")) {
        std::puts("incast-governor-worker --port N --name NAME [--destination N] [--cycles N]");
        std::puts("                      [--sleep-ms N] [--senders N] [--spread-ns N] [--service-bps N]");
        std::puts("                      [--queue-pressure-bp N] [--drops N] [--protected-senders N]");
        std::puts("                      [--destination-generation N] [--window-ns N] [--per-sender-bps N]");
        std::puts("                      [--seed N] [--state-dir DIR]");
        std::puts("                      [--recovery] [--scenario synchronized-burst|unsynchronized]");
        return report_written() ? 0 : 1;
    }

    WorkerOptions options{};
    options.spec = build_spec(arguments);
    options.cycles = static_cast<std::uint32_t>(arguments.u64("--cycles", 3));
    options.sleep_ms = arguments.i64("--sleep-ms", 0);
    options.recovery = arguments.has("--recovery");
    options.worker.coordinator_port = static_cast<std::uint16_t>(arguments.u64("--port", 0));
    options.worker.name = arguments.value("--name").value_or("worker");
    options.worker.destination = options.spec.destination;
    options.worker.destination_generation = options.spec.destination_generation;
    options.worker.boot = mint_boot_incarnation();
    options.worker.worker = mint_worker_id(options.worker.name);
    options.worker.policy = options.spec.policy;
    options.worker.policy_generation = options.spec.policy_generation;
    if (const auto directory = arguments.value("--state-dir")) {
        options.durable = true;
        options.durable_config.directory = *directory;
        options.durable_config.fsync_on_commit = true;
    }

    // Durable state is opened and read before the coordinator hears of this
    // worker: a state directory that cannot be used must not cost the present
    // holder of the destination its lease.
    DurableStore store;
    GovernorState recovered{};
    std::uint32_t revalidating = 0;
    bool restored = false;
    if (options.durable) {
        const Status opened = store.open(options.durable_config);
        if (!opened) {
            std::fprintf(stderr, "durable store open failed: %s\n", opened.error().detail.c_str());
            return 1;
        }
        auto report = store.recover();
        if (!report) {
            std::fprintf(stderr, "durable recovery failed: %s\n", report.error().detail.c_str());
            return 1;
        }
        restored = report.value().recovered_committed_state;
        revalidating = report.value().interventions_requiring_revalidation;
        if (!restored && report.value().snapshot_corrupt) {
            // There is a state and it is lost. Starting without it would report
            // a first start and write over what is left of it.
            std::fprintf(stderr, "durable recovery failed: the snapshot cannot be read and no journal replaces it\n");
            return 1;
        }
        recovered = report.value().state;
        if (restored && recovered.destination.valid() && recovered.destination != options.spec.destination) {
            std::fprintf(stderr, "durable state belongs to a different destination\n");
            return 1;
        }
    }

    GovernorWorker worker(options.worker);
    const Status connected = worker.connect_and_handshake();
    if (!connected) {
        std::fprintf(stderr, "handshake failed: %s\n", connected.error().detail.c_str());
        return 1;
    }

    auto grant = worker.acquire_lease();
    if (!grant && worker.refusal() == RefusalReason::None) {
        // Nothing was denied: the coordinator did not answer.
        std::printf("lease=unanswered transport=error detail=%s\n", grant.error().detail.c_str());
        std::fflush(stdout);
        return 4;
    }
    if (!grant) {
        std::printf("lease=denied reason=%s detail=%s epoch=%llu\n",
                    std::string(to_string(worker.refusal())).c_str(),
                    grant.error().detail.c_str(),
                    static_cast<unsigned long long>(worker.epoch().value()));
        std::fflush(stdout);
        return 2;
    }

    options.spec.epoch = grant.value().epoch;
    options.spec.boot = grant.value().boot;
    options.spec.worker = grant.value().worker;
    options.spec.lease = grant.value().lease;
    options.spec.destination = grant.value().destination;
    options.spec.destination_generation = grant.value().destination_generation;
    options.spec.policy = grant.value().policy;
    options.spec.policy_generation = grant.value().policy_generation;

    GovernorConfig governor_config{};
    governor_config.policy = make_default_policy();
    governor_config.policy.recovery.enabled = options.recovery;
    governor_config.policy.recovery.required_clean_windows = 1;
    governor_config.destination = options.spec.destination;
    governor_config.destination_generation = options.spec.destination_generation;
    governor_config.worker = options.spec.worker;
    governor_config.lease = options.spec.lease;
    governor_config.epoch = options.spec.epoch;
    governor_config.boot = options.spec.boot;
    governor_config.lease_expiry = grant.value().expires_at;
    Governor governor(governor_config);

    // Durable state is restored before authority is bound, so a restarted
    // worker can never resume enforcement from a previous incarnation: the
    // restore clears the binding and moves live interventions to Revalidating.
    if (restored) {
        const Status applied = governor.restore_state(recovered);
        if (!applied) {
            std::fprintf(stderr, "durable restore failed: %s\n", applied.error().detail.c_str());
            return 1;
        }
        const Status rebound = governor.bind_authority(
            options.spec.epoch, options.spec.boot, options.spec.worker, options.spec.lease,
            grant.value().expires_at);
        if (!rebound) {
            std::fprintf(stderr, "authority rebind failed: %s\n", rebound.error().detail.c_str());
            return 1;
        }
    }

    std::printf("ready name=%s worker=%llu boot=%llu epoch=%llu lease=%llu restored=%s revalidating=%u\n",
                options.worker.name.c_str(),
                static_cast<unsigned long long>(worker.worker().value()),
                static_cast<unsigned long long>(worker.boot().value()),
                static_cast<unsigned long long>(worker.epoch().value()),
                static_cast<unsigned long long>(grant.value().lease.value()),
                restored ? "true" : "false", revalidating);
    if (!report_written()) return 1;

    // The lease is renewed once half of it has passed, also in the middle of a
    // long sleep. After a renewal that was refused or not answered nothing is
    // renewed any more: the next publish is refused as well and names the reason.
    bool renewable = true;
    Timestamp renew_at = renewal_time(grant.value());
    const auto keep_lease = [&]() {
        if (!renewable || monotonic_now() < renew_at) return;
        const auto renewed = worker.renew_lease();
        renewable = false;
        if (!renewed) return;
        const Status bound = governor.bind_authority(options.spec.epoch, options.spec.boot, options.spec.worker,
                                                     options.spec.lease, renewed.value().expires_at);
        if (!bound) return;
        renew_at = renewal_time(renewed.value());
        renewable = true;
    };
    const auto wait_for = [&](std::int64_t milliseconds) {
        const Timestamp wake{monotonic_now().nanos() + milliseconds * 1'000'000};
        for (;;) {
            keep_lease();
            const Timestamp now = monotonic_now();
            if (now >= wake) return;
            const Timestamp next = renewable ? std::min(renew_at, wake) : wake;
            if (next > now) std::this_thread::sleep_for(std::chrono::nanoseconds(next.nanos() - now.nanos()));
        }
    };

    int exit_code = 0;
    for (std::uint32_t cycle = 0; cycle < options.cycles; ++cycle) {
        wait_for(options.sleep_ms);
        synthetic::FanInSpec spec = options.spec;
        spec.now = monotonic_now();
        spec.window = WindowId{cycle + 1};
        spec.window_generation = WindowGeneration{cycle + 1};
        spec.event = EventId{cycle + 1};
        spec.event_generation = EventGeneration{cycle + 1};
        spec.sequence = cycle + 1;

        const Decision decision = governor.evaluate(synthetic::build(spec));
        auto ack = worker.publish(decision);
        if (!ack) {
            std::printf("cycle=%u transport=error detail=%s\n", cycle, ack.error().detail.c_str());
            std::fflush(stdout);
            return 4;
        }
        std::printf("cycle=%u kind=%s outcome=%s mitigation=%s reduction_bp=%u penalized=%zu accepted=%s "
                    "reason=%s epoch=%llu\n",
                    cycle, std::string(to_string(decision.kind)).c_str(),
                    std::string(to_string(decision.outcome)).c_str(),
                    std::string(to_string(decision.intent.kind)).c_str(),
                    decision.intent.reduction_bp.value(), decision.intent.penalized_senders.size(),
                    ack.value().accepted ? "true" : "false",
                    std::string(to_string(ack.value().reason)).c_str(),
                    static_cast<unsigned long long>(ack.value().current_epoch.value()));
        const bool reported = report_written();
        if (!ack.value().accepted) {
            if (worker.fenced()) {
                std::printf("fenced epoch=%llu\n",
                            static_cast<unsigned long long>(worker.epoch().value()));
                std::fflush(stdout);
                return 3;
            }
            exit_code = 5;
        } else if (options.durable) {
            // The decision is published before it is journalled: an enforcement
            // intent that was never delivered, or was refused, must not be
            // replayed from durable state after a restart.
            const Status committed = store.commit(governor.snapshot_state());
            if (!committed) {
                std::fprintf(stderr, "durable commit failed: %s\n", committed.error().detail.c_str());
                return 1;
            }
        }
        if (!reported) return 1;
    }
    return exit_code;
}
