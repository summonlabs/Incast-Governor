// Incast Governor - documented promises of the engine, the lifecycle and the explanation.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <future>
#include <limits>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "governor_fixture.hpp"
#include "incast/explain.hpp"
#include "incast/governor.hpp"
#include "incast/lifecycle.hpp"
#include "incast/state.hpp"
#include "incast/synthetic.hpp"
#include "test_framework.hpp"

using namespace incast;

namespace {

constexpr std::int64_t kMillisecond = 1'000'000;

// Window `index` of the same shape: every identity, generation, sequence and the
// clock advance, one millisecond per window.
synthetic::FanInSpec window_of(const synthetic::FanInSpec& base, std::uint64_t index) {
    synthetic::FanInSpec spec = base;
    spec.window = WindowId{index};
    spec.window_generation = WindowGeneration{index};
    spec.event = EventId{index};
    spec.event_generation = EventGeneration{index};
    spec.sequence = index * 10;
    spec.now = Timestamp{base.now.nanos() + static_cast<std::int64_t>(index) * kMillisecond};
    return spec;
}

EvidenceBundle bundle_of(const synthetic::FanInSpec& base, std::uint64_t index) {
    return synthetic::build(window_of(base, index));
}

GovernorConfig config_of(const synthetic::FanInSpec& spec) {
    GovernorConfig config{};
    config.policy = make_default_policy();
    config.destination = spec.destination;
    config.destination_generation = spec.destination_generation;
    config.worker = spec.worker;
    config.lease = spec.lease;
    config.epoch = spec.epoch;
    config.boot = spec.boot;
    config.lease_expiry = Timestamp{spec.now.nanos() + spec.lease_horizon.nanos()};
    return config;
}

Status bind_again(Governor& governor, const synthetic::FanInSpec& spec) {
    return governor.bind_authority(spec.epoch, spec.boot, spec.worker, spec.lease,
                                   Timestamp{spec.now.nanos() + spec.lease_horizon.nanos()});
}

bool names_sender(const MitigationIntent& intent, std::uint64_t sender) {
    return std::any_of(intent.penalized_senders.begin(), intent.penalized_senders.end(),
                       [sender](const SenderIdentity& identity) { return identity.sender == SenderId{sender}; });
}

bool contains(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

std::size_t live_count(const Governor& governor) {
    const auto interventions = governor.interventions();
    return static_cast<std::size_t>(std::count_if(interventions.begin(), interventions.end(),
                                                  [](const Intervention& item) { return item.live(); }));
}

}  // namespace

// --- hysteresis, revalidation and recovery ---------------------------------

IG_TEST(contract_governor, a_calm_window_never_issues_an_intervention) {
    const auto active = synthetic::synchronized_burst(64);
    const auto calm = synthetic::unsynchronized_many_to_one(64);
    auto governor = igfixture::make_governor(active, true);
    const Decision issued = governor.evaluate(bundle_of(active, 1));
    IG_REQUIRE(issued.outcome == DecisionOutcome::InterventionIssued);
    IG_REQUIRE(static_cast<bool>(governor.retire(issued.intervention, active.now, "operator")));

    const Decision decision = governor.evaluate(bundle_of(calm, 2));
    IG_CHECK(decision.outcome == DecisionOutcome::NoAction);
    IG_CHECK(decision.refusal == RefusalReason::NoIncident);
    IG_CHECK(!decision.authorized());
    IG_CHECK(!decision.intent.active());
    IG_CHECK_EQ(live_count(governor), 0u);
}

IG_TEST(contract_governor, a_calm_window_never_revalidates_a_recovered_intervention) {
    const auto active = synthetic::synchronized_burst(64);
    const auto calm = synthetic::unsynchronized_many_to_one(64);
    auto original = igfixture::make_governor(active);
    IG_REQUIRE(original.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);

    auto restarted = igfixture::make_governor(active);
    IG_REQUIRE(static_cast<bool>(restarted.restore_state(original.snapshot_state())));
    IG_REQUIRE(static_cast<bool>(bind_again(restarted, active)));
    const Decision decision = restarted.evaluate(bundle_of(calm, 2));
    IG_CHECK(!decision.authorized());
    IG_CHECK(!decision.intent.active());
    IG_CHECK(restarted.interventions().front().state == InterventionState::Revalidating);
    IG_CHECK(restarted.snapshot_state().requires_revalidation);

    // Fresh incident evidence does revalidate it.
    const Decision revalidated = restarted.evaluate(bundle_of(active, 3));
    IG_CHECK(revalidated.authorized());
    IG_CHECK(restarted.interventions().front().state == InterventionState::Active);
    IG_CHECK(!restarted.snapshot_state().requires_revalidation);
}

IG_TEST(contract_governor, an_intervention_awaiting_revalidation_is_ended_not_relaxed) {
    const auto active = synthetic::synchronized_burst(64);
    const auto calm = synthetic::unsynchronized_many_to_one(64);
    auto governor = igfixture::make_governor(active, true);
    IG_REQUIRE(governor.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);
    GovernorPolicy revised = governor.policy();
    revised.generation = PolicyGeneration{2};
    IG_REQUIRE(static_cast<bool>(governor.configure_policy(revised, active.now)));

    DecisionOutcome last = DecisionOutcome::Refused;
    for (std::uint64_t index = 2; index < 6 && last != DecisionOutcome::InterventionRetired; ++index) {
        const Decision decision = governor.evaluate(bundle_of(calm, index));
        IG_CHECK(!decision.authorized());
        IG_CHECK(!decision.intent.active());
        IG_CHECK(decision.outcome != DecisionOutcome::InterventionRelaxed);
        last = decision.outcome;
    }
    IG_CHECK(last == DecisionOutcome::InterventionRetired);
    IG_CHECK(governor.interventions().front().state == InterventionState::Retired);
}

IG_TEST(contract_governor, relaxation_waits_for_the_required_clean_windows) {
    const auto active = synthetic::synchronized_burst(64);
    const auto calm = synthetic::unsynchronized_many_to_one(64);
    GovernorConfig config = config_of(active);
    config.policy.recovery.enabled = true;
    config.policy.recovery.required_clean_windows = 4;
    Governor governor(config);
    const Decision issued = governor.evaluate(bundle_of(active, 1));
    IG_REQUIRE(issued.outcome == DecisionOutcome::InterventionIssued);
    static_cast<void>(governor.evaluate(bundle_of(calm, 2)));  // clean 1, held by hysteresis
    for (std::uint64_t index = 3; index <= 4; ++index) {       // clean 2 and 3
        const Decision decision = governor.evaluate(bundle_of(calm, index));
        IG_CHECK(decision.outcome == DecisionOutcome::NoAction);
        IG_CHECK(!decision.authorized());
        IG_CHECK(governor.interventions().front().state == InterventionState::Active);
        IG_CHECK_EQ(governor.interventions().front().applied_reduction_bp.value(),
                    issued.intent.reduction_bp.value());
    }
    IG_CHECK(governor.evaluate(bundle_of(calm, 5)).outcome == DecisionOutcome::InterventionRelaxed);
}

IG_TEST(contract_governor, relaxation_waits_for_the_recovery_band) {
    const auto active = synthetic::synchronized_burst(64);
    auto pressured = synthetic::unsynchronized_many_to_one(64);
    pressured.queue_pressure_bp = 6'000;  // above relax_queue_pressure_bp
    auto governor = igfixture::make_governor(active, true);
    IG_REQUIRE(governor.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);
    for (std::uint64_t index = 2; index <= 6; ++index) {
        IG_CHECK(governor.evaluate(bundle_of(pressured, index)).outcome != DecisionOutcome::InterventionRelaxed);
    }
    IG_CHECK_EQ(governor.interventions().front().relax_steps, 0u);

    // Still synchronized, at 1.1 times the service rate: below the entry
    // threshold of 1.25, above the exit threshold of 0.9.
    auto between = synthetic::synchronized_burst(44);
    between.queue_pressure_bp = 4'000;
    between.drops = 0;
    auto second = igfixture::make_governor(active, true);
    IG_REQUIRE(second.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);
    for (std::uint64_t index = 2; index <= 6; ++index) {
        IG_CHECK(second.evaluate(bundle_of(between, index)).outcome != DecisionOutcome::InterventionRelaxed);
    }
    IG_CHECK_EQ(second.interventions().front().relax_steps, 0u);
}

IG_TEST(contract_governor, relaxation_waits_for_the_recovery_dwell) {
    const auto active = synthetic::synchronized_burst(64);
    const auto calm = synthetic::unsynchronized_many_to_one(64);
    GovernorConfig config = config_of(active);
    config.policy.recovery.enabled = true;
    config.policy.recovery.required_clean_windows = 1;
    config.policy.recovery.dwell = Duration{3 * kMillisecond};
    Governor governor(config);
    IG_REQUIRE(governor.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);
    static_cast<void>(governor.evaluate(bundle_of(calm, 2)));  // the recovery starts here
    IG_CHECK(governor.evaluate(bundle_of(calm, 3)).outcome == DecisionOutcome::NoAction);
    IG_CHECK(governor.evaluate(bundle_of(calm, 4)).outcome == DecisionOutcome::NoAction);
    IG_CHECK(governor.evaluate(bundle_of(calm, 5)).outcome == DecisionOutcome::InterventionRelaxed);
}

IG_TEST(contract_governor, stale_capacity_evidence_does_not_revalidate_the_capacity) {
    const auto active = synthetic::synchronized_burst(64);
    const auto calm = synthetic::unsynchronized_many_to_one(64);
    GovernorConfig config = config_of(active);
    config.policy.recovery.enabled = true;
    config.policy.recovery.required_clean_windows = 1;
    config.policy.authority.required_classes[static_cast<std::size_t>(EvidenceClass::Destination)] = false;
    config.policy.authority.required_classes[static_cast<std::size_t>(EvidenceClass::Capacity)] = false;
    Governor governor(config);
    IG_REQUIRE(governor.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);
    for (std::uint64_t index = 2; index <= 4; ++index) {
        auto bundle = bundle_of(calm, index);
        bundle.capacity_stamp.valid_until = Timestamp{bundle.now.nanos() - 1};
        const Decision decision = governor.evaluate(bundle);
        IG_CHECK(decision.outcome != DecisionOutcome::InterventionRelaxed);
        IG_CHECK(!decision.authorized());
    }
}

IG_TEST(contract_governor, hysteresis_works_without_a_configured_history) {
    const auto active = synthetic::synchronized_burst(64);
    const auto calm = synthetic::unsynchronized_many_to_one(64);
    GovernorConfig config = config_of(active);
    config.policy.recovery.enabled = true;
    config.policy.recovery.required_clean_windows = 1;
    config.max_history = 0;
    Governor governor(config);
    const Decision issued = governor.evaluate(bundle_of(active, 1));
    IG_REQUIRE(issued.outcome == DecisionOutcome::InterventionIssued);
    const Decision held = governor.evaluate(bundle_of(calm, 2));
    IG_CHECK(held.outcome == DecisionOutcome::InterventionContinued);
    IG_CHECK_EQ(held.intent.reduction_bp.value(), issued.intent.reduction_bp.value());
}

// --- who a standing intervention may name ----------------------------------

IG_TEST(contract_governor, a_standing_intervention_drops_protected_and_collided_senders) {
    const auto active = synthetic::synchronized_burst(64);
    const auto calm = synthetic::unsynchronized_many_to_one(64);
    auto governor = igfixture::make_governor(active, true);
    const Decision issued = governor.evaluate(bundle_of(active, 1));
    IG_REQUIRE(issued.outcome == DecisionOutcome::InterventionIssued);
    IG_REQUIRE(names_sender(issued.intent, 1) && names_sender(issued.intent, 2) && names_sender(issued.intent, 3));

    // Sender 1 now carries an obligation, sender 2 appears twice.
    const auto changed = [&calm](std::uint64_t index) {
        auto bundle = bundle_of(calm, index);
        bundle.senders[0].protected_obligation = true;
        SenderObservation twin = bundle.senders[1];
        twin.identity.incarnation = BootIncarnation{twin.identity.incarnation.value() + 1};
        bundle.senders.push_back(twin);
        return bundle;
    };
    const Decision held = governor.evaluate(changed(2));
    IG_REQUIRE(held.outcome == DecisionOutcome::InterventionContinued);
    IG_CHECK(!names_sender(held.intent, 1));
    IG_CHECK(!names_sender(held.intent, 2));
    IG_CHECK(names_sender(held.intent, 3));
}

IG_TEST(contract_governor, a_relaxed_intervention_drops_protected_senders) {
    const auto active = synthetic::synchronized_burst(64);
    const auto calm = synthetic::unsynchronized_many_to_one(64);
    auto governor = igfixture::make_governor(active, true);
    IG_REQUIRE(names_sender(governor.evaluate(bundle_of(active, 1)).intent, 1));
    static_cast<void>(governor.evaluate(bundle_of(calm, 2)));
    auto bundle = bundle_of(calm, 3);
    bundle.senders[0].protected_obligation = true;
    const Decision relaxed = governor.evaluate(bundle);
    IG_REQUIRE(relaxed.outcome == DecisionOutcome::InterventionRelaxed);
    IG_CHECK(!names_sender(relaxed.intent, 1));
    IG_CHECK(names_sender(relaxed.intent, 3));
    IG_CHECK(!names_sender(governor.interventions().front().intent, 1));
}

IG_TEST(contract_governor, a_clipped_population_renews_no_sender_scope) {
    const auto active = synthetic::synchronized_burst(64);
    auto clipped = synthetic::unsynchronized_many_to_one(64);
    clipped.mark_population_saturated = true;
    auto governor = igfixture::make_governor(active, true);
    const Decision issued = governor.evaluate(bundle_of(active, 1));
    IG_REQUIRE(issued.outcome == DecisionOutcome::InterventionIssued);
    IG_REQUIRE(issued.intent.scope == MitigationScope::SenderSet);
    for (std::uint64_t index = 2; index <= 4; ++index) {
        const Decision decision = governor.evaluate(bundle_of(clipped, index));
        IG_CHECK(!decision.authorized());
        IG_CHECK(decision.intent.penalized_senders.empty());
    }
    // Its magnitude and its horizon are what they were.
    const auto standing = governor.interventions().front();
    IG_CHECK(standing.state == InterventionState::Active);
    IG_CHECK(standing.expires_at == issued.intent.expires_at);
    IG_CHECK_EQ(standing.intent.reduction_bp.value(), issued.intent.reduction_bp.value());
}

// --- fencing ---------------------------------------------------------------

IG_TEST(contract_governor, an_expired_lease_fences_the_live_intervention) {
    const auto active = synthetic::synchronized_burst(64);
    auto governor = igfixture::make_governor(active);
    IG_REQUIRE(governor.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);
    const Decision late = governor.evaluate(bundle_of(active, 10'001));  // the lease ran 10 s
    IG_CHECK(late.refusal == RefusalReason::LeaseExpired);
    IG_CHECK(!late.authorized());
    IG_CHECK(governor.interventions().front().state == InterventionState::Fenced);

    // Renewing the lease does not resume what lapsed with it.
    IG_REQUIRE(static_cast<bool>(governor.bind_authority(active.epoch, active.boot, active.worker, active.lease,
                                                         Timestamp{active.now.nanos() + 60'000 * kMillisecond})));
    const Decision renewed = governor.evaluate(bundle_of(active, 10'002));
    IG_CHECK(renewed.outcome == DecisionOutcome::InterventionIssued);
}

IG_TEST(contract_governor, an_intervention_ends_at_its_horizon_during_an_evidence_gap) {
    const auto active = synthetic::synchronized_burst(64);
    auto gap = active;
    gap.fan_in_state = EvidenceState::Unknown;
    auto governor = igfixture::make_governor(active);
    const Decision issued = governor.evaluate(bundle_of(active, 1));
    IG_REQUIRE(issued.outcome == DecisionOutcome::InterventionIssued);
    const auto horizon = static_cast<std::uint64_t>(issued.intent.duration.nanos() / kMillisecond) + 1;

    // Exactly at the horizon it still stands, one window later it does not.
    IG_CHECK(governor.evaluate(bundle_of(gap, horizon)).refusal == RefusalReason::MissingEvidence);
    IG_CHECK(governor.interventions().front().state == InterventionState::Active);
    IG_CHECK(governor.evaluate(bundle_of(gap, horizon + 1)).refusal == RefusalReason::MissingEvidence);
    IG_CHECK(governor.interventions().front().state == InterventionState::Fenced);
}

IG_TEST(contract_governor, a_fenced_intervention_records_the_instant) {
    const auto active = synthetic::synchronized_burst(64);
    auto governor = igfixture::make_governor(active);
    IG_REQUIRE(governor.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);
    const auto late = bundle_of(active, 9'000);
    IG_REQUIRE(governor.evaluate(late).outcome == DecisionOutcome::InterventionFenced);
    IG_CHECK_EQ(governor.interventions().front().updated_at.nanos(), late.now.nanos());
}

IG_TEST(contract_governor, a_fencing_window_counts_for_the_destination_generation) {
    const auto active = synthetic::synchronized_burst(64);
    auto governor = igfixture::make_governor(active);
    IG_REQUIRE(governor.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);
    auto newer = window_of(active, 9'000);
    newer.destination_generation = DestinationGeneration{5};
    IG_REQUIRE(governor.evaluate(synthetic::build(newer)).outcome == DecisionOutcome::InterventionFenced);
    auto older = window_of(active, 9'001);
    older.destination_generation = DestinationGeneration{3};
    const Decision decision = governor.evaluate(synthetic::build(older));
    IG_CHECK(decision.outcome == DecisionOutcome::Refused);
    IG_CHECK(decision.refusal == RefusalReason::StaleEvidence);
}

IG_TEST(contract_governor, a_terminal_intervention_has_no_way_back) {
    const InterventionState terminal[] = {InterventionState::Retired, InterventionState::Fenced,
                                          InterventionState::Refused, InterventionState::Expired};
    const InterventionState live[] = {InterventionState::Authorized, InterventionState::Active,
                                      InterventionState::Relaxing, InterventionState::Revalidating};
    for (const auto from : terminal) {
        for (const auto to : live) IG_CHECK(!is_legal_transition(from, to));
    }
}

// --- authority binding -----------------------------------------------------

IG_TEST(contract_governor, an_older_epoch_is_not_bound_again) {
    const auto active = synthetic::synchronized_burst(64);
    auto spec = active;
    spec.epoch = EpochId{7};
    auto governor = igfixture::make_governor(spec);
    auto stale = spec;
    stale.epoch = EpochId{6};
    const Status bound = bind_again(governor, stale);
    IG_REQUIRE(!bound.has_value());
    IG_CHECK(bound.error().code == ErrorCode::StaleGeneration);
    IG_CHECK(governor.evaluate(bundle_of(stale, 1)).refusal == RefusalReason::EpochMismatch);
    IG_CHECK(governor.evaluate(bundle_of(spec, 2)).outcome == DecisionOutcome::InterventionIssued);
    IG_CHECK(static_cast<bool>(bind_again(governor, spec)));
}

IG_TEST(contract_governor, evidence_must_name_the_bound_worker) {
    const auto active = synthetic::synchronized_burst(64);
    auto governor = igfixture::make_governor(active);
    auto bundle = bundle_of(active, 1);
    bundle.worker = WorkerId{};
    const Decision decision = governor.evaluate(bundle);
    IG_CHECK(decision.outcome == DecisionOutcome::Refused);
    IG_CHECK(!decision.authorized());
    IG_CHECK_EQ(live_count(governor), 0u);
}

IG_TEST(contract_governor, the_epoch_is_checked_before_the_destination_generation) {
    const auto active = synthetic::synchronized_burst(64);
    auto spec = active;
    spec.epoch = EpochId{4};
    spec.destination_generation = DestinationGeneration{9};
    auto governor = igfixture::make_governor(spec);
    auto superseded = window_of(spec, 1);
    superseded.epoch = EpochId{3};
    superseded.destination_generation = DestinationGeneration{8};
    IG_CHECK(governor.evaluate(synthetic::build(superseded)).refusal == RefusalReason::EpochMismatch);
}

IG_TEST(contract_governor, one_governor_serves_one_destination) {
    const auto active = synthetic::synchronized_burst(64);
    GovernorConfig config = config_of(active);
    config.destination = DestinationId{};
    Governor governor(config);
    IG_REQUIRE(governor.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);
    auto other = window_of(active, 2);
    other.destination = DestinationId{2};
    const Decision decision = governor.evaluate(synthetic::build(other));
    IG_CHECK(decision.outcome == DecisionOutcome::Refused);
    IG_CHECK(decision.refusal == RefusalReason::DestinationMismatch);
    IG_CHECK(governor.interventions().front().intent.destination == active.destination);
}

// --- identities, restore and reset -----------------------------------------

IG_TEST(contract_governor, the_most_recent_terminal_interventions_are_kept) {
    const auto active = synthetic::synchronized_burst(16);
    GovernorConfig config = config_of(active);
    config.lease_expiry = Timestamp{active.now.nanos() + 60'000 * kMillisecond};
    Governor governor(config);
    auto spec = active;
    spec.service_rate = Rate{8'000'000'000};
    spec.lease_horizon = Duration{60'000 * kMillisecond};
    constexpr std::uint64_t kIssued = kMaxInterventions + 60;
    for (std::uint64_t index = 1; index <= kIssued; ++index) {
        const Decision decision = governor.evaluate(bundle_of(spec, index));
        IG_REQUIRE(decision.outcome == DecisionOutcome::InterventionIssued);
        IG_REQUIRE(decision.intervention == InterventionId{index});
        if (index != kIssued) {
            IG_REQUIRE(static_cast<bool>(governor.retire(decision.intervention, decision.decided_at, "done")));
        }
    }
    const auto interventions = governor.interventions();
    IG_REQUIRE(interventions.size() == kMaxInterventions);
    std::uint64_t oldest = std::numeric_limits<std::uint64_t>::max();
    for (const auto& intervention : interventions) oldest = std::min(oldest, intervention.id.value());
    IG_CHECK_EQ(oldest, kIssued - kMaxInterventions + 1);
}

IG_TEST(contract_governor, an_older_state_never_repeats_an_identity) {
    const auto active = synthetic::synchronized_burst(64);
    auto governor = igfixture::make_governor(active);
    const Decision first = governor.evaluate(bundle_of(active, 1));
    const GovernorState older = governor.snapshot_state();
    IG_REQUIRE(static_cast<bool>(governor.retire(first.intervention, active.now, "done")));
    const Decision second = governor.evaluate(bundle_of(active, 2));
    IG_REQUIRE(second.outcome == DecisionOutcome::InterventionIssued);
    const auto reached = governor.snapshot_state().generation;

    IG_REQUIRE(static_cast<bool>(governor.restore_state(older)));
    IG_CHECK(governor.snapshot_state().generation > reached);
    IG_REQUIRE(static_cast<bool>(bind_again(governor, active)));
    IG_REQUIRE(static_cast<bool>(governor.retire(first.intervention, active.now, "done")));
    const Decision third = governor.evaluate(bundle_of(active, 3));
    IG_REQUIRE(third.outcome == DecisionOutcome::InterventionIssued);
    IG_CHECK(third.intervention != first.intervention);
    IG_CHECK(third.intervention != second.intervention);
}

IG_TEST(contract_governor, a_replay_stays_refused_after_an_older_state_is_restored) {
    const auto active = synthetic::synchronized_burst(64);
    auto governor = igfixture::make_governor(active);
    IG_REQUIRE(governor.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);
    const GovernorState older = governor.snapshot_state();
    const auto consumed = bundle_of(active, 5);
    IG_REQUIRE(governor.evaluate(consumed).outcome == DecisionOutcome::InterventionContinued);
    IG_REQUIRE(static_cast<bool>(governor.restore_state(older)));
    IG_REQUIRE(static_cast<bool>(bind_again(governor, active)));
    IG_CHECK(governor.evaluate(consumed).refusal == RefusalReason::ReorderedEvidence);
}

IG_TEST(contract_governor, a_state_that_lags_behind_its_own_identities_repeats_none) {
    const auto active = synthetic::synchronized_burst(64);
    auto original = igfixture::make_governor(active);
    const Decision issued = original.evaluate(bundle_of(active, 1));
    IG_REQUIRE(static_cast<bool>(original.retire(issued.intervention, active.now, "done")));
    GovernorState state = original.snapshot_state();
    state.next_intervention_generation = InterventionGeneration{1};
    auto restarted = igfixture::make_governor(active);
    IG_REQUIRE(static_cast<bool>(restarted.restore_state(state)));
    IG_REQUIRE(static_cast<bool>(bind_again(restarted, active)));
    const Decision fresh = restarted.evaluate(bundle_of(active, 2));
    IG_REQUIRE(fresh.outcome == DecisionOutcome::InterventionIssued);
    IG_CHECK(fresh.intervention != issued.intervention);
}

IG_TEST(contract_governor, a_restore_never_lowers_the_destination_generation) {
    const auto active = synthetic::synchronized_burst(64);
    auto original = igfixture::make_governor(active);
    static_cast<void>(original.evaluate(bundle_of(active, 1)));
    auto granted = active;
    granted.destination_generation = DestinationGeneration{5};
    auto restarted = igfixture::make_governor(granted);
    IG_REQUIRE(static_cast<bool>(restarted.restore_state(original.snapshot_state())));
    IG_REQUIRE(static_cast<bool>(bind_again(restarted, granted)));
    auto older = window_of(active, 2);
    older.destination_generation = DestinationGeneration{3};
    IG_CHECK(restarted.evaluate(synthetic::build(older)).refusal == RefusalReason::StaleEvidence);
}

IG_TEST(contract_governor, the_state_of_another_destination_is_not_restored) {
    auto elsewhere = synthetic::synchronized_burst(64);
    elsewhere.destination = DestinationId{2};
    auto original = igfixture::make_governor(elsewhere);
    IG_REQUIRE(original.evaluate(bundle_of(elsewhere, 1)).outcome == DecisionOutcome::InterventionIssued);

    const auto active = synthetic::synchronized_burst(64);
    auto governor = igfixture::make_governor(active);
    IG_CHECK(!governor.restore_state(original.snapshot_state()).has_value());
    // The refusal changed nothing: the governor still holds its authority.
    IG_CHECK(governor.interventions().empty());
    IG_CHECK(governor.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);
}

IG_TEST(contract_governor, a_reset_keeps_generations_and_identities_moving) {
    const auto active = synthetic::synchronized_burst(64);
    auto governor = igfixture::make_governor(active);
    const Decision before = governor.evaluate(bundle_of(active, 1));
    IG_REQUIRE(before.outcome == DecisionOutcome::InterventionIssued);
    const auto reached = governor.snapshot_state().generation;
    governor.reset();
    IG_CHECK(governor.interventions().empty());
    IG_CHECK(governor.snapshot_state().generation > reached);
    const Decision after = governor.evaluate(bundle_of(active, 2));
    IG_REQUIRE(after.outcome == DecisionOutcome::InterventionIssued);
    IG_CHECK(after.intervention != before.intervention);
    IG_CHECK(after.intent.generation > before.intent.generation);
}

IG_TEST(contract_governor, the_last_identity_leaves_a_readable_state) {
    const auto active = synthetic::synchronized_burst(64);
    auto governor = igfixture::make_governor(active);
    GovernorState state = governor.snapshot_state();
    state.next_intervention_generation =
        InterventionGeneration{std::numeric_limits<std::uint64_t>::max()};
    IG_REQUIRE(static_cast<bool>(governor.restore_state(state)));
    IG_REQUIRE(static_cast<bool>(bind_again(governor, active)));
    const Decision decision = governor.evaluate(bundle_of(active, 1));
    IG_CHECK(decision.refusal == RefusalReason::BoundsExceeded);
    IG_CHECK(!decision.authorized());
    IG_CHECK(decode_state(encode_state(governor.snapshot_state())).has_value());
}

// --- policy changes --------------------------------------------------------

IG_TEST(contract_governor, changed_policy_content_forces_revalidation) {
    const auto active = synthetic::synchronized_burst(64);
    auto governor = igfixture::make_governor(active);
    IG_REQUIRE(governor.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);
    const auto unchanged = governor.snapshot_state().generation;
    IG_REQUIRE(static_cast<bool>(governor.configure_policy(governor.policy(), active.now)));
    IG_CHECK(governor.interventions().front().state == InterventionState::Active);
    IG_CHECK(governor.snapshot_state().generation == unchanged);

    GovernorPolicy revised = governor.policy();
    revised.bounds.max_reduction_bp = 1'000;
    IG_REQUIRE(static_cast<bool>(governor.configure_policy(revised, active.now)));
    IG_CHECK(governor.interventions().front().state == InterventionState::Revalidating);
    IG_CHECK(governor.snapshot_state().requires_revalidation);
    IG_CHECK(governor.snapshot_state().generation > unchanged);
}

IG_TEST(contract_governor, a_revalidated_intervention_names_the_policy_that_revalidated_it) {
    const auto active = synthetic::synchronized_burst(64);
    auto original = igfixture::make_governor(active);
    IG_REQUIRE(original.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);
    GovernorConfig config = config_of(active);
    config.policy.generation = PolicyGeneration{2};
    Governor restarted(config);
    IG_REQUIRE(static_cast<bool>(restarted.restore_state(original.snapshot_state())));
    IG_REQUIRE(static_cast<bool>(bind_again(restarted, active)));
    IG_REQUIRE(restarted.evaluate(bundle_of(active, 2)).authorized());
    const auto standing = restarted.interventions().front();
    IG_CHECK(standing.state == InterventionState::Active);
    IG_CHECK_EQ(standing.policy_generation.value(), 2u);
    IG_CHECK(standing.policy_generation == standing.intent.policy_generation);
}

// --- time, observer --------------------------------------------------------

IG_TEST(contract_governor, a_renewed_horizon_stays_inside_the_clock) {
    auto active = synthetic::synchronized_burst(64);
    active.now = Timestamp{std::numeric_limits<std::int64_t>::max() - 5'010 * kMillisecond};
    active.lease_horizon = Duration{4'000 * kMillisecond};
    auto calm = synthetic::unsynchronized_many_to_one(64);
    calm.now = active.now;
    calm.lease_horizon = active.lease_horizon;
    auto governor = igfixture::make_governor(active);
    IG_REQUIRE(governor.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);
    const Decision held = governor.evaluate(bundle_of(calm, 12));
    IG_REQUIRE(held.outcome == DecisionOutcome::InterventionContinued);
    IG_CHECK(held.intent.expires_at > held.decided_at);
    IG_CHECK(governor.interventions().front().expires_at > held.decided_at);
}

namespace {

// Asks, while it is being destroyed, whether another thread can use the governor.
class LockProbe {
public:
    LockProbe(Governor& governor, std::thread& helper, bool& reachable)
        : governor_(governor), helper_(helper), reachable_(reachable) {}
    LockProbe(const LockProbe&) = delete;
    LockProbe& operator=(const LockProbe&) = delete;
    ~LockProbe() {
        auto done = std::make_shared<std::promise<void>>();
        auto answered = done->get_future();
        helper_ = std::thread([&governor = governor_, done]() {
            static_cast<void>(governor.interventions());
            done->set_value();
        });
        reachable_ = answered.wait_for(std::chrono::seconds(20)) == std::future_status::ready;
    }

private:
    Governor& governor_;
    std::thread& helper_;
    bool& reachable_;
};

struct CopyCounter {
    explicit CopyCounter(std::atomic<int>& target) : copies(&target) {}
    CopyCounter(const CopyCounter& other) : copies(other.copies) { copies->fetch_add(1); }
    CopyCounter(CopyCounter&& other) noexcept : copies(other.copies) {}
    CopyCounter& operator=(const CopyCounter&) = delete;
    CopyCounter& operator=(CopyCounter&&) = delete;
    ~CopyCounter() = default;
    std::atomic<int>* copies;
};

}  // namespace

IG_TEST(contract_governor, a_replaced_observer_is_released_outside_the_lock) {
    const auto active = synthetic::synchronized_burst(16);
    auto governor = igfixture::make_governor(active);
    std::thread helper;
    bool reachable = false;
    {
        auto probe = std::make_shared<LockProbe>(governor, helper, reachable);
        governor.set_decision_observer([probe](const Decision&) {});
    }
    governor.set_decision_observer({});
    IG_REQUIRE(helper.joinable());
    helper.join();
    IG_CHECK(reachable);
}

IG_TEST(contract_governor, an_evaluation_runs_no_user_code_under_the_lock) {
    const auto active = synthetic::synchronized_burst(16);
    auto governor = igfixture::make_governor(active);
    std::atomic<int> copies{0};
    std::atomic<int> observed{0};
    governor.set_decision_observer(
        [counter = CopyCounter(copies), &observed](const Decision&) { observed.fetch_add(counter.copies ? 1 : 0); });
    copies.store(0);
    static_cast<void>(governor.evaluate(bundle_of(active, 1)));
    IG_CHECK_EQ(observed.load(), 1);
    IG_CHECK_EQ(copies.load(), 0);
}

// --- explanation -----------------------------------------------------------

IG_TEST(contract_governor, an_explanation_stays_inside_its_byte_bound) {
    auto wide = synthetic::synchronized_burst(4'096);
    wide.protected_senders = 256;
    GovernorConfig config = config_of(wide);
    config.max_contributions_in_decision = 4'096;
    Governor governor(config);
    const Decision decision = governor.evaluate(bundle_of(wide, 1));
    const Explanation& explanation = decision.explanation;
    IG_CHECK(explanation.within_budget());
    IG_CHECK(explanation.render_json().size() <= kMaxExplanationBytes);
    IG_CHECK(explanation.render_text().size() <= kMaxExplanationBytes);
    IG_CHECK(explanation.top_contributors.size() >= 64);
    IG_REQUIRE(!explanation.notes.empty());
    IG_CHECK(contains(explanation.notes.back(), "of 4096 ranked contributors listed"));
}

IG_TEST(contract_governor, rendered_text_is_never_cut_inside_a_character) {
    std::string text("a");
    for (int index = 0; index < 600; ++index) text.append("\xC3\xA9");
    const std::string escaped = json_escape(text);
    IG_CHECK_EQ(escaped.size() % 2, 1u);
    IG_REQUIRE(!escaped.empty());
    IG_CHECK(escaped.back() == '\xA9');
    IG_CHECK_EQ(json_escape("x\xFFy\xC3"), std::string("x\\ufffdy\\ufffd"));
    IG_CHECK_EQ(json_escape("\xF0\x9F\x98\x80 \xE2\x82\xAC"), std::string("\xF0\x9F\x98\x80 \xE2\x82\xAC"));
}

IG_TEST(contract_governor, a_decision_without_an_intervention_names_none) {
    const auto calm = synthetic::unsynchronized_many_to_one(64);
    auto governor = igfixture::make_governor(calm);
    const Decision decision = governor.evaluate(bundle_of(calm, 1));
    IG_REQUIRE(decision.outcome == DecisionOutcome::NoAction);
    IG_CHECK(!decision.intervention.valid());
    IG_CHECK(!decision.intent.intervention.valid());
    IG_CHECK(contains(decision.explanation.render_text(), "interventions: none intervention=0 generation=0"));
    IG_CHECK(contains(decision.explanation.render_json(), "\"intervention\":0,\"intervention_generation\":0"));
}

IG_TEST(contract_governor, an_authorized_decision_reports_no_refusal) {
    const auto active = synthetic::synchronized_burst(64);
    const auto calm = synthetic::unsynchronized_many_to_one(64);
    auto governor = igfixture::make_governor(active, true);
    static_cast<void>(governor.evaluate(bundle_of(active, 1)));
    static_cast<void>(governor.evaluate(bundle_of(calm, 2)));
    const Decision relaxed = governor.evaluate(bundle_of(calm, 3));
    IG_REQUIRE(relaxed.outcome == DecisionOutcome::InterventionRelaxed);
    IG_REQUIRE(relaxed.authorized());
    IG_CHECK(relaxed.authority.refusal == RefusalReason::None);
    IG_CHECK(contains(relaxed.explanation.headline, "authorized=true refusal=None"));
    IG_CHECK(contains(relaxed.explanation.render_json(), "\"authority_refusal\":\"None\""));
}

IG_TEST(contract_governor, a_held_intervention_is_explained_as_continued) {
    const auto active = synthetic::synchronized_burst(64);
    auto calm = synthetic::unsynchronized_many_to_one(64);
    auto governor = igfixture::make_governor(active);
    IG_REQUIRE(governor.evaluate(bundle_of(active, 1)).outcome == DecisionOutcome::InterventionIssued);
    auto bundle = bundle_of(calm, 2);
    QueueObservation busier = bundle.queues.front();
    busier.queue = QueueId{2};
    busier.occupancy = Bytes{busier.occupancy.count() + 4'096};
    bundle.queues.push_back(busier);
    const Decision held = governor.evaluate(bundle);
    IG_REQUIRE(held.outcome == DecisionOutcome::InterventionContinued);
    IG_CHECK(contains(held.explanation.render_text(), "interventions: continued"));
    IG_CHECK(contains(held.explanation.render_json(), "\"intent_continues_prior\":true"));
    // The queue named is the one the reported occupancy belongs to.
    IG_CHECK_EQ(held.explanation.queue_occupancy.count(), busier.occupancy.count());
    IG_CHECK_EQ(held.explanation.affected_queue.value(), 2u);
}

IG_TEST(contract_governor, the_json_explanation_lists_every_authority_binding) {
    const auto active = synthetic::synchronized_burst(64);
    auto governor = igfixture::make_governor(active);
    const std::string json = governor.evaluate(bundle_of(active, 1)).explanation.render_json();
    for (const char* binding : {"policy_enabled", "policy_generation_bound", "event_bound", "destination_bound",
                                "window_bound", "epoch_bound", "boot_bound", "lease_bound", "provenance_bound"}) {
        IG_CHECK(contains(json, std::string("\"authority_") + binding + "\":true"));
    }
}
