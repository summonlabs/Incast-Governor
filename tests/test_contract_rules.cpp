// Incast Governor - documented rules of detection, evidence, mitigation and policy.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

#include "governor_fixture.hpp"
#include "incast/detect.hpp"
#include "incast/mitigate.hpp"
#include "incast/policy.hpp"
#include "incast/synthetic.hpp"
#include "test_framework.hpp"

using namespace incast;

namespace {

constexpr std::int64_t kLastInstant = std::numeric_limits<std::int64_t>::max();

// A synchronized fan-in without queue pressure or drops, so that only the
// offered rate decides.
synthetic::FanInSpec calm_queue_burst(std::uint32_t senders, std::uint64_t service_rate) {
    auto spec = synthetic::synchronized_burst(senders);
    spec.service_rate = Rate{service_rate};
    spec.queue_pressure_bp = 2'000;
    spec.drops = 0;
    return spec;
}

Classification classify_bundle(const EvidenceBundle& bundle,
                               const GovernorPolicy& policy,
                               const ClassificationContext& context = {}) {
    return classify(bundle, policy, detect_collisions(bundle), context);
}

SynthesisResult synthesize_bundle(const EvidenceBundle& bundle, const GovernorPolicy& policy) {
    const Classification classification = classify_bundle(bundle, policy);
    SynthesisRequest request{};
    request.bundle = &bundle;
    request.policy = &policy;
    request.classification = &classification;
    request.check = check_authority(bundle, policy, {});
    request.intervention = InterventionId{1};
    request.generation = InterventionGeneration{1};
    request.issued_at = bundle.now;
    return synthesize(request);
}

GovernorPolicy recovery_policy() {
    GovernorPolicy policy = make_default_policy();
    policy.recovery.enabled = true;
    return policy;
}

MitigationIntent live_intent() {
    MitigationIntent prior{};
    prior.kind = MitigationKind::PriorityAwareRateReduction;
    prior.scope = MitigationScope::SenderSet;
    prior.window = WindowId{77};
    prior.window_generation = WindowGeneration{77};
    prior.event = EventId{77};
    prior.policy = PolicyId{1};
    prior.policy_generation = PolicyGeneration{1};
    prior.reduction_bp = BasisPoints{4'000};
    prior.achievable_reduction = Rate{8'000'000'000ULL};
    prior.duration = Duration{1'000'000'000};
    prior.penalized_senders.push_back(SenderIdentity{SenderId{1}, BootIncarnation{1}, FlowId{1000}});
    return prior;
}

SynthesisResult recovery_step(const EvidenceBundle& bundle,
                              const GovernorPolicy& policy,
                              const MitigationIntent& prior,
                              bool permitted) {
    Classification classification = classify_bundle(bundle, policy);
    classification.kind = IncidentKind::Recovery;
    SynthesisRequest request{};
    request.bundle = &bundle;
    request.policy = &policy;
    request.classification = &classification;
    request.check = check_authority(bundle, policy, {});
    request.intervention = InterventionId{9};
    request.generation = InterventionGeneration{4};
    request.issued_at = bundle.now;
    request.prior = &prior;
    request.recovery_relaxation_permitted = permitted;
    return synthesize(request);
}

// The same shape one window later, with fresh identities and sequences.
synthetic::FanInSpec window_of(const synthetic::FanInSpec& base, std::uint64_t index) {
    synthetic::FanInSpec spec = base;
    spec.window = WindowId{index};
    spec.window_generation = WindowGeneration{index};
    spec.event = EventId{index};
    spec.event_generation = EventGeneration{index};
    spec.sequence = index * 10;
    spec.now = Timestamp{base.now.nanos() + static_cast<std::int64_t>(index) * 1'000'000};
    return spec;
}

RefusalReason refusal_of(const EvidenceBundle& bundle, const GovernorPolicy& policy) {
    return check_authority(bundle, policy, {}).reason;
}

}  // namespace

// ---------------------------------------------------------------------------
// Metrics and classification.
// ---------------------------------------------------------------------------

IG_TEST(contract_rules, drops_in_any_queue_mean_active_incast) {
    auto bundle = synthetic::build(calm_queue_burst(64, 100'000'000'000ULL));
    IG_REQUIRE(bundle.queues.size() == 1);
    QueueObservation dropping = bundle.queues.front();
    dropping.queue = QueueId{2};
    dropping.occupancy = Bytes{dropping.occupancy.count() / 2};
    dropping.drop_events = 500;
    bundle.queues.push_back(dropping);

    const Classification classification = classify_bundle(bundle, make_default_policy());
    IG_CHECK_EQ(classification.metrics.drop_events, 500u);
    IG_CHECK(classification.kind == IncidentKind::ActiveIncast);
}

IG_TEST(contract_rules, a_full_queue_is_not_hidden_by_a_missing_capacity) {
    auto bundle = synthetic::build(calm_queue_burst(64, 100'000'000'000ULL));
    IG_REQUIRE(bundle.queues.size() == 1);
    // Queue 1 states no capacity: the queue capacity of the destination counts.
    QueueObservation idle = bundle.queues.front();
    idle.queue = QueueId{2};
    bundle.queues.front().capacity = Bytes{0};
    bundle.queues.front().occupancy = Bytes{bundle.capacity.queue_capacity.count() / 100 * 95};
    bundle.queues.push_back(idle);

    const auto policy = make_default_policy();
    const Classification classification = classify_bundle(bundle, policy);
    IG_CHECK(classification.metrics.queue_pressure_bp.value() >= 9'400u);
    IG_CHECK(classification.kind == IncidentKind::ActiveIncast);
    IG_CHECK(synthesize_bundle(bundle, policy).intent.queue == QueueId{1});
}

IG_TEST(contract_rules, many_flows_of_one_sender_are_not_a_fan_in) {
    auto bundle = synthetic::build(synthetic::synchronized_burst(64));
    for (auto& sender : bundle.senders) sender.identity.sender = SenderId{1};

    const Classification classification = classify_bundle(bundle, make_default_policy());
    IG_CHECK_EQ(classification.metrics.active_senders, 1u);
    IG_CHECK_EQ(classification.metrics.distinct_flows, 64u);
    IG_CHECK(classification.kind == IncidentKind::NoFanIn);
}

IG_TEST(contract_rules, a_repeated_row_counts_once) {
    auto bundle = synthetic::build(calm_queue_burst(32, 40'000'000'000ULL));
    const std::vector<SenderObservation> once = bundle.senders;
    for (int repeat = 0; repeat < 2; ++repeat) {
        bundle.senders.insert(bundle.senders.end(), once.begin(), once.end());
    }

    const Classification classification = classify_bundle(bundle, make_default_policy());
    IG_CHECK_EQ(classification.metrics.active_senders, 32u);
    IG_CHECK_EQ(classification.metrics.aggregate_offered.bytes_per_second(), 32'000'000'000ULL);
    IG_CHECK(classification.metrics.collisions.empty());
    // 32 GB/s against 40 GB/s is no incident.
    IG_CHECK(classification.kind == IncidentKind::OrdinaryManyToOne);
}

IG_TEST(contract_rules, one_identity_with_two_rates_is_a_collision) {
    const auto policy = make_default_policy();
    auto bundle = synthetic::build(synthetic::synchronized_burst(64));
    SenderObservation other = bundle.senders[4];
    other.offered_rate = Rate{other.offered_rate.bytes_per_second() * 10};
    bundle.senders.push_back(other);
    auto reversed = bundle;
    std::reverse(reversed.senders.begin(), reversed.senders.end());

    const auto collisions = detect_collisions(bundle);
    IG_REQUIRE(collisions.size() == 1);
    IG_CHECK(collisions.front().sender == SenderId{5});
    IG_CHECK(collisions.front().kind == CollisionKind::ContradictoryAttributes);

    const SynthesisResult result = synthesize_bundle(bundle, policy);
    IG_REQUIRE(result.authority.intervention_authorized);
    IG_CHECK(result.authority.identity_collision_present);
    for (const auto& identity : result.intent.penalized_senders) IG_CHECK(identity.sender != SenderId{5});

    // The order of the rows changes nothing.
    IG_CHECK(classify_bundle(bundle, policy).metrics.aggregate_offered ==
             classify_bundle(reversed, policy).metrics.aggregate_offered);
}

IG_TEST(contract_rules, demand_of_collided_senders_is_not_reduced) {
    // Every sender appears with two incarnations: nobody can be told apart.
    auto bundle = synthetic::build(calm_queue_burst(32, 40'000'000'000ULL));
    const std::vector<SenderObservation> first = bundle.senders;
    for (SenderObservation sender : first) {
        sender.identity.incarnation = BootIncarnation{sender.identity.incarnation.value() + 1};
        bundle.senders.push_back(sender);
    }

    const auto policy = make_default_policy();
    const Classification classification = classify_bundle(bundle, policy);
    IG_CHECK_EQ(classification.metrics.collided_senders, 32u);
    IG_CHECK_EQ(classification.metrics.penalizable_offered.bytes_per_second(), 0u);

    const SynthesisResult result = synthesize_bundle(bundle, policy);
    IG_CHECK(result.intent.penalized_senders.empty());
    IG_CHECK_EQ(result.intent.admission_reduction_bp.value(), 0u);
    IG_CHECK(result.intent.escalating);
}

IG_TEST(contract_rules, arrivals_outside_the_window_prove_no_synchronization) {
    const auto policy = make_default_policy();
    auto earlier = synthetic::build(synthetic::synchronized_burst(64));
    for (auto& sender : earlier.senders) {
        sender.first_arrival = Timestamp{sender.first_arrival.nanos() - 10'000'000};
    }
    const Classification refused = classify_bundle(earlier, policy);
    IG_CHECK(refused.kind == IncidentKind::Unknown);
    IG_CHECK(refused.refusal == RefusalReason::OutOfWindowEvidence);

    // One sender that has been active since an earlier window does not hide the
    // burst of the others.
    auto mixed = synthetic::build(synthetic::synchronized_burst(64));
    mixed.senders.front().first_arrival = Timestamp{mixed.window_start.nanos() - 10'000'000};
    const Classification active = classify_bundle(mixed, policy);
    IG_CHECK(active.kind == IncidentKind::ActiveIncast);
    IG_CHECK_EQ(active.synchronization.synchronized_senders, 63u);
}

IG_TEST(contract_rules, senders_without_an_arrival_do_not_fill_the_population_floor) {
    auto bundle = synthetic::build(synthetic::synchronized_burst(8));
    IG_REQUIRE(bundle.senders.size() == 8);
    for (std::size_t index = 0; index < bundle.senders.size(); ++index) {
        if (index < 2) {
            bundle.senders[index].offered_rate = Rate{50'000'000'000ULL};
        } else {
            bundle.senders[index].first_arrival = Timestamp{};
        }
    }
    const Classification classification = classify_bundle(bundle, make_default_policy());
    IG_CHECK(classification.synchronization.share_sufficient);
    IG_CHECK(!classification.synchronization.synchronized);
    IG_CHECK(classification.kind == IncidentKind::OrdinaryManyToOne);
}

IG_TEST(contract_rules, different_identities_are_never_merged) {
    // The two identities were equal under the former mixed 64-bit key.
    auto bundle = synthetic::build(synthetic::synchronized_burst(64));
    constexpr std::uint64_t mix = 0x9E3779B97F4A7C15ULL;
    SenderObservation crafted = bundle.senders.front();
    const std::uint64_t incarnation = crafted.identity.incarnation.value();
    crafted.identity.incarnation = BootIncarnation{incarnation + 1};
    crafted.identity.sender = SenderId{crafted.identity.sender.value() ^ (incarnation * mix) ^ ((incarnation + 1) * mix)};
    bundle.senders.push_back(crafted);

    const Classification classification = classify_bundle(bundle, make_default_policy());
    IG_CHECK_EQ(classification.contributions.size(), 65u);
    const bool present = std::any_of(classification.contributions.begin(), classification.contributions.end(),
                                     [&](const SenderContribution& entry) { return entry.identity == crafted.identity; });
    IG_CHECK(present);
}

IG_TEST(contract_rules, arrivals_may_occupy_the_stated_fraction_of_a_short_window) {
    // sync_index_threshold_bp 7000: arrivals occupy at most 70% of the window.
    auto spec = synthetic::synchronized_burst(64);
    spec.window_width = Duration{100'000};
    spec.arrival_spread = Duration{40'000};
    const auto policy = make_default_policy();
    IG_CHECK(classify_bundle(synthetic::build(spec), policy).kind == IncidentKind::ActiveIncast);

    spec.window_width = Duration{60'000};
    spec.arrival_spread = Duration{45'000};
    IG_CHECK(classify_bundle(synthetic::build(spec), policy).kind == IncidentKind::OrdinaryManyToOne);
}

IG_TEST(contract_rules, an_incident_is_left_only_below_the_exit_margin) {
    const auto policy = make_default_policy();
    ClassificationContext context{};
    context.prior_kind = IncidentKind::SynchronizedIncastRisk;
    context.clean_streak = 10;

    // 1.24x lies below the entry threshold (1.25x) but inside the margin.
    const auto inside = synthetic::build(calm_queue_burst(64, 51'612'000'000ULL));
    IG_CHECK(classify_bundle(inside, policy).kind == IncidentKind::OrdinaryManyToOne);
    const Classification held = classify_bundle(inside, policy, context);
    IG_CHECK(held.kind == IncidentKind::SynchronizedIncastRisk);
    IG_CHECK(held.hysteresis_held);

    // 1.09x lies below the exit threshold (1.10x).
    const auto outside = synthetic::build(calm_queue_burst(64, 58'720'000'000ULL));
    IG_CHECK(classify_bundle(outside, policy, context).kind == IncidentKind::OrdinaryManyToOne);
}

IG_TEST(contract_rules, ratios_are_exact_for_huge_rates) {
    constexpr std::uint64_t peta = 1'000'000'000'000'000ULL;
    IG_CHECK_EQ(ratio_bp(2 * peta, 4 * peta).value(), 5'000u);
    IG_CHECK_EQ(ratio_bp(10'000 * peta, 8'000 * peta).value(), 12'500u);

    auto spec = calm_queue_burst(64, 4'800'000'000'000'000ULL);
    spec.per_sender_rate = Rate{100'000'000'000'000ULL};
    const auto bundle = synthetic::build(spec);
    const auto policy = make_default_policy();
    IG_CHECK(classify_bundle(bundle, policy).kind == IncidentKind::SynchronizedIncastRisk);
    const SynthesisResult result = synthesize_bundle(bundle, policy);
    IG_CHECK_EQ(result.intent.reduction_bp.value(), 2'500u);
    IG_CHECK_EQ(result.intent.achievable_reduction.bytes_per_second(), 1'600'000'000'000'000ULL);
}

// ---------------------------------------------------------------------------
// Evidence.
// ---------------------------------------------------------------------------

IG_TEST(contract_rules, capacity_of_another_destination_is_refused) {
    auto bundle = synthetic::build(synthetic::synchronized_burst(64));
    bundle.capacity.destination = DestinationId{bundle.destination.value() + 1};
    const auto policy = make_default_policy();
    IG_CHECK(refusal_of(bundle, policy) == RefusalReason::ContradictoryEvidence);
    IG_CHECK(classify_bundle(bundle, policy).kind == IncidentKind::Unknown);
}

IG_TEST(contract_rules, evidence_is_bound_to_the_window_and_its_generation) {
    const auto policy = make_default_policy();
    auto spec = synthetic::synchronized_burst(64);
    spec.window_generation = WindowGeneration{5};

    auto older = synthetic::build(spec);
    older.queue_stamp.window_generation = WindowGeneration{4};
    IG_CHECK(refusal_of(older, policy) == RefusalReason::SupersededEvidence);

    auto newer = synthetic::build(spec);
    newer.queue_stamp.window_generation = WindowGeneration{6};
    IG_CHECK(refusal_of(newer, policy) == RefusalReason::OutOfWindowEvidence);

    auto unbound = synthetic::build(spec);
    unbound.rate_stamp.window = WindowId{};
    IG_CHECK(refusal_of(unbound, policy) == RefusalReason::OutOfWindowEvidence);
}

IG_TEST(contract_rules, every_class_carries_provenance_and_a_sequence) {
    const auto policy = make_default_policy();
    const auto complete = synthetic::build(synthetic::synchronized_burst(64));
    IG_CHECK(refusal_of(complete, policy) == RefusalReason::None);

    auto anonymous = complete;
    anonymous.rate_stamp.provenance = ProvenanceId{};
    IG_CHECK(refusal_of(anonymous, policy) == RefusalReason::MissingEvidence);

    auto unversioned = complete;
    unversioned.queue_stamp.provenance_generation = ProvenanceGeneration{};
    IG_CHECK(refusal_of(unversioned, policy) == RefusalReason::MissingEvidence);

    auto unordered = complete;
    unordered.queue_stamp.sequence = 0;
    IG_CHECK(refusal_of(unordered, policy) == RefusalReason::MissingEvidence);
    std::array<std::uint64_t, kEvidenceClassCount> accepted{};
    accepted[static_cast<std::size_t>(EvidenceClass::Queue)] = 3;
    IG_CHECK(check_authority(unordered, policy, accepted).reason == RefusalReason::ReorderedEvidence);
}

IG_TEST(contract_rules, optional_evidence_is_validated_when_it_is_supplied) {
    const auto policy = make_default_policy();
    auto spec = synthetic::synchronized_burst(64);
    spec.service_state = EvidenceState::Unknown;
    IG_CHECK(refusal_of(synthetic::build(spec), policy) == RefusalReason::None);

    spec.service_state = EvidenceState::Stale;
    IG_CHECK(refusal_of(synthetic::build(spec), policy) == RefusalReason::StaleEvidence);
    IG_CHECK(classify_bundle(synthetic::build(spec), policy).kind == IncidentKind::Unknown);

    spec.service_state = EvidenceState::Present;
    auto expired = synthetic::build(spec);
    expired.service_stamp.valid_until = Timestamp{expired.now.nanos() - 1};
    IG_CHECK(refusal_of(expired, policy) == RefusalReason::StaleEvidence);
}

IG_TEST(contract_rules, a_present_class_without_content_is_missing_evidence) {
    const auto policy = make_default_policy();
    auto spec = synthetic::synchronized_burst(64);
    spec.omit_queue = true;
    const auto no_queue = synthetic::build(spec);
    IG_CHECK(refusal_of(no_queue, policy) == RefusalReason::MissingEvidence);
    IG_CHECK(classify_bundle(no_queue, policy).kind == IncidentKind::Unknown);

    auto no_arrival = synthetic::build(synthetic::synchronized_burst(64));
    for (auto& sender : no_arrival.senders) sender.first_arrival = Timestamp{};
    IG_CHECK(refusal_of(no_arrival, policy) == RefusalReason::MissingEvidence);

    auto bare = synthetic::build(synthetic::synchronized_burst(64));
    for (auto& sender : bare.senders) sender.identity.incarnation = BootIncarnation{};
    IG_CHECK(refusal_of(bare, policy) == RefusalReason::MissingEvidence);
}

IG_TEST(contract_rules, the_age_of_evidence_does_not_wrap) {
    auto policy = make_default_policy();
    auto bundle = synthetic::build(synthetic::synchronized_burst(64));
    bundle.queue_stamp.observed_at = Timestamp{std::numeric_limits<std::int64_t>::min() + 1};
    IG_CHECK(refusal_of(bundle, policy) == RefusalReason::StaleEvidence);

    policy.authority.max_freshness_horizon_nanos = std::numeric_limits<std::size_t>::max();
    IG_CHECK(refusal_of(synthetic::build(synthetic::synchronized_burst(64)), policy) == RefusalReason::None);
}

// ---------------------------------------------------------------------------
// Mitigation.
// ---------------------------------------------------------------------------

IG_TEST(contract_rules, the_weakest_class_is_reduced_first) {
    const auto policy = make_default_policy();
    const auto two_classes = [](std::uint64_t service_rate) {
        auto bundle = synthetic::build(calm_queue_burst(64, service_rate));
        for (std::size_t index = 0; index < bundle.senders.size(); index += 2) {
            bundle.senders[index].service = ServiceClass::Bulk;
        }
        return bundle;
    };

    // Half of the best-effort demand (16 GB/s) covers what is required.
    const SynthesisResult weakest = synthesize_bundle(two_classes(48'000'000'000ULL), policy);
    IG_REQUIRE(weakest.authority.intervention_authorized);
    IG_CHECK_EQ(weakest.intent.penalized_senders.size(), 32u);
    IG_CHECK(weakest.intent.affected_classes == std::vector<ServiceClass>{ServiceClass::BestEffort});
    IG_CHECK_EQ(weakest.intent.reduction_bp.value(), 5'000u);
    IG_CHECK(!weakest.intent.insufficient);

    // 20 GB/s cannot come from best effort alone within the bounds.
    const SynthesisResult both = synthesize_bundle(two_classes(44'000'000'000ULL), policy);
    IG_CHECK_EQ(both.intent.penalized_senders.size(), 64u);
    IG_CHECK_EQ(both.intent.reduction_bp.value(), 3'125u);
}

IG_TEST(contract_rules, a_destination_cut_is_not_rounded_below_what_is_required) {
    // A clipped population of 30 GB/s, 1 GB/s of it protected, against 20 GB/s:
    // a third of the offer has to go, which unprotected demand can supply.
    auto spec = calm_queue_burst(30, 20'000'000'000ULL);
    spec.mark_population_saturated = true;
    spec.protected_senders = 1;
    GovernorPolicy policy = make_default_policy();
    policy.protection.escalate_instead_of_violating_floor = false;

    const SynthesisResult result = synthesize_bundle(synthetic::build(spec), policy);
    IG_CHECK(result.authority.intervention_authorized);
    IG_CHECK(result.authority.refusal == RefusalReason::None);
    IG_CHECK_EQ(result.intent.admission_reduction_bp.value(), 3'334u);
    IG_CHECK(!result.intent.insufficient);
}

IG_TEST(contract_rules, an_intent_names_what_it_takes_off_the_aggregate_offer) {
    const auto policy = make_default_policy();
    auto spec = synthetic::synchronized_burst(256);
    const SynthesisResult all = synthesize_bundle(synthetic::build(spec), policy);
    IG_CHECK_EQ(all.intent.reduction_bp.value(), 5'000u);
    IG_CHECK_EQ(all.intent.aggregate_reduction_bp.value(), 5'000u);
    // 8594 basis points were needed and 5000 are allowed.
    IG_CHECK(all.intent.clamped);
    IG_CHECK(all.authority.clamped);

    spec.protected_senders = 128;
    const auto half_protected = synthetic::build(spec);
    IG_CHECK_EQ(synthesize_bundle(half_protected, policy).intent.aggregate_reduction_bp.value(), 2'500u);
    IG_CHECK_EQ(classify_bundle(half_protected, policy).metrics.synchronized_offered.bytes_per_second(),
                256'000'000'000ULL);
}

IG_TEST(contract_rules, staggering_without_names_spares_protected_senders) {
    // The offer fits the destination, only the queue is full.
    auto spec = synthetic::synchronized_burst(32);
    spec.service_rate = Rate{100'000'000'000ULL};
    const auto policy = make_default_policy();
    const SynthesisResult open = synthesize_bundle(synthetic::build(spec), policy);
    IG_CHECK(open.intent.kind == MitigationKind::TemporaryHeadroomAdjustment);
    IG_CHECK_EQ(open.intent.stagger_slots, 32u);

    spec.protected_senders = 32;
    const SynthesisResult guarded = synthesize_bundle(synthetic::build(spec), policy);
    IG_CHECK(guarded.authority.intervention_authorized);
    IG_CHECK(guarded.intent.headroom_bytes.count() > 0);
    IG_CHECK_EQ(guarded.intent.stagger_slots, 0u);
}

IG_TEST(contract_rules, the_longest_duration_bound_does_not_overflow) {
    GovernorPolicy policy = make_default_policy();
    policy.bounds.max_duration = Duration{kLastInstant};
    IG_REQUIRE(static_cast<bool>(policy.validate()));
    const SynthesisResult result = synthesize_bundle(synthetic::build(synthetic::synchronized_burst(64)), policy);
    IG_REQUIRE(result.authority.intervention_authorized);
    // A critical incident gets the longest duration, and the expiry lies ahead.
    IG_CHECK(result.intent.duration.nanos() > kLastInstant - 4);
    IG_CHECK_EQ(result.intent.expires_at.nanos(), kLastInstant);
}

IG_TEST(contract_rules, an_expiry_stays_at_the_end_of_the_clock) {
    const auto policy = recovery_policy();
    const Timestamp late{kLastInstant - 1'000};
    const auto expiry_of = [&](const synthetic::FanInSpec& spec, const MitigationIntent* prior) {
        const auto bundle = synthetic::build(spec);
        Classification classification = classify_bundle(bundle, policy);
        if (prior != nullptr) classification.kind = IncidentKind::Recovery;
        SynthesisRequest request{};
        request.bundle = &bundle;
        request.policy = &policy;
        request.classification = &classification;
        request.check = check_authority(bundle, policy, {});
        request.intervention = InterventionId{1};
        request.generation = InterventionGeneration{1};
        request.issued_at = late;
        request.prior = prior;
        request.recovery_relaxation_permitted = true;
        const SynthesisResult result = synthesize(request);
        IG_CHECK(result.authority.intervention_authorized);
        return result.intent.expires_at.nanos();
    };
    IG_CHECK_EQ(expiry_of(synthetic::synchronized_burst(64), nullptr), kLastInstant);

    MitigationIntent prior = live_intent();
    IG_CHECK_EQ(expiry_of(synthetic::unsynchronized_many_to_one(64), &prior), kLastInstant);
    prior.reduction_bp = BasisPoints{100};
    IG_CHECK_EQ(expiry_of(synthetic::unsynchronized_many_to_one(64), &prior), kLastInstant);
}

IG_TEST(contract_rules, lasting_risk_is_reported_as_risk_after_the_dwell) {
    auto collapse = synthetic::synchronized_burst(64);
    collapse.service_rate = Rate{16'000'000'000ULL};
    const auto risk = calm_queue_burst(64, 48'000'000'000ULL);
    auto governor = igfixture::make_governor(collapse);
    IG_REQUIRE(governor.policy().hysteresis.min_dwell_windows == 2);

    IG_CHECK(governor.evaluate(synthetic::build(window_of(collapse, 1))).kind == IncidentKind::ActiveIncast);
    IG_CHECK(governor.evaluate(synthetic::build(window_of(risk, 2))).kind == IncidentKind::ActiveIncast);
    const Decision stepped = governor.evaluate(synthetic::build(window_of(risk, 3)));
    IG_CHECK(stepped.kind == IncidentKind::SynchronizedIncastRisk);
    // The class steps down. The intervention does not: that takes a recovery.
    IG_CHECK(stepped.outcome == DecisionOutcome::InterventionContinued);
    IG_CHECK_EQ(stepped.intent.reduction_bp.value(), 5'000u);
    IG_CHECK_EQ(stepped.intent.penalized_senders.size(), 64u);

    // A collapse in between starts the dwell again.
    IG_CHECK(governor.evaluate(synthetic::build(window_of(collapse, 4))).kind == IncidentKind::ActiveIncast);
    IG_CHECK(governor.evaluate(synthetic::build(window_of(risk, 5))).kind == IncidentKind::ActiveIncast);
    IG_CHECK(governor.evaluate(synthetic::build(window_of(collapse, 6))).kind == IncidentKind::ActiveIncast);
    IG_CHECK(governor.evaluate(synthetic::build(window_of(risk, 7))).kind == IncidentKind::ActiveIncast);
}

IG_TEST(contract_rules, a_smaller_need_does_not_weaken_a_standing_intervention) {
    // No recovery policy: nothing may relax while the intervention stands.
    auto spec = synthetic::synchronized_burst(64);
    spec.service_rate = Rate{16'000'000'000ULL};
    auto governor = igfixture::make_governor(spec);
    const Decision issued = governor.evaluate(synthetic::build(window_of(spec, 1)));
    IG_REQUIRE(issued.outcome == DecisionOutcome::InterventionIssued);
    IG_CHECK_EQ(issued.intent.reduction_bp.value(), 5'000u);

    // Still collapsing, but 3250 basis points would do now.
    spec.service_rate = Rate{48'000'000'000ULL};
    const Decision smaller = governor.evaluate(synthetic::build(window_of(spec, 2)));
    IG_CHECK(smaller.kind == IncidentKind::ActiveIncast);
    IG_CHECK_EQ(smaller.intent.reduction_bp.value(), 5'000u);

    // The offer fits, the queue is still full: no rate would be needed.
    spec.service_rate = Rate{100'000'000'000ULL};
    const Decision fitting = governor.evaluate(synthetic::build(window_of(spec, 3)));
    IG_CHECK(fitting.kind == IncidentKind::ActiveIncast);
    IG_CHECK_EQ(fitting.intent.reduction_bp.value(), 5'000u);
    IG_CHECK_EQ(fitting.intent.penalized_senders.size(), 64u);
    IG_CHECK(fitting.intent.window == WindowId{3});

    // A sender that is protected by now leaves the standing intervention.
    auto guarded = synthetic::build(window_of(spec, 4));
    guarded.senders.front().protected_obligation = true;
    const Decision spared = governor.evaluate(guarded);
    IG_CHECK_EQ(spared.intent.reduction_bp.value(), 5'000u);
    IG_CHECK_EQ(spared.intent.penalized_senders.size(), 63u);
    IG_CHECK(std::none_of(spared.intent.penalized_senders.begin(), spared.intent.penalized_senders.end(),
                          [&](const SenderIdentity& identity) { return identity == guarded.senders.front().identity; }));
}

// ---------------------------------------------------------------------------
// Recovery steps.
// ---------------------------------------------------------------------------

IG_TEST(contract_rules, a_relaxation_waits_for_the_recovery_criteria) {
    const auto policy = recovery_policy();
    const auto bundle = synthetic::build(synthetic::unsynchronized_many_to_one(64));
    const SynthesisResult held = recovery_step(bundle, policy, live_intent(), false);
    IG_CHECK(!held.authority.intervention_authorized);
    IG_CHECK(held.authority.refusal == RefusalReason::AwaitingRecoveryPolicy);
    IG_CHECK(!held.intent.active());
}

IG_TEST(contract_rules, an_authorized_relaxation_reports_no_refusal) {
    const auto policy = recovery_policy();
    const auto bundle = synthetic::build(synthetic::unsynchronized_many_to_one(64));
    const SynthesisResult step = recovery_step(bundle, policy, live_intent(), true);
    IG_REQUIRE(step.authority.intervention_authorized);
    IG_CHECK(step.intent.active());
    IG_CHECK(step.authority.refusal == RefusalReason::None);

    MitigationIntent last = live_intent();
    last.reduction_bp = BasisPoints{100};
    const SynthesisResult complete = recovery_step(bundle, policy, last, true);
    IG_REQUIRE(complete.authority.intervention_authorized);
    IG_CHECK(!complete.intent.active());
    IG_CHECK(complete.authority.refusal == RefusalReason::None);
}

IG_TEST(contract_rules, a_relaxed_intent_is_bound_to_the_evidence_that_authorized_it) {
    auto policy = recovery_policy();
    policy.generation = PolicyGeneration{3};
    const auto bundle = synthetic::build(synthetic::unsynchronized_many_to_one(64));
    const SynthesisResult step = recovery_step(bundle, policy, live_intent(), true);
    IG_REQUIRE(step.intent.active());
    IG_CHECK(step.intent.window == bundle.window);
    IG_CHECK(step.intent.window_generation == bundle.window_generation);
    IG_CHECK(step.intent.event == bundle.event);
    IG_CHECK(step.intent.policy_generation == PolicyGeneration{3});
    // Three quarters of the reduction remain, and so does its effect.
    IG_CHECK_EQ(step.intent.reduction_bp.value(), 3'000u);
    IG_CHECK_EQ(step.intent.achievable_reduction.bytes_per_second(), 6'000'000'000ULL);
}

IG_TEST(contract_rules, a_clipped_population_names_no_sender_in_recovery) {
    auto spec = synthetic::unsynchronized_many_to_one(64);
    spec.mark_population_saturated = true;
    const SynthesisResult step = recovery_step(synthetic::build(spec), recovery_policy(), live_intent(), true);
    IG_CHECK(step.authority.population_saturated);
    IG_CHECK(!step.authority.intervention_authorized);
    IG_CHECK(step.authority.refusal == RefusalReason::NoMitigablePopulation);
    IG_CHECK(step.intent.penalized_senders.empty());
    IG_CHECK(!step.intent.active());
}

// ---------------------------------------------------------------------------
// Policy.
// ---------------------------------------------------------------------------

IG_TEST(contract_rules, a_policy_that_can_never_work_is_refused) {
    const GovernorPolicy valid = recovery_policy();
    IG_REQUIRE(static_cast<bool>(valid.validate()));

    GovernorPolicy policy = valid;
    policy.pressure.drop_events_for_active = 0;   // no drop at all would be a collapse
    IG_CHECK(!policy.validate());

    policy = valid;
    policy.synchronization.min_aggregate_share_bp = 10'000;
    IG_CHECK(static_cast<bool>(policy.validate()));
    policy.synchronization.min_aggregate_share_bp = 10'001;   // more than all of the demand
    IG_CHECK(!policy.validate());

    policy = valid;
    policy.synchronization.sync_index_threshold_bp = 10'001;
    IG_CHECK(!policy.validate());

    policy = valid;
    policy.pressure.collapse_oversubscription_bp = BasisPoints::kMax + 1;   // ratios end at kMax
    IG_CHECK(!policy.validate());

    policy = valid;
    policy.hysteresis.max_clean_windows = policy.recovery.required_clean_windows;
    IG_CHECK(static_cast<bool>(policy.validate()));
    policy.hysteresis.max_clean_windows -= 1;   // the clean streak stops before the recovery
    IG_CHECK(!policy.validate());

    policy = make_default_policy();
    policy.hysteresis.max_clean_windows = 3;
    policy.hysteresis.min_dwell_windows = 4;
    IG_CHECK(static_cast<bool>(policy.validate()));
    policy.hysteresis.min_dwell_windows = 5;
    IG_CHECK(!policy.validate());

    policy = valid;
    policy.protection.strongest_mitigable_class = static_cast<ServiceClass>(77);
    IG_CHECK(!policy.validate());
}
