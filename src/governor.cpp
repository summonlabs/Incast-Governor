// Incast Governor - governance engine implementation.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include "incast/governor.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace incast {
namespace {

[[nodiscard]] bool is_incident_kind(IncidentKind kind) noexcept {
    return kind == IncidentKind::SynchronizedIncastRisk || kind == IncidentKind::ActiveIncast;
}

[[nodiscard]] Intervention* find_live(std::vector<Intervention>& interventions) {
    for (auto& intervention : interventions) {
        if (intervention.live()) return &intervention;
    }
    return nullptr;
}

void trim_history(GovernorState& state, std::size_t max_history) {
    // Hysteresis compares every window with the one before it, so the last
    // record is kept whatever the configured length is.
    const std::size_t bound = std::clamp<std::size_t>(max_history, 1, kMaxWindowHistory);
    if (state.history.size() > bound) {
        state.history.erase(state.history.begin(),
                            state.history.begin() + static_cast<std::ptrdiff_t>(state.history.size() - bound));
    }
}

void trim_interventions(GovernorState& state) {
    if (state.interventions.size() <= kMaxInterventions) return;
    // Live interventions are retained, then the most recent terminal ones. The
    // table keeps its order, oldest first, so the next trim finds the oldest too.
    std::size_t excess = state.interventions.size() - kMaxInterventions;
    std::vector<Intervention> kept;
    kept.reserve(kMaxInterventions);
    for (auto& intervention : state.interventions) {
        if (excess > 0 && !intervention.live()) {
            excess -= 1;
            continue;
        }
        kept.push_back(std::move(intervention));
    }
    state.interventions = std::move(kept);
}

// An expiry instant past the end of the clock stays at its end.
[[nodiscard]] Timestamp expiry_after(Timestamp now, Duration duration) {
    return Timestamp{checked_add(now.nanos(), duration.nanos())
                         .value_or(std::numeric_limits<std::int64_t>::max())};
}

// A held or relaxed intent was derived from an earlier window, but the current
// window decides who may still be named in it: a sender it shows as protected or
// collided leaves the list, and a clipped population proves nobody penalizable.
// Returns false when a sender-scoped intent has no provable sender left.
[[nodiscard]] bool keep_penalizable_senders(MitigationIntent& intent,
                                            const Classification& classification,
                                            const GovernorPolicy& policy) {
    if (intent.scope != MitigationScope::SenderSet) return true;
    if (classification.metrics.population_saturated &&
        policy.protection.refuse_sender_scope_when_population_saturated) {
        return false;
    }
    std::vector<SenderId> excluded;
    for (const auto& contribution : classification.contributions) {
        if (contribution.protected_obligation || contribution.collided) {
            excluded.push_back(contribution.identity.sender);
        }
    }
    std::sort(excluded.begin(), excluded.end());
    auto& senders = intent.penalized_senders;
    senders.erase(std::remove_if(senders.begin(), senders.end(),
                                 [&excluded](const SenderIdentity& identity) {
                                     return std::binary_search(excluded.begin(), excluded.end(),
                                                               identity.sender);
                                 }),
                  senders.end());
    return !senders.empty();
}

// The explanation names the queue its pressure figures come from: the most
// pressurized observation of this window, by the rule the detector uses.
void name_affected_queue(Explanation& explanation, const EvidenceBundle& bundle) {
    explanation.affected_queue = QueueId{};
    explanation.affected_resource = bundle.capacity.resource;
    if (const QueueObservation* worst = most_pressurized_queue(bundle); worst != nullptr) {
        explanation.affected_queue = worst->queue;
        explanation.affected_resource = worst->resource;
    }
}

}  // namespace

std::vector<const Intervention*> GovernorState::live_interventions() const {
    std::vector<const Intervention*> result;
    for (const auto& intervention : interventions) {
        if (intervention.live()) result.push_back(&intervention);
    }
    return result;
}

Status GovernorState::validate() const {
    if (history.size() > kMaxWindowHistory) {
        return fail(ErrorCode::CorruptState, "restored history exceeds the supported bound");
    }
    if (interventions.size() > kMaxInterventions) {
        return fail(ErrorCode::CorruptState, "restored intervention table exceeds the supported bound");
    }
    for (const auto& intervention : interventions) {
        if (!intervention.id.valid()) {
            return fail(ErrorCode::CorruptState, "restored intervention has an absent identity");
        }
        if (!intervention.intent.bounded) {
            return fail(ErrorCode::CorruptState, "restored intervention carries an unbounded intent");
        }
    }
    return ok_status();
}

Governor::Governor(GovernorConfig config) : config_(std::move(config)) {
    state_.destination = config_.destination;
    state_.destination_generation = config_.destination_generation;
    state_.policy = config_.policy.id;
    state_.policy_generation = config_.policy.generation;
    state_.epoch = config_.epoch;
    state_.boot = config_.boot;
    state_.next_intervention_generation = InterventionGeneration{1};
    state_.requires_revalidation = true;
}

Status Governor::configure_policy(const GovernorPolicy& policy, Timestamp now) {
    const Status validation = policy.validate();
    if (!validation) return validation;

    {
        const std::lock_guard<std::mutex> guard(mutex_);
        // Other content under an unchanged generation is a policy change too.
        const bool generation_changed = state_.policy_generation != policy.generation ||
                                        state_.policy != policy.id ||
                                        config_.policy.digest() != policy.digest();
        config_.policy = policy;
        state_.policy = policy.id;
        state_.policy_generation = policy.generation;
        if (generation_changed) {
            for (auto& intervention : state_.interventions) {
                if (!intervention.live()) continue;
                // A policy change invalidates live authority: interventions are
                // revalidated, never silently re-derived under the new policy.
                intervention.policy = policy.id;
                intervention.policy_generation = policy.generation;
                const Status moved = transition(intervention, InterventionState::Revalidating, now,
                                                "policy generation changed");
                if (!moved) {
                    intervention.state = InterventionState::Revalidating;
                    intervention.updated_at = now;
                }
            }
            state_.requires_revalidation = true;
            state_.generation = StateGeneration{state_.generation.value() + 1};
        }
    }
    return ok_status();
}

GovernorPolicy Governor::policy() const {
    const std::lock_guard<std::mutex> guard(mutex_);
    return config_.policy;
}

DestinationId Governor::destination() const {
    const std::lock_guard<std::mutex> guard(mutex_);
    return config_.destination;
}

Status Governor::bind_authority(EpochId epoch,
                                BootIncarnation boot,
                                WorkerId worker,
                                LeaseId lease,
                                Timestamp lease_expiry) {
    if (!epoch.valid()) return fail(ErrorCode::InvalidArgument, "epoch is absent");
    if (!boot.valid()) return fail(ErrorCode::InvalidArgument, "boot incarnation is absent");
    if (!worker.valid()) return fail(ErrorCode::InvalidArgument, "worker identity is absent");
    if (!lease.valid()) return fail(ErrorCode::InvalidArgument, "lease identity is absent");
    if (!lease_expiry.valid()) return fail(ErrorCode::InvalidArgument, "lease expiry is absent");

    const std::lock_guard<std::mutex> guard(mutex_);
    // Epochs only advance: an older one belongs to authority already superseded.
    if (config_.epoch.valid() && epoch < config_.epoch) {
        return fail(ErrorCode::StaleGeneration, "epoch is older than the bound authority");
    }
    config_.epoch = epoch;
    config_.boot = boot;
    config_.worker = worker;
    config_.lease = lease;
    config_.lease_expiry = lease_expiry;
    state_.epoch = epoch;
    state_.boot = boot;
    return ok_status();
}

Decision Governor::evaluate(const EvidenceBundle& bundle) {
    Decision decision;
    std::shared_ptr<const std::function<void(const Decision&)>> observer;
    {
        const std::lock_guard<std::mutex> guard(mutex_);
        decision = evaluate_locked(bundle);
        observer = observer_;
    }
    // The observer runs with no lock held: a progress callback can never
    // re-enter mutable governor state.
    if (observer && *observer) (*observer)(decision);
    return decision;
}

GovernorState Governor::snapshot_state() const {
    const std::lock_guard<std::mutex> guard(mutex_);
    return state_;
}

Status Governor::restore_state(const GovernorState& state) {
    const Status validation = state.validate();
    if (!validation) return validation;

    const std::lock_guard<std::mutex> guard(mutex_);
    if (config_.destination.valid() && state.destination.valid() && state.destination != config_.destination) {
        return fail(ErrorCode::CorruptState, "restored state belongs to a different destination");
    }
    // What this governor has already issued, accepted or been bound to is never
    // taken back by an older state: identities, evidence sequences and the
    // destination generation only move forward.
    const GovernorState prior = std::move(state_);
    state_ = state;
    state_.generation = std::max(state_.generation, prior.generation);
    state_.destination_generation = std::max(state_.destination_generation, prior.destination_generation);
    state_.next_intervention_generation =
        std::max(state_.next_intervention_generation, prior.next_intervention_generation);
    for (const auto& intervention : state_.interventions) {
        const std::uint64_t following = saturating_add(intervention.id.value(), 1);
        state_.next_intervention_generation =
            std::max(state_.next_intervention_generation, InterventionGeneration{following});
    }
    if (prior.last_sequence_boot.valid()) {
        const bool same_source = prior.last_sequence_boot == state.last_sequence_boot;
        state_.last_sequence_boot = prior.last_sequence_boot;
        for (std::size_t index = 0; index < kEvidenceClassCount; ++index) {
            state_.last_sequence[index] =
                same_source ? std::max(prior.last_sequence[index], state.last_sequence[index])
                            : prior.last_sequence[index];
        }
    }
    // Durable state never restores liveness, authority, freshness or leases.
    // The live binding is cleared as well, so a restored governor refuses every
    // decision until bind_authority re-establishes authority from the
    // coordinator.
    config_.epoch = EpochId{};
    config_.boot = BootIncarnation{};
    config_.worker = WorkerId{};
    config_.lease = LeaseId{};
    config_.lease_expiry = Timestamp{};
    state_.epoch = EpochId{};
    state_.boot = BootIncarnation{};
    state_.recovery.reset();
    state_.incident_streak = 0;
    state_.clean_streak = 0;
    state_.lower_streak = 0;
    state_.requires_revalidation = true;
    state_.restored_from_durable = true;
    state_.restore_count += 1;
    for (auto& intervention : state_.interventions) {
        if (!intervention.live()) continue;
        if (intervention.state != InterventionState::Revalidating) {
            intervention.state = InterventionState::Revalidating;
        }
        intervention.updated_at = state_.last_evaluation;
    }
    state_.generation = StateGeneration{state_.generation.value() + 1};
    return ok_status();
}

void Governor::reset() {
    const std::lock_guard<std::mutex> guard(mutex_);
    // The state generation advances and issued identities are not used again: a
    // fresh incident after a reset is a new intervention.
    const StateGeneration following{state_.generation.value() + 1};
    const InterventionGeneration next_intervention = state_.next_intervention_generation;
    state_ = GovernorState{};
    state_.generation = following;
    state_.destination = config_.destination;
    state_.destination_generation = config_.destination_generation;
    state_.policy = config_.policy.id;
    state_.policy_generation = config_.policy.generation;
    state_.epoch = config_.epoch;
    state_.boot = config_.boot;
    state_.next_intervention_generation = next_intervention;
    state_.requires_revalidation = true;
    accepting_ = true;
}

std::vector<Intervention> Governor::interventions() const {
    const std::lock_guard<std::mutex> guard(mutex_);
    return state_.interventions;
}

Status Governor::retire(InterventionId id, Timestamp now, std::string reason) {
    const std::lock_guard<std::mutex> guard(mutex_);
    for (auto& intervention : state_.interventions) {
        if (intervention.id != id) continue;
        if (is_terminal_state(intervention.state)) {
            return fail(ErrorCode::IllegalTransition, "intervention is already terminal");
        }
        const Status moved = transition(intervention, InterventionState::Retired, now, std::move(reason));
        if (!moved) return moved;
        state_.generation = StateGeneration{state_.generation.value() + 1};
        return ok_status();
    }
    return fail(ErrorCode::NotFound, "no such intervention");
}

Status Governor::shutdown(Timestamp now, std::size_t& retired_count) {
    const std::lock_guard<std::mutex> guard(mutex_);
    accepting_ = false;
    retired_count = 0;
    for (auto& intervention : state_.interventions) {
        if (!intervention.live()) continue;
        // Every live state can legally reach Retired; the forced assignment is
        // a deliberate shutdown path, not a silent state corruption.
        const Status moved = transition(intervention, InterventionState::Retired, now, "governor shutdown");
        if (!moved) {
            intervention.state = InterventionState::Retired;
            intervention.updated_at = now;
        }
        retired_count += 1;
    }
    state_.recovery.reset();
    state_.incident_streak = 0;
    state_.clean_streak = 0;
    state_.lower_streak = 0;
    state_.generation = StateGeneration{state_.generation.value() + 1};
    return ok_status();
}

void Governor::set_decision_observer(std::function<void(const Decision&)> observer) {
    auto replacement = std::make_shared<const std::function<void(const Decision&)>>(std::move(observer));
    {
        const std::lock_guard<std::mutex> guard(mutex_);
        observer_.swap(replacement);
    }
    // The previous observer is released here, outside the lock: what it captured
    // may run user code when it is destroyed.
}

std::size_t Governor::max_history() const {
    const std::lock_guard<std::mutex> guard(mutex_);
    return config_.max_history;
}

Decision Governor::evaluate_locked(const EvidenceBundle& bundle) {
    Decision decision{};
    const Timestamp now = bundle.now.valid() ? bundle.now : state_.last_evaluation;
    decision.decided_at = now;
    decision.event = bundle.event;
    decision.event_generation = bundle.event_generation;
    decision.destination = bundle.destination;
    decision.destination_generation = bundle.destination_generation;
    decision.window = bundle.window;
    decision.window_generation = bundle.window_generation;
    decision.policy = config_.policy.id;
    decision.policy_generation = config_.policy.generation;
    decision.epoch = config_.epoch;
    decision.boot = config_.boot;
    decision.worker = config_.worker;
    decision.lease = config_.lease;

    const auto refuse = [&](RefusalReason reason, std::string detail) {
        decision.outcome = DecisionOutcome::Refused;
        decision.refusal = reason;
        decision.refusal_detail = std::move(detail);
        decision.kind = IncidentKind::Unknown;
        decision.severity = Severity::None;
        decision.authority.refusal = reason;
        decision.authority.refusal_detail = decision.refusal_detail;
        decision.authority.intervention_authorized = false;
        state_.refusal_count += 1;
        state_.generation = StateGeneration{state_.generation.value() + 1};
        decision.state_generation = state_.generation;
        decision.explanation = build_explanation(decision, config_.max_contributions_in_decision);
        return decision;
    };

    if (!accepting_) {
        return refuse(RefusalReason::PolicyDisabled, "governor is shut down and no longer accepts work");
    }
    // No decision is authoritative until authority has been explicitly bound.
    // A restored governor starts unbound; durable state never restores it.
    if (!config_.epoch.valid() || !config_.boot.valid() || !config_.lease.valid()) {
        return refuse(RefusalReason::LeaseMissing,
                      "governor holds no bound authority; bind_authority must be called first");
    }
    if (!bundle.structurally_valid()) {
        return refuse(RefusalReason::MalformedBundle, "evidence bundle failed structural validation");
    }
    // Without a configured destination the first accepted window binds one: all
    // retained state describes a single destination.
    const DestinationId bound_destination =
        config_.destination.valid() ? config_.destination : state_.destination;
    if (bound_destination.valid() && bundle.destination != bound_destination) {
        return refuse(RefusalReason::DestinationMismatch, "evidence is bound to a different destination");
    }
    if (config_.epoch.valid() && (!bundle.epoch.valid() || bundle.epoch != config_.epoch)) {
        return refuse(RefusalReason::EpochMismatch, "evidence epoch does not match the bound authority");
    }
    if (config_.boot.valid() && (!bundle.boot.valid() || bundle.boot != config_.boot)) {
        return refuse(RefusalReason::BootMismatch, "evidence boot incarnation does not match this incarnation");
    }
    if (config_.worker.valid() && (!bundle.worker.valid() || bundle.worker != config_.worker)) {
        return refuse(RefusalReason::EpochMismatch, "evidence was produced by a different worker");
    }
    if (config_.lease.valid() && (!bundle.lease.valid() || bundle.lease != config_.lease)) {
        return refuse(RefusalReason::LeaseMissing, "evidence lease does not match the bound lease");
    }

    // From here on the window carries the bound authority, so its instant counts:
    // an intervention whose binding or horizon has lapsed is fenced even when the
    // window itself is refused below.
    FenceContext fence{};
    fence.epoch = config_.epoch;
    fence.boot = config_.boot;
    fence.worker = config_.worker;
    fence.lease = config_.lease;
    fence.now = now;
    fence.lease_expiry = config_.lease_expiry;
    RefusalReason fenced_reason = RefusalReason::None;
    std::string fenced_detail;
    const auto fence_lapsed = [&]() {
        bool fenced = false;
        for (auto& intervention : state_.interventions) {
            RefusalReason reason = RefusalReason::None;
            std::string detail;
            if (!intervention.live() || !is_fenced(intervention, fence, reason, detail)) continue;
            const Status moved = transition(intervention, InterventionState::Fenced, now, detail);
            if (!moved) {
                intervention.state = InterventionState::Fenced;
                intervention.updated_at = now;
            }
            state_.requires_revalidation = true;
            if (fenced) continue;
            fenced = true;
            fenced_reason = reason;
            fenced_detail = std::move(detail);
            decision.intervention = intervention.id;
            decision.intervention_state = intervention.state;
        }
        return fenced;
    };

    if (config_.lease_expiry.valid() && now.valid() && now > config_.lease_expiry) {
        static_cast<void>(fence_lapsed());
        return refuse(RefusalReason::LeaseExpired, "authority lease expired before this evaluation");
    }
    if (state_.destination_generation.valid() && bundle.destination_generation.valid() &&
        bundle.destination_generation < state_.destination_generation) {
        return refuse(RefusalReason::StaleEvidence, "destination generation regressed");
    }
    if (bundle.policy_stamp.state == EvidenceState::Contradictory) {
        return refuse(RefusalReason::PolicyGenerationMismatch, "policy evidence is contradictory");
    }

    // Evidence ordering is only meaningful inside one source incarnation: a
    // restarted worker legitimately restarts its per-class sequence space, and
    // the epoch/lease binding already fences the previous incarnation.
    const bool same_source_incarnation =
        state_.last_sequence_boot.valid() && bundle.boot.valid() && state_.last_sequence_boot == bundle.boot;
    static const std::array<std::uint64_t, kEvidenceClassCount> kNoSequences{};
    const auto& reference_sequences = same_source_incarnation ? state_.last_sequence : kNoSequences;
    const AuthorityCheck check = check_authority(bundle, config_.policy, reference_sequences);
    decision.authority.classes = check.classes;
    decision.authority.policy_enabled = config_.policy.enabled;
    decision.authority.policy_generation_bound = bundle.policy_stamp.state == EvidenceState::Present ||
                                                 bundle.policy_stamp.state == EvidenceState::Unknown;
    decision.authority.event_bound = bundle.event.valid() && bundle.event_generation.valid();
    decision.authority.destination_bound = bundle.destination.valid() && bundle.destination_generation.valid();
    decision.authority.window_bound = bundle.window.valid() && bundle.window_generation.valid();
    decision.authority.epoch_bound = bundle.epoch.valid() && bundle.epoch == config_.epoch;
    decision.authority.boot_bound = bundle.boot.valid() && bundle.boot == config_.boot;
    decision.authority.lease_bound = bundle.lease.valid() && bundle.lease == config_.lease;
    decision.authority.provenance_bound = bundle.provenance_stamp.state == EvidenceState::Present &&
                                          bundle.provenance_stamp.provenance.valid();
    decision.authority.recovery_policy_present = config_.policy.recovery.enabled;
    if (check.reason != RefusalReason::None) {
        static_cast<void>(fence_lapsed());
        return refuse(check.reason, check.detail);
    }

    // Evidence passed validation: advance the accepted sequences so a later
    // replayed frame from the same incarnation is refused as reordered.
    if (!same_source_incarnation) {
        state_.last_sequence.fill(0);
        state_.last_sequence_boot = bundle.boot;
    }
    for (std::size_t index = 0; index < kEvidenceClassCount; ++index) {
        const EvidenceStamp* stamp = nullptr;
        switch (static_cast<EvidenceClass>(index)) {
            case EvidenceClass::FanIn: stamp = &bundle.fan_in_stamp; break;
            case EvidenceClass::ArrivalTiming: stamp = &bundle.timing_stamp; break;
            case EvidenceClass::AggregateRate: stamp = &bundle.rate_stamp; break;
            case EvidenceClass::Destination:
            case EvidenceClass::Capacity: stamp = &bundle.capacity_stamp; break;
            case EvidenceClass::Queue: stamp = &bundle.queue_stamp; break;
            case EvidenceClass::Service: stamp = &bundle.service_stamp; break;
            case EvidenceClass::Provenance: stamp = &bundle.provenance_stamp; break;
        }
        if (stamp != nullptr && stamp->sequence > state_.last_sequence[index]) {
            state_.last_sequence[index] = stamp->sequence;
        }
    }
    if (!state_.destination.valid()) state_.destination = bundle.destination;
    if (bundle.destination_generation > state_.destination_generation) {
        state_.destination_generation = bundle.destination_generation;
    }

    const auto collisions = detect_collisions(bundle);

    Intervention* live = find_live(state_.interventions);
    ClassificationContext context{};
    context.prior_kind = state_.history.empty() ? IncidentKind::Unknown : state_.history.back().kind;
    context.incident_streak = state_.incident_streak;
    context.clean_streak = state_.clean_streak;
    context.lower_streak = state_.lower_streak;

    Classification classification = classify(bundle, config_.policy, collisions, context);
    // With a live intervention in place, a return to ordinary traffic is a
    // recovery: the recovery policy, not the classifier, governs relaxation.
    // Hysteresis still wins: while the classifier is holding a de-escalation
    // the window stays classified as an incident and nothing relaxes.
    if (live != nullptr && classification.authoritative && !classification.hysteresis_held &&
        !is_incident_kind(classification.kind)) {
        classification.kind = IncidentKind::Recovery;
    }
    decision.kind = classification.kind;
    decision.severity = classification.severity;
    decision.metrics = classification.metrics;
    decision.synchronization = classification.synchronization;
    decision.contributions = classification.contributions;
    if (decision.contributions.size() > config_.max_contributions_in_decision) {
        decision.contributions.resize(config_.max_contributions_in_decision);
    }
    decision.authority.population_saturated = classification.metrics.population_saturated;
    decision.authority.identity_collision_present = classification.metrics.collided_senders > 0;

    // Streak accounting drives hysteresis and recovery dwell.
    state_.lower_streak = classification.lower_streak;
    if (is_incident_kind(classification.instantaneous_kind)) {
        state_.incident_streak = std::min<std::uint32_t>(
            state_.incident_streak + 1, config_.policy.hysteresis.max_incident_windows);
        state_.clean_streak = 0;
        state_.recovery.reset();
    } else {
        state_.clean_streak = std::min<std::uint32_t>(
            state_.clean_streak + 1, config_.policy.hysteresis.max_clean_windows);
        state_.incident_streak = 0;
        if (live != nullptr) {
            state_.recovery.tracking = true;
            if (!state_.recovery.since.valid()) state_.recovery.since = now;
            state_.recovery.clean_windows = state_.clean_streak;
            state_.recovery.drops_during_recovery =
                saturating_add(state_.recovery.drops_during_recovery, classification.metrics.drop_events);
            // The checked state, not the declared one: stale capacity evidence
            // revalidates nothing.
            state_.recovery.capacity_revalidated =
                check.classes[static_cast<std::size_t>(EvidenceClass::Capacity)] == EvidenceState::Present;
        }
    }

    if (live != nullptr) {
        // Expiry is a revalidation boundary, never a silent relaxation: a lapsed
        // horizon fences like a lapsed binding.
        if (fence_lapsed()) {
            decision.outcome = DecisionOutcome::InterventionFenced;
            decision.refusal = fenced_reason;
            decision.refusal_detail = std::move(fenced_detail);
            decision.authority.intervention_authorized = false;
            decision.authority.refusal = decision.refusal;
            decision.authority.refusal_detail = decision.refusal_detail;
            state_.generation = StateGeneration{state_.generation.value() + 1};
            decision.state_generation = state_.generation;
            state_.last_evaluation = now;
            state_.evaluation_count += 1;
            decision.explanation = build_explanation(decision, config_.max_contributions_in_decision);
            name_affected_queue(decision.explanation, bundle);
            return decision;
        }
    }

    // The window authorizes nothing; a live intervention stays exactly as it is.
    const auto hold_back = [&](RefusalReason reason, std::string detail) {
        decision.outcome = DecisionOutcome::NoAction;
        decision.refusal = reason;
        decision.refusal_detail = std::move(detail);
        decision.authority.intervention_authorized = false;
        decision.authority.refusal = reason;
        decision.authority.refusal_detail = decision.refusal_detail;
        decision.intent = MitigationIntent{};
        if (live != nullptr) {
            decision.intervention = live->id;
            decision.intervention_state = live->state;
            decision.intent.intervention = live->id;
            decision.intent.generation = live->generation;
        }
    };
    static constexpr const char* kNoProvableSender =
        "no sender named by the intervention is provably penalizable in this window; it is not renewed";

    // Hysteresis holds a live intervention at its current magnitude. Recomputing
    // the intent from a window the classifier does not yet trust is exactly the
    // oscillation the dwell rule exists to prevent.
    bool hysteresis_hold = false;
    if (live != nullptr && classification.hysteresis_held && classification.authoritative &&
        is_incident_kind(classification.kind) &&
        (live->state == InterventionState::Active || live->state == InterventionState::Relaxing)) {
        hysteresis_hold = true;
        MitigationIntent held = live->intent;
        if (keep_penalizable_senders(held, classification, config_.policy)) {
            held.continues_prior = true;
            held.relaxes_prior = false;
            held.expires_at = expiry_after(now, held.duration);
            live->intent = std::move(held);
            live->expires_at = live->intent.expires_at;
            live->updated_at = now;
            live->continue_steps += 1;
            decision.outcome = DecisionOutcome::InterventionContinued;
            decision.intervention = live->id;
            decision.intervention_state = live->state;
            decision.intent = live->intent;
            decision.authority.intervention_authorized = true;
            decision.authority.refusal = RefusalReason::None;
            decision.authority.refusal_detail.clear();
            decision.authority.classes = check.classes;
            decision.authority.recovery_policy_present = config_.policy.recovery.enabled;
            decision.authority.clamped = live->intent.clamped;
            decision.explanation.notes.emplace_back(
                "de-escalation held by hysteresis: intervention magnitude is unchanged");
        } else {
            hold_back(RefusalReason::NoMitigablePopulation, kNoProvableSender);
        }
    } else if (is_incident_kind(classification.kind) && !is_incident_kind(classification.instantaneous_kind)) {
        // Hysteresis only holds what is already in force. The window itself shows
        // no incident, so it neither issues an intervention nor revalidates one.
        hysteresis_hold = true;
        hold_back(RefusalReason::NoIncident,
                  "the incident classification is only held by hysteresis: this window shows no incident");
    }

    RecoveryVerdict recovery_verdict{};
    if (classification.kind == IncidentKind::Recovery && live != nullptr) {
        FanInMetrics band = classification.metrics;
        // Demand that no longer arrives synchronized is ordinary many-to-one
        // traffic at any rate; the offered-rate band applies to a population that
        // is still synchronized.
        if (!classification.synchronization.synchronized) band.oversubscription_bp = BasisPoints{0};
        recovery_verdict = evaluate_recovery(config_.policy.recovery, state_.recovery, band,
                                             config_.policy.recovery.enabled, now);
    }

    SynthesisRequest request{};
    request.bundle = &bundle;
    request.policy = &config_.policy;
    request.classification = &classification;
    request.check = check;
    request.issued_at = now;
    request.prior = live != nullptr ? &live->intent : nullptr;
    request.recovery_relaxation_permitted = recovery_verdict.relax;
    request.recovery_step_bp = recovery_verdict.step_bp;

    if (live == nullptr) {
        // A new intervention always receives a fresh identity and generation.
        request.intervention = InterventionId{state_.next_intervention_generation.value()};
        request.generation = state_.next_intervention_generation;
    } else {
        request.intervention = live->id;
        request.generation = live->generation;
    }

    if (!hysteresis_hold) {
        SynthesisResult synthesis = synthesize(request);
        if (synthesis.authority.intervention_authorized) {
            synthesis.authority.refusal = RefusalReason::None;
            synthesis.authority.refusal_detail.clear();
        }
        decision.authority = synthesis.authority;
        decision.intent = synthesis.intent;
        decision.authority.classes = check.classes;

        for (const auto& note : synthesis.notes) {
            if (decision.explanation.notes.size() >= config_.max_notes) break;
            decision.explanation.notes.push_back(note);
        }

        const bool wants_bounded_action = classification.kind == IncidentKind::SynchronizedIncastRisk ||
                                          classification.kind == IncidentKind::ActiveIncast;

        if (wants_bounded_action && synthesis.authority.intervention_authorized && synthesis.intent.active()) {
            if (live == nullptr && state_.next_intervention_generation.value() ==
                                       std::numeric_limits<std::uint64_t>::max()) {
                // The identity after the last one would be the absent identity.
                hold_back(RefusalReason::BoundsExceeded, "intervention identities are exhausted");
            } else if (live == nullptr) {
                Intervention created{};
                created.id = synthesis.intent.intervention;
                created.generation = synthesis.intent.generation;
                created.destination = bundle.destination;
                created.destination_generation = bundle.destination_generation;
                created.window = bundle.window;
                created.window_generation = bundle.window_generation;
                created.epoch = bundle.epoch;
                created.boot = bundle.boot;
                created.worker = bundle.worker;
                created.lease = bundle.lease;
                created.policy = config_.policy.id;
                created.policy_generation = config_.policy.generation;
                created.created_at = now;
                created.updated_at = now;
                created.expires_at = synthesis.intent.expires_at;
                created.applied_reduction_bp = synthesis.intent.reduction_bp;
                created.intent = synthesis.intent;
                created.state = InterventionState::Proposed;
                static_cast<void>(transition(created, InterventionState::Authorized, now, {}));
                static_cast<void>(transition(created, InterventionState::Active, now, {}));
                created.state = InterventionState::Active;
                state_.interventions.push_back(created);
                state_.next_intervention_generation =
                    InterventionGeneration{state_.next_intervention_generation.value() + 1};
                state_.intervention_count += 1;
                decision.outcome = DecisionOutcome::InterventionIssued;
                decision.intervention = created.id;
                decision.intervention_state = created.state;
                decision.intent = created.intent;
            } else {
                const bool revalidating = live->state == InterventionState::Revalidating;
                const bool relaxing = live->state == InterventionState::Relaxing;
                if (revalidating) {
                    static_cast<void>(transition(*live, InterventionState::Active, now, "revalidated"));
                    live->state = InterventionState::Active;
                    live->generation = InterventionGeneration{live->generation.value() + 1};
                    live->policy = config_.policy.id;
                    live->policy_generation = config_.policy.generation;
                } else if (relaxing) {
                    static_cast<void>(transition(*live, InterventionState::Active, now, "re-escalated"));
                    live->state = InterventionState::Active;
                }
                live->intent = synthesis.intent;
                live->intent.generation = live->generation;
                live->applied_reduction_bp = synthesis.intent.reduction_bp;
                live->expires_at = synthesis.intent.expires_at;
                live->updated_at = now;
                live->continue_steps += 1;
                decision.outcome = DecisionOutcome::InterventionContinued;
                decision.intervention = live->id;
                decision.intervention_state = live->state;
                decision.intent = live->intent;
            }
        } else if (classification.kind == IncidentKind::Recovery && live != nullptr) {
            if (config_.policy.recovery.enabled && !recovery_verdict.relax) {
                hold_back(recovery_verdict.reason, recovery_verdict.detail);
            } else if (synthesis.authority.intervention_authorized &&
                       live->state == InterventionState::Revalidating) {
                // Only an incident revalidates: an intervention that is waiting for
                // revalidation is ended here, not relaxed as if it were in force.
                static_cast<void>(transition(*live, InterventionState::Retired, now,
                                             "revalidation found no incident"));
                hold_back(RefusalReason::NoIncident, "revalidation found no incident");
                decision.outcome = DecisionOutcome::InterventionRetired;
            } else if (synthesis.authority.intervention_authorized && synthesis.intent.active() &&
                       !keep_penalizable_senders(synthesis.intent, classification, config_.policy)) {
                hold_back(RefusalReason::NoMitigablePopulation, kNoProvableSender);
            } else if (synthesis.authority.intervention_authorized) {
                decision.intent = synthesis.intent;
                if (!synthesis.intent.active()) {
                    static_cast<void>(transition(*live, InterventionState::Relaxing, now, "recovery retired"));
                    live->state = InterventionState::Relaxing;
                    static_cast<void>(transition(*live, InterventionState::Retired, now, "recovery complete"));
                    live->state = InterventionState::Retired;
                    live->updated_at = now;
                    live->intent = synthesis.intent;
                    decision.outcome = DecisionOutcome::InterventionRetired;
                } else {
                    if (live->state == InterventionState::Active) {
                        static_cast<void>(transition(*live, InterventionState::Relaxing, now, "recovery step"));
                        live->state = InterventionState::Relaxing;
                    }
                    live->intent = synthesis.intent;
                    live->applied_reduction_bp = synthesis.intent.reduction_bp;
                    live->expires_at = synthesis.intent.expires_at;
                    live->updated_at = now;
                    decision.outcome = DecisionOutcome::InterventionRelaxed;
                }
                decision.intervention = live->id;
                decision.intervention_state = live->state;
            } else {
                decision.outcome = DecisionOutcome::NoAction;
                decision.refusal = synthesis.authority.refusal;
                decision.refusal_detail = synthesis.authority.refusal_detail;
                decision.intervention = live->id;
                decision.intervention_state = live->state;
            }
        } else {
            decision.outcome = DecisionOutcome::NoAction;
            decision.refusal = synthesis.authority.refusal;
            decision.refusal_detail = synthesis.authority.refusal_detail;
            if (live != nullptr) {
                decision.intervention = live->id;
                decision.intervention_state = live->state;
            } else {
                // Nothing was issued, so the prepared identity names nothing.
                decision.intent.intervention = InterventionId{};
                decision.intent.generation = InterventionGeneration{};
            }
        }
    }  // !hysteresis_hold

    WindowRecord record{};
    record.window = bundle.window;
    record.window_generation = bundle.window_generation;
    record.start = bundle.window_start;
    record.end = bundle.window_end;
    record.kind = classification.kind;
    record.severity = classification.severity;
    record.oversubscription_bp = classification.metrics.oversubscription_bp;
    record.queue_pressure_bp = classification.metrics.queue_pressure_bp;
    record.active_senders = classification.metrics.active_senders;
    record.authoritative = classification.authoritative;
    state_.history.push_back(record);
    trim_history(state_, config_.max_history);

    state_.last_evaluation = now;
    state_.evaluation_count += 1;
    state_.generation = StateGeneration{state_.generation.value() + 1};
    state_.requires_revalidation = false;
    for (const auto& intervention : state_.interventions) {
        if (intervention.state == InterventionState::Revalidating) {
            state_.requires_revalidation = true;
            break;
        }
    }
    decision.state_generation = state_.generation;
    trim_interventions(state_);

    for (const auto& note : classification.notes) {
        if (decision.explanation.notes.size() >= config_.max_notes) break;
        decision.explanation.notes.push_back(note);
    }
    decision.explanation = build_explanation(decision, classification.contributions,
                                             config_.max_contributions_in_decision);
    name_affected_queue(decision.explanation, bundle);
    return decision;
}

}  // namespace incast
