// Incast Governor - bounded mitigation intent synthesis.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include "incast/mitigate.hpp"

#include <algorithm>
#include <string>
#include <unordered_set>

namespace incast {
namespace {

[[nodiscard]] std::uint32_t clamp_bp(std::uint64_t value, std::uint32_t low, std::uint32_t high) {
    if (high < low) high = low;
    if (value < low) return low;
    if (value > high) return high;
    return static_cast<std::uint32_t>(value);
}

[[nodiscard]] std::uint64_t apply_bp(std::uint64_t amount, std::uint64_t basis_points) {
    return scaled_quotient(amount, basis_points, 10000ULL);
}

// The smallest reduction, in basis points of the offer, that removes at least
// the required amount.
[[nodiscard]] std::uint64_t reduction_needed_bp(std::uint64_t required, std::uint64_t offer) {
    const std::uint64_t rounded_down = scaled_quotient(required, 10000ULL, offer);
    return apply_bp(offer, rounded_down) < required ? saturating_add(rounded_down, 1) : rounded_down;
}

[[nodiscard]] std::int64_t clamp_nanos(std::int64_t value, std::int64_t low, std::int64_t high) {
    if (high < low) high = low;
    return value < low ? low : (value > high ? high : value);
}

[[nodiscard]] std::int64_t severity_weight(Severity severity) {
    switch (severity) {
        case Severity::None: return 0;
        case Severity::Advisory: return 1;
        case Severity::Elevated: return 2;
        case Severity::Severe: return 3;
        case Severity::Critical: return 4;
    }
    return 0;
}

[[nodiscard]] std::string describe_refusal(RefusalReason reason, const std::string& detail) {
    std::string text(to_string(reason));
    if (!detail.empty()) {
        text.append(": ");
        text.append(detail);
    }
    return text;
}

// True while an earlier intent still applies: the same epoch, boot, lease and
// policy, and not past its horizon. Anything else has to be revalidated and is
// derived from the present evidence alone.
[[nodiscard]] bool in_force(const MitigationIntent* prior, const MitigationIntent& bound, Timestamp now) {
    return prior != nullptr && prior->active() && !prior->expired_at(now) && prior->epoch == bound.epoch &&
           prior->boot == bound.boot && prior->lease == bound.lease && prior->policy == bound.policy &&
           prior->policy_generation == bound.policy_generation;
}

}  // namespace

std::size_t AuthorityVector::authoritative_class_count() const noexcept {
    std::size_t count = 0;
    for (const auto state : classes) {
        if (state == EvidenceState::Present) count += 1;
    }
    return count;
}

std::string AuthorityVector::summary() const {
    std::string text;
    text.reserve(256);
    text.append("authorized=");
    text.append(intervention_authorized ? "true" : "false");
    text.append(" refusal=");
    text.append(to_string(refusal));
    text.append(" classes=");
    for (std::size_t index = 0; index < kEvidenceClassCount; ++index) {
        if (index != 0) text.push_back(',');
        text.append(to_string(static_cast<EvidenceClass>(index)));
        text.push_back('=');
        text.append(to_string(classes[index]));
    }
    text.append(" bindings=");
    text.append(policy_enabled ? "P" : "-");
    text.append(event_bound ? "E" : "-");
    text.append(destination_bound ? "D" : "-");
    text.append(window_bound ? "W" : "-");
    text.append(epoch_bound ? "X" : "-");
    text.append(boot_bound ? "B" : "-");
    text.append(lease_bound ? "L" : "-");
    text.append(provenance_bound ? "V" : "-");
    if (population_saturated) text.append(" population=saturated");
    if (identity_collision_present) text.append(" identity_collision=true");
    if (!protected_floor_preserved) text.append(" protected_floor=violated");
    if (clamped) text.append(" clamped=true");
    return text;
}

bool clamp_to_bounds(MitigationIntent& intent, const MitigationBounds& bounds) noexcept {
    bool clamped = false;
    if (intent.reduction_bp.value() > bounds.max_reduction_bp) {
        intent.reduction_bp = BasisPoints{bounds.max_reduction_bp};
        clamped = true;
    }
    if (intent.admission_reduction_bp.value() > bounds.max_admission_reduction_bp) {
        intent.admission_reduction_bp = BasisPoints{bounds.max_admission_reduction_bp};
        clamped = true;
    }
    if (intent.headroom_bytes.count() > bounds.max_headroom_bytes.count()) {
        intent.headroom_bytes = bounds.max_headroom_bytes;
        clamped = true;
    }
    if (intent.stagger_slots > bounds.max_stagger_slots) {
        intent.stagger_slots = bounds.max_stagger_slots;
        clamped = true;
    }
    if (intent.penalized_senders.size() > bounds.max_penalized_senders) {
        intent.penalized_senders.resize(bounds.max_penalized_senders);
        clamped = true;
    }
    if (intent.duration.nanos() < bounds.min_duration.nanos()) {
        intent.duration = bounds.min_duration;
        clamped = true;
    }
    if (intent.duration.nanos() > bounds.max_duration.nanos()) {
        intent.duration = bounds.max_duration;
        clamped = true;
    }
    intent.clamped = intent.clamped || clamped;
    intent.bounded = true;
    return clamped;
}

SynthesisResult synthesize(const SynthesisRequest& request) {
    SynthesisResult result{};

    if (request.bundle == nullptr || request.policy == nullptr || request.classification == nullptr) {
        result.authority.refusal = RefusalReason::MalformedBundle;
        result.authority.refusal_detail.assign("synthesis request is incomplete");
        result.notes.emplace_back("synthesis refused: incomplete request");
        return result;
    }

    const EvidenceBundle& bundle = *request.bundle;
    const GovernorPolicy& policy = *request.policy;
    const Classification& classification = *request.classification;

    AuthorityVector& authority = result.authority;
    authority.classes = request.check.classes;
    authority.policy_enabled = policy.enabled;
    authority.policy_generation_bound = bundle.policy_stamp.state == EvidenceState::Present ||
                                        bundle.policy_stamp.state == EvidenceState::Unknown;
    authority.event_bound = bundle.event.valid() && bundle.event_generation.valid();
    authority.destination_bound = bundle.destination.valid() && bundle.destination_generation.valid();
    authority.window_bound = bundle.window.valid() && bundle.window_generation.valid();
    authority.epoch_bound = bundle.epoch.valid();
    authority.boot_bound = bundle.boot.valid();
    authority.lease_bound = bundle.lease.valid();
    authority.provenance_bound = bundle.provenance_stamp.state == EvidenceState::Present &&
                                 bundle.provenance_stamp.provenance.valid();
    authority.population_saturated = classification.metrics.population_saturated;
    authority.identity_collision_present = classification.metrics.collided_senders > 0;
    authority.recovery_policy_present = policy.recovery.enabled;

    MitigationIntent& intent = result.intent;
    // An intent is always bound to the evidence and the policy that authorize
    // it, also when it carries on the magnitude of an earlier one.
    const auto bind_intent = [&]() {
        intent.intervention = request.intervention;
        intent.generation = request.generation;
        intent.event = bundle.event;
        intent.event_generation = bundle.event_generation;
        intent.destination = bundle.destination;
        intent.destination_generation = bundle.destination_generation;
        intent.window = bundle.window;
        intent.window_generation = bundle.window_generation;
        intent.policy = policy.id;
        intent.policy_generation = policy.generation;
        intent.epoch = bundle.epoch;
        intent.boot = bundle.boot;
        intent.worker = bundle.worker;
        intent.lease = bundle.lease;
        intent.issued_at = request.issued_at.valid() ? request.issued_at : bundle.now;
    };
    bind_intent();
    if (const QueueObservation* worst = most_pressurized_queue(bundle); worst != nullptr) {
        // The affected queue is the one the detector measured.
        intent.queue = worst->queue;
        intent.resource = worst->resource;
    } else {
        intent.resource = bundle.capacity.resource;
    }
    intent.protected_offered = classification.metrics.protected_offered;
    intent.protected_floor = policy.protection.protected_floor_rate.bytes_per_second() != 0
                                 ? policy.protection.protected_floor_rate
                                 : bundle.capacity.protected_floor_rate;
    intent.resulting_offered = classification.metrics.aggregate_offered;

    if (request.check.reason != RefusalReason::None) {
        authority.intervention_authorized = false;
        authority.refusal = request.check.reason;
        authority.refusal_detail = request.check.detail;
        result.notes.push_back(describe_refusal(request.check.reason, request.check.detail));
        return result;
    }

    if (!policy.enabled) {
        authority.intervention_authorized = false;
        authority.refusal = RefusalReason::PolicyDisabled;
        authority.refusal_detail.assign("policy document is disabled");
        result.notes.emplace_back("no intervention: policy disabled");
        return result;
    }

    const IncidentKind kind = classification.kind;
    if (kind == IncidentKind::Unknown) {
        authority.intervention_authorized = false;
        authority.refusal = classification.refusal == RefusalReason::None ? RefusalReason::MissingEvidence
                                                                          : classification.refusal;
        authority.refusal_detail = classification.refusal_detail;
        result.notes.emplace_back("no intervention: incident classification is UNKNOWN");
        return result;
    }
    if (kind == IncidentKind::NoFanIn || kind == IncidentKind::OrdinaryManyToOne) {
        authority.intervention_authorized = false;
        authority.refusal = RefusalReason::NoIncident;
        authority.refusal_detail.assign(
            kind == IncidentKind::NoFanIn
                ? "observed demand is not many-to-one"
                : "many-to-one demand is not synchronized: incast mitigation is not authorized");
        result.notes.emplace_back("no intervention: synchronization not demonstrated");
        return result;
    }

    const auto& bounds = policy.bounds;
    const auto& metrics = classification.metrics;
    const bool sender_scope_allowed = !(metrics.population_saturated &&
                                        policy.protection.refuse_sender_scope_when_population_saturated);

    // Recovery: relaxation of a live intervention is only reachable through an
    // explicit recovery policy and an explicit recovery step.
    if (kind == IncidentKind::Recovery) {
        if (!policy.recovery.enabled) {
            authority.intervention_authorized = false;
            authority.refusal = RefusalReason::AwaitingRecoveryPolicy;
            authority.refusal_detail.assign("recovery policy is not enabled; intervention holds");
            result.notes.emplace_back("no relaxation: recovery policy is not enabled");
            return result;
        }
        if (request.prior == nullptr || !request.prior->active()) {
            authority.intervention_authorized = false;
            authority.refusal = RefusalReason::NoIncident;
            authority.refusal_detail.assign("no live intervention to relax");
            result.notes.emplace_back("no relaxation: no live intervention");
            return result;
        }
        if (!request.recovery_relaxation_permitted) {
            authority.intervention_authorized = false;
            authority.refusal = RefusalReason::AwaitingRecoveryPolicy;
            authority.refusal_detail.assign("recovery criteria are not satisfied; intervention holds");
            result.notes.emplace_back("no relaxation: recovery criteria are not satisfied");
            return result;
        }
        if (!sender_scope_allowed && !request.prior->penalized_senders.empty()) {
            // Neither a step that still names senders nor their release: the
            // intervention stays as it is and lapses at its horizon.
            intent = MitigationIntent{};
            authority.intervention_authorized = false;
            authority.refusal = RefusalReason::NoMitigablePopulation;
            authority.refusal_detail.assign(
                "a clipped population proves no sender penalizable; the intervention holds until its horizon");
            result.notes.emplace_back("no relaxation: sender-scoped penalization is not authorized");
            return result;
        }
        const std::uint32_t step = request.recovery_step_bp.value() != 0
                                       ? request.recovery_step_bp.value()
                                       : std::max<std::uint32_t>(bounds.min_reduction_bp,
                                                                 request.prior->reduction_bp.value() / 4);
        const std::uint32_t prior_reduction = request.prior->reduction_bp.value();
        if (prior_reduction <= step || prior_reduction - step < bounds.min_reduction_bp) {
            intent = *request.prior;
            bind_intent();
            intent.kind = MitigationKind::None;
            intent.scope = MitigationScope::None;
            intent.reduction_bp = BasisPoints{0};
            intent.admission_reduction_bp = BasisPoints{0};
            intent.aggregate_reduction_bp = BasisPoints{0};
            intent.required_reduction = Rate{};
            intent.achievable_reduction = Rate{};
            intent.resulting_offered = metrics.aggregate_offered;
            intent.headroom_bytes = Bytes{0};
            intent.stagger_slots = 0;
            intent.penalized_senders.clear();
            intent.affected_classes.clear();
            intent.relaxes_prior = true;
            intent.continues_prior = false;
            intent.duration = bounds.min_duration;
            intent.expires_at = saturating_after(intent.issued_at, intent.duration);
            intent.insufficient = false;
            intent.escalating = false;
            authority.intervention_authorized = true;
            authority.refusal = RefusalReason::None;
            authority.protected_floor_preserved = true;
            result.notes.emplace_back("recovery complete: intervention retired under the recovery policy");
            return result;
        }
        intent = *request.prior;
        bind_intent();
        intent.reduction_bp = BasisPoints{prior_reduction - step};
        intent.relaxes_prior = true;
        intent.continues_prior = true;
        authority.intervention_authorized = true;
        authority.refusal = RefusalReason::None;
        authority.protected_floor_preserved = true;
        static_cast<void>(clamp_to_bounds(intent, bounds));
        // The relaxed intent removes the matching part of what the earlier one did.
        const std::uint64_t offered = metrics.aggregate_offered.bytes_per_second();
        const std::uint64_t removed =
            std::min(offered, scaled_quotient(request.prior->achievable_reduction.bytes_per_second(),
                                              intent.reduction_bp.value(), prior_reduction));
        intent.achievable_reduction = Rate{removed};
        intent.resulting_offered = Rate{offered - removed};
        intent.aggregate_reduction_bp = ratio_bp(removed, offered);
        intent.expires_at = saturating_after(intent.issued_at, intent.duration);
        authority.clamped = intent.clamped;
        result.notes.emplace_back("recovery step applied: reduction relaxed under the recovery policy");
        return result;
    }

    // Risk and active incast both require a bounded reduction toward service capacity.
    const std::uint64_t aggregate = metrics.aggregate_offered.bytes_per_second();
    const std::uint64_t service = metrics.service_rate.bytes_per_second();
    const std::uint64_t relax_target = apply_bp(service, policy.recovery.relax_oversubscription_bp);
    std::uint64_t target = service;
    if (kind == IncidentKind::ActiveIncast && relax_target != 0 && relax_target < service) {
        target = relax_target;
    }
    std::uint64_t required = aggregate > target ? aggregate - target : 0;
    intent.required_reduction = Rate{required};

    std::uint64_t mitigable_offer = 0;
    std::vector<SenderIdentity> penalized;
    std::vector<ServiceClass> classes;
    if (sender_scope_allowed) {
        std::vector<const SenderContribution*> candidates;
        candidates.reserve(classification.contributions.size());
        for (const auto& contribution : classification.contributions) {
            if (contribution.mitigable) candidates.push_back(&contribution);
        }
        // The weakest classes carry the reduction first, each in rank order. A
        // stronger class is reached only when the weaker ones cannot supply it.
        std::stable_sort(candidates.begin(), candidates.end(),
                         [](const SenderContribution* a, const SenderContribution* b) {
                             return stronger_than(b->service, a->service);
                         });
        for (const SenderContribution* candidate : candidates) {
            const bool new_class = classes.empty() || classes.back() != candidate->service;
            if (new_class && !classes.empty() &&
                apply_bp(mitigable_offer, bounds.max_reduction_bp) >= required) {
                break;
            }
            if (penalized.size() >= bounds.max_penalized_senders) {
                intent.clamped = true;
                break;
            }
            if (new_class) classes.push_back(candidate->service);
            penalized.push_back(candidate->identity);
            mitigable_offer = saturating_add(mitigable_offer, candidate->offered_rate.bytes_per_second());
        }
    }

    std::uint32_t reduction_bp = 0;
    std::uint32_t admission_bp = 0;
    std::uint64_t achievable = 0;

    if (required == 0) {
        // Capacity is not exceeded but the queue is still collapsing: the
        // authorized action is structural (headroom and staggering), not rate.
        if (kind == IncidentKind::ActiveIncast) {
            intent.kind = MitigationKind::TemporaryHeadroomAdjustment;
            intent.scope = MitigationScope::Queue;
            const std::uint64_t headroom_needed =
                metrics.queue_capacity.count() > metrics.high_watermark.count()
                    ? metrics.queue_capacity.count() - metrics.high_watermark.count()
                    : metrics.queue_capacity.count() / 4;
            intent.headroom_bytes = Bytes{std::min<std::uint64_t>(headroom_needed,
                                                                  bounds.max_headroom_bytes.count())};
            intent.clamped = headroom_needed > bounds.max_headroom_bytes.count();
            // Staggering at queue scope names no sender, so nothing in it keeps
            // it away from protected or collided ones. It is requested only when
            // the population is known to hold none of them.
            if (sender_scope_allowed && metrics.protected_senders == 0 && metrics.collided_senders == 0) {
                intent.stagger_slots = clamp_bp(metrics.active_senders, 1, bounds.max_stagger_slots);
                intent.clamped = intent.clamped || metrics.active_senders > bounds.max_stagger_slots;
            }
            authority.intervention_authorized = true;
        } else {
            authority.intervention_authorized = false;
            authority.refusal = RefusalReason::NoIncident;
            authority.refusal_detail.assign("offered rate is already within the destination service rate");
            result.notes.emplace_back("no intervention: no reduction is required");
            return result;
        }
    } else if (sender_scope_allowed && mitigable_offer > 0) {
        const std::uint64_t needed_bp = reduction_needed_bp(required, mitigable_offer);
        reduction_bp = clamp_bp(needed_bp, bounds.min_reduction_bp, bounds.max_reduction_bp);
        intent.clamped = intent.clamped || needed_bp > reduction_bp;
        achievable = apply_bp(mitigable_offer, reduction_bp);
        intent.kind = kind == IncidentKind::ActiveIncast ? MitigationKind::PriorityAwareRateReduction
                                                         : MitigationKind::SenderStaggering;
        intent.scope = MitigationScope::SenderSet;
        intent.penalized_senders = std::move(penalized);
        intent.affected_classes = std::move(classes);
        intent.stagger_slots = intent.kind == MitigationKind::SenderStaggering
                                   ? clamp_bp(metrics.active_senders, 1, bounds.max_stagger_slots)
                                   : 0;
        authority.intervention_authorized = true;
    } else {
        // No provable per-sender scope: a saturated population cannot prove
        // which senders are protected, so only a destination-scoped bounded
        // admission reduction is authorized.
        //
        // A destination-wide reduction names no sender, so nothing in it keeps
        // it away from protected ones. It is therefore sized against the demand
        // that is not protected, and never above it: what it cannot remove from
        // there is left as residual demand, which is escalated or refused below
        // instead of being taken out of protected obligations.
        const std::uint64_t reducible = metrics.penalizable_offered.bytes_per_second();
        const std::uint64_t divisor = aggregate == 0 ? 1 : aggregate;
        const std::uint64_t wanted = std::min(required, reducible);
        const std::uint64_t ceiling_bp = scaled_quotient(reducible, 10000ULL, divisor);
        if (wanted != 0 && ceiling_bp != 0) {
            const std::uint64_t needed_bp = reduction_needed_bp(wanted, divisor);
            intent.clamped = needed_bp > bounds.max_admission_reduction_bp;
            admission_bp = clamp_bp(needed_bp, std::min<std::uint32_t>(bounds.min_reduction_bp,
                                                                       bounds.max_admission_reduction_bp),
                                    bounds.max_admission_reduction_bp);
            if (admission_bp > ceiling_bp) admission_bp = static_cast<std::uint32_t>(ceiling_bp);
        }
        achievable = std::min(apply_bp(aggregate, admission_bp), reducible);
        intent.kind = MitigationKind::TemporaryAdmissionReduction;
        intent.scope = MitigationScope::Destination;
        authority.intervention_authorized = true;
        result.notes.emplace_back(
            sender_scope_allowed ? "no mitigable per-sender population: destination-scoped action"
                                 : "population saturated: sender-scoped penalization is not authorized");
    }

    // An intervention in force relaxes only through a recovery step. While the
    // incident lasts, a smaller need does not weaken it: it keeps its magnitude,
    // for those of its senders that may still be named.
    const bool standing = in_force(request.prior, intent, bundle.now);
    if (standing) {
        const MitigationIntent& prior = *request.prior;
        std::vector<SenderIdentity> named;
        std::vector<ServiceClass> named_classes;
        std::uint64_t named_offer = 0;
        if (sender_scope_allowed && !prior.penalized_senders.empty()) {
            const std::unordered_set<SenderIdentity, SenderIdentityHash> earlier(
                prior.penalized_senders.begin(), prior.penalized_senders.end());
            for (const auto& contribution : classification.contributions) {
                if (contribution.protected_obligation || contribution.collided) continue;
                if (earlier.count(contribution.identity) == 0) continue;
                named.push_back(contribution.identity);
                named_offer = saturating_add(named_offer, contribution.offered_rate.bytes_per_second());
                if (std::find(named_classes.begin(), named_classes.end(), contribution.service) ==
                    named_classes.end()) {
                    named_classes.push_back(contribution.service);
                }
            }
        }
        const std::uint64_t reducible = metrics.penalizable_offered.bytes_per_second();
        const std::uint32_t kept_rate_bp = std::min(prior.reduction_bp.value(), bounds.max_reduction_bp);
        const std::uint32_t kept_admission_bp = static_cast<std::uint32_t>(std::min<std::uint64_t>(
            std::min(prior.admission_reduction_bp.value(), bounds.max_admission_reduction_bp),
            scaled_quotient(reducible, 10000ULL, aggregate)));
        const std::uint64_t by_rate = apply_bp(named_offer, kept_rate_bp);
        const std::uint64_t by_admission = apply_bp(aggregate, kept_admission_bp);
        if (by_rate > achievable && by_rate >= by_admission) {
            intent.kind = prior.kind;
            intent.scope = MitigationScope::SenderSet;
            intent.penalized_senders = std::move(named);
            intent.affected_classes = std::move(named_classes);
            intent.stagger_slots = std::min(prior.stagger_slots, bounds.max_stagger_slots);
            reduction_bp = kept_rate_bp;
            admission_bp = 0;
            achievable = by_rate;
        } else if (by_admission > achievable) {
            intent.kind = MitigationKind::TemporaryAdmissionReduction;
            intent.scope = MitigationScope::Destination;
            intent.penalized_senders.clear();
            intent.affected_classes.clear();
            intent.stagger_slots = 0;
            reduction_bp = 0;
            admission_bp = kept_admission_bp;
            achievable = by_admission;
        }
    }

    intent.reduction_bp = BasisPoints{reduction_bp};
    intent.admission_reduction_bp = BasisPoints{admission_bp};
    intent.achievable_reduction = Rate{achievable};
    intent.aggregate_reduction_bp = ratio_bp(achievable, aggregate);

    // Structural headroom relief accompanies active incast regardless of the
    // primary action, bounded by policy.
    if (kind == IncidentKind::ActiveIncast && intent.kind != MitigationKind::TemporaryHeadroomAdjustment) {
        const std::uint64_t headroom_ratio =
            ratio_bp(metrics.buffer_headroom.count(), bundle.capacity.buffer_capacity.count()).value();
        if (bundle.capacity.buffer_capacity.count() != 0 &&
            headroom_ratio < policy.pressure.headroom_warning_bp) {
            intent.headroom_bytes = Bytes{std::min<std::uint64_t>(bundle.capacity.buffer_capacity.count() / 4,
                                                                  bounds.max_headroom_bytes.count())};
            result.notes.emplace_back("buffer headroom relief included (bounded)");
        }
    }

    const std::int64_t weight = severity_weight(classification.severity);
    const std::int64_t span = bounds.max_duration.nanos() - bounds.min_duration.nanos();
    // Equal to min + span * weight / 4, without a product that could overflow.
    const std::int64_t derived =
        bounds.min_duration.nanos() + (span / 4) * weight + ((span % 4) * weight) / 4;
    intent.duration = Duration{clamp_nanos(derived, bounds.min_duration.nanos(), bounds.max_duration.nanos())};
    if (standing) {
        // The buffer relief and the horizon of what stands are not cut either.
        intent.headroom_bytes = std::max(
            intent.headroom_bytes, std::min(request.prior->headroom_bytes, bounds.max_headroom_bytes));
        intent.duration = std::max(intent.duration, std::min(request.prior->duration, bounds.max_duration));
    }

    intent.resulting_offered = Rate{aggregate >= achievable ? aggregate - achievable : 0};
    intent.continues_prior = request.prior != nullptr && request.prior->active();
    intent.relaxes_prior = false;

    // Residual demand that cannot be removed without penalizing protected
    // senders is escalated rather than absorbed by violating protection.
    const std::uint64_t residual = required > achievable ? required - achievable : 0;
    if (residual > 0) {
        intent.insufficient = true;
        const bool floor_conflict = metrics.protected_offered.positive() ||
                                    intent.protected_floor.bytes_per_second() != 0;
        if (floor_conflict && !policy.protection.escalate_instead_of_violating_floor) {
            authority.intervention_authorized = false;
            authority.refusal = RefusalReason::ProtectedFloorConflict;
            authority.refusal_detail.assign(
                "required reduction cannot be achieved without penalizing protected obligations");
            result.intent = MitigationIntent{};
            result.notes.emplace_back("refused: protected floor conflict and escalation is disabled");
            return result;
        }
        intent.escalating = true;
        authority.protected_floor_preserved = true;
        result.notes.emplace_back("residual demand escalated: protected obligations are preserved");
        if (achievable == 0) {
            intent.kind = MitigationKind::CongestionEscalation;
            intent.scope = MitigationScope::Destination;
            intent.escalating = true;
        }
    }

    if (intent.protected_floor.bytes_per_second() != 0 &&
        intent.protected_offered.bytes_per_second() < intent.protected_floor.bytes_per_second()) {
        // The protected floor is already breached before any mitigation. The
        // governor records the breach; it never resolves it by penalizing
        // protected traffic.
        authority.protected_floor_preserved = true;
        result.notes.emplace_back("protected demand is already below its declared floor");
    }

    static_cast<void>(clamp_to_bounds(intent, bounds));
    authority.clamped = intent.clamped;
    authority.bounds_respected = true;
    authority.refusal = RefusalReason::None;
    authority.refusal_detail.clear();

    intent.expires_at = saturating_after(intent.issued_at, intent.duration);
    return result;
}

}  // namespace incast
