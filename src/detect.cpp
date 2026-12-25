// Incast Governor - detection implementation.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include "incast/detect.hpp"

#include <algorithm>
#include <limits>
#include <string>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace incast {
namespace {

[[nodiscard]] const EvidenceStamp* stamp_for(const EvidenceBundle& bundle, EvidenceClass klass) {
    switch (klass) {
        case EvidenceClass::FanIn: return &bundle.fan_in_stamp;
        case EvidenceClass::ArrivalTiming: return &bundle.timing_stamp;
        case EvidenceClass::AggregateRate: return &bundle.rate_stamp;
        case EvidenceClass::Destination: return &bundle.capacity_stamp;
        case EvidenceClass::Capacity: return &bundle.capacity_stamp;
        case EvidenceClass::Queue: return &bundle.queue_stamp;
        case EvidenceClass::Service: return &bundle.service_stamp;
        case EvidenceClass::Provenance: return &bundle.provenance_stamp;
    }
    return nullptr;
}

[[nodiscard]] RefusalReason refusal_for_state(EvidenceState state) {
    switch (state) {
        case EvidenceState::Present: return RefusalReason::None;
        case EvidenceState::Unknown: return RefusalReason::MissingEvidence;
        case EvidenceState::Stale: return RefusalReason::StaleEvidence;
        case EvidenceState::Contradictory: return RefusalReason::ContradictoryEvidence;
        case EvidenceState::Reordered: return RefusalReason::ReorderedEvidence;
        case EvidenceState::OutOfWindow: return RefusalReason::OutOfWindowEvidence;
        case EvidenceState::Superseded: return RefusalReason::SupersededEvidence;
    }
    return RefusalReason::MissingEvidence;
}

[[nodiscard]] int kind_rank(IncidentKind kind) noexcept {
    switch (kind) {
        case IncidentKind::Unknown: return -1;
        case IncidentKind::NoFanIn: return 0;
        case IncidentKind::OrdinaryManyToOne: return 1;
        case IncidentKind::Recovery: return 2;
        case IncidentKind::SynchronizedIncastRisk: return 3;
        case IncidentKind::ActiveIncast: return 4;
    }
    return -1;
}

[[nodiscard]] Bytes effective_capacity(const QueueObservation& queue, const EvidenceBundle& bundle) noexcept {
    return queue.capacity.count() != 0 ? queue.capacity : bundle.capacity.queue_capacity;
}

// An arrival speaks about this window only when it lies inside the window and
// not after the evaluation instant.
[[nodiscard]] bool arrived_in_window(const SenderObservation& sender, const EvidenceBundle& bundle) noexcept {
    const Timestamp arrival = sender.first_arrival;
    if (!arrival.valid()) return false;
    if (bundle.window_start.valid() && arrival < bundle.window_start) return false;
    if (bundle.window_end.valid() && arrival > bundle.window_end) return false;
    return !bundle.now.valid() || arrival <= bundle.now;
}

[[nodiscard]] bool same_attributes(const SenderObservation& a, const SenderObservation& b) noexcept {
    return a.service == b.service && a.protected_obligation == b.protected_obligation &&
           a.offered_rate == b.offered_rate && a.transferred == b.transferred &&
           a.outstanding == b.outstanding && a.first_arrival == b.first_arrival &&
           a.last_arrival == b.last_arrival && a.attempts == b.attempts;
}

// True when the first of two rows for one identity claims more than the second.
[[nodiscard]] bool claims_more(const SenderObservation& a, const SenderObservation& b, const GovernorPolicy& policy) {
    const bool a_protected = is_protected_sender(a, policy);
    const bool b_protected = is_protected_sender(b, policy);
    if (a_protected != b_protected) return a_protected;
    if (a.offered_rate != b.offered_rate) return a.offered_rate > b.offered_rate;
    if (a.outstanding != b.outstanding) return a.outstanding > b.outstanding;
    if (a.first_arrival != b.first_arrival) return a.first_arrival < b.first_arrival;
    if (a.service != b.service) return stronger_than(a.service, b.service);
    return a.protected_obligation && !b.protected_obligation;
}

// True when the usable rows are sorted by identity, each one behind the last: such
// a bundle repeats nobody, which spares the table that would find out.
[[nodiscard]] bool strictly_ordered(const EvidenceBundle& bundle) {
    const auto key = [](const SenderIdentity& identity) {
        return std::tuple(identity.sender.value(), identity.incarnation.value(), identity.flow.value());
    };
    const std::size_t count = std::min(bundle.senders.size(), kMaxSendersPerWindow);
    const SenderIdentity* last = nullptr;
    for (std::size_t index = 0; index < count; ++index) {
        const SenderIdentity& identity = bundle.senders[index].identity;
        if (!identity.valid()) continue;
        if (last != nullptr && !(key(*last) < key(identity))) return false;
        last = &identity;
    }
    return true;
}

// The rows that count: one for each (sender, incarnation, flow). A repeated
// identity counts once, by the row that claims the most, so neither repetition
// nor the order of the rows changes a result.
[[nodiscard]] std::vector<const SenderObservation*> distinct_rows(const EvidenceBundle& bundle,
                                                                  const GovernorPolicy& policy) {
    const std::size_t count = std::min(bundle.senders.size(), kMaxSendersPerWindow);
    std::vector<const SenderObservation*> rows;
    rows.reserve(count);
    const bool ordered = strictly_ordered(bundle);
    std::unordered_map<SenderIdentity, std::size_t, SenderIdentityHash> positions;
    if (!ordered) positions.reserve(count);
    for (std::size_t index = 0; index < count; ++index) {
        const SenderObservation& sender = bundle.senders[index];
        if (!sender.identity.valid()) continue;
        if (ordered) {
            rows.push_back(&sender);
            continue;
        }
        const auto [position, inserted] = positions.emplace(sender.identity, rows.size());
        if (inserted) {
            rows.push_back(&sender);
        } else if (claims_more(sender, *rows[position->second], policy)) {
            rows[position->second] = &sender;
        }
    }
    return rows;
}

// Why a class that is stamped Present still lacks its content. Returns the
// state it has instead, or Present when the content is there.
[[nodiscard]] EvidenceState content_state(const EvidenceBundle& bundle, EvidenceClass klass, std::string& detail) {
    switch (klass) {
        case EvidenceClass::FanIn: {
            if (bundle.senders.empty()) return EvidenceState::Present;
            for (const auto& sender : bundle.senders) {
                if (sender.identity.valid()) return EvidenceState::Present;
            }
            detail.assign("no sender carries an identity with an incarnation");
            return EvidenceState::Unknown;
        }
        case EvidenceClass::ArrivalTiming: {
            if (bundle.senders.empty()) return EvidenceState::Present;
            bool any_arrival = false;
            for (const auto& sender : bundle.senders) {
                if (arrived_in_window(sender, bundle)) return EvidenceState::Present;
                any_arrival = any_arrival || sender.first_arrival.valid();
            }
            detail.assign(any_arrival ? "no arrival lies inside the evidence window"
                                      : "no sender carries an arrival instant");
            return any_arrival ? EvidenceState::OutOfWindow : EvidenceState::Unknown;
        }
        case EvidenceClass::Destination:
        case EvidenceClass::Capacity:
            if (bundle.capacity.destination.valid() && bundle.capacity.destination != bundle.destination) {
                detail.assign("capacity evidence describes a different destination");
                return EvidenceState::Contradictory;
            }
            if (klass == EvidenceClass::Capacity && !bundle.capacity.service_rate.positive()) {
                detail.assign("destination capacity reports no positive service rate");
                return EvidenceState::Contradictory;
            }
            return EvidenceState::Present;
        case EvidenceClass::Queue:
            for (const auto& queue : bundle.queues) {
                if (effective_capacity(queue, bundle).count() != 0) return EvidenceState::Present;
            }
            detail.assign("no queue observation with a known capacity");
            return EvidenceState::Unknown;
        case EvidenceClass::AggregateRate:
        case EvidenceClass::Service:
        case EvidenceClass::Provenance:
            return EvidenceState::Present;
    }
    return EvidenceState::Present;
}

}  // namespace

const QueueObservation* most_pressurized_queue(const EvidenceBundle& bundle) noexcept {
    const QueueObservation* worst = nullptr;
    std::uint32_t worst_pressure = 0;
    const std::size_t count = std::min(bundle.queues.size(), kMaxQueueObservations);
    for (std::size_t index = 0; index < count; ++index) {
        const QueueObservation& queue = bundle.queues[index];
        const std::uint32_t pressure =
            ratio_bp(queue.occupancy.count(), effective_capacity(queue, bundle).count()).value();
        if (worst != nullptr && pressure < worst_pressure) continue;
        if (worst != nullptr && pressure == worst_pressure && !(queue.queue < worst->queue)) continue;
        worst = &queue;
        worst_pressure = pressure;
    }
    return worst;
}

bool is_protected_sender(const SenderObservation& sender, const GovernorPolicy& policy) {
    if (policy.protection.never_penalize_explicitly_protected && sender.protected_obligation) return true;
    return service_strength(sender.service) > service_strength(policy.protection.strongest_mitigable_class);
}

bool is_synchronized_sender(const SenderObservation& sender,
                            Timestamp earliest,
                            const SynchronizationEvidence& synchronization) {
    if (!sender.first_arrival.valid() || !earliest.valid()) return false;
    if (sender.first_arrival < earliest) return false;
    return elapsed_nanos(earliest, sender.first_arrival) <= synchronization.sync_window_bound.nanos();
}

std::string SynchronizationEvidence::summary() const {
    std::string text;
    text.reserve(224);
    if (!evaluated) {
        text.append("synchronization=not-evaluated");
        return text;
    }
    text.append("population=");
    text.append(format_u64(population));
    text.append(" synchronized=");
    text.append(format_u64(synchronized_senders));
    text.append(" spread_ns=");
    text.append(std::to_string(arrival_spread.nanos()));
    text.append(" bound_ns=");
    text.append(std::to_string(sync_window_bound.nanos()));
    text.append(" compression_bp=");
    text.append(format_u64(arrival_compression_bp.value()));
    text.append(" share_bp=");
    text.append(format_u64(synchronized_share_bp.value()));
    text.append(synchronized ? " verdict=synchronized" : " verdict=not-synchronized");
    return text;
}

std::vector<SenderCollision> detect_collisions(const EvidenceBundle& bundle) {
    struct Aggregate {
        std::uint32_t occurrences = 0;
        std::unordered_set<std::uint64_t> incarnations{};
        std::uint8_t weakest_service = 0xFF;
        std::uint8_t strongest_service = 0;
        bool protected_seen = false;
        bool unprotected_seen = false;
        bool contradictory_rows = false;
    };

    std::unordered_map<std::uint64_t, Aggregate> by_sender;
    const bool ordered = strictly_ordered(bundle);
    std::unordered_map<SenderIdentity, const SenderObservation*, SenderIdentityHash> first_rows;
    const std::size_t count = std::min(bundle.senders.size(), kMaxSendersPerWindow);
    for (std::size_t index = 0; index < count; ++index) {
        const auto& sender = bundle.senders[index];
        if (sender.identity.sender.absent() || !sender.identity.incarnation.valid()) continue;

        auto& aggregate = by_sender[sender.identity.sender.value()];
        aggregate.occurrences += 1;
        aggregate.incarnations.insert(sender.identity.incarnation.value());
        const auto strength = service_strength(sender.service);
        aggregate.weakest_service = std::min<std::uint8_t>(aggregate.weakest_service, strength);
        aggregate.strongest_service = std::max<std::uint8_t>(aggregate.strongest_service, strength);
        if (sender.protected_obligation) {
            aggregate.protected_seen = true;
        } else {
            aggregate.unprotected_seen = true;
        }
        if (ordered) continue;
        const auto [first, inserted] = first_rows.emplace(sender.identity, &sender);
        if (!inserted && !same_attributes(*first->second, sender)) aggregate.contradictory_rows = true;
    }

    std::vector<SenderCollision> collisions;
    for (const auto& [sender_value, aggregate] : by_sender) {
        CollisionKind kind = CollisionKind::None;
        if (aggregate.incarnations.size() > 1) {
            kind = CollisionKind::DuplicateSenderDifferentIncarnation;
        } else if (aggregate.weakest_service != aggregate.strongest_service ||
                   (aggregate.protected_seen && aggregate.unprotected_seen) || aggregate.contradictory_rows) {
            kind = CollisionKind::ContradictoryAttributes;
        }
        if (kind == CollisionKind::None) continue;
        SenderCollision collision{};
        collision.sender = SenderId{sender_value};
        collision.kind = kind;
        collision.occurrences = aggregate.occurrences;
        collisions.push_back(collision);
    }

    std::sort(collisions.begin(), collisions.end(), [](const SenderCollision& a, const SenderCollision& b) {
        if (a.sender != b.sender) return a.sender < b.sender;
        return static_cast<std::uint8_t>(a.kind) < static_cast<std::uint8_t>(b.kind);
    });
    return collisions;
}

FanInMetrics compute_metrics(const EvidenceBundle& bundle, const GovernorPolicy& policy) {
    FanInMetrics metrics{};
    metrics.population_saturated = bundle.fan_in_stamp.truncated || bundle.senders.size() > kMaxSendersPerWindow;

    metrics.collisions = detect_collisions(bundle);
    metrics.collided_senders = static_cast<std::uint32_t>(metrics.collisions.size());
    std::unordered_set<std::uint64_t> collided;
    for (const auto& collision : metrics.collisions) collided.insert(collision.sender.value());

    const std::vector<const SenderObservation*> rows = distinct_rows(bundle, policy);
    bool have_arrival = false;
    std::uint64_t aggregate_offered = 0;
    std::uint64_t protected_offered = 0;
    std::uint64_t penalizable_offered = 0;
    std::uint64_t outstanding_total = 0;

    std::vector<FlowId> flows;
    flows.reserve(rows.size());
    // Senders are counted, not rows: several flows or incarnations of one
    // sender are not many senders.
    std::unordered_set<std::uint64_t> active;
    active.reserve(rows.size());
    std::unordered_set<std::uint64_t> protected_senders;

    for (const SenderObservation* row : rows) {
        const auto& sender = *row;
        const std::uint64_t offered = sender.offered_rate.bytes_per_second();
        aggregate_offered = saturating_add(aggregate_offered, offered);
        outstanding_total = saturating_add(outstanding_total, sender.outstanding.count());
        if (is_protected_sender(sender, policy)) {
            protected_offered = saturating_add(protected_offered, offered);
            protected_senders.insert(sender.identity.sender.value());
        } else if (collided.count(sender.identity.sender.value()) == 0) {
            // Demand of a collided identity is never reduced: it cannot be told
            // whose demand it is.
            penalizable_offered = saturating_add(penalizable_offered, offered);
        }
        if (arrived_in_window(sender, bundle)) {
            if (!have_arrival) {
                metrics.earliest_arrival = sender.first_arrival;
                metrics.latest_arrival = sender.first_arrival;
                have_arrival = true;
            } else {
                metrics.earliest_arrival = std::min(metrics.earliest_arrival, sender.first_arrival);
                metrics.latest_arrival = std::max(metrics.latest_arrival, sender.first_arrival);
            }
        }
        if (sender.identity.flow.valid()) flows.push_back(sender.identity.flow);
        active.insert(sender.identity.sender.value());
    }
    metrics.active_senders = static_cast<std::uint32_t>(active.size());
    metrics.protected_senders = static_cast<std::uint32_t>(protected_senders.size());

    metrics.aggregate_offered = Rate{aggregate_offered};
    metrics.protected_offered = Rate{protected_offered};
    metrics.penalizable_offered = Rate{penalizable_offered};

    std::sort(flows.begin(), flows.end());
    flows.erase(std::unique(flows.begin(), flows.end()), flows.end());
    metrics.distinct_flows = static_cast<std::uint32_t>(flows.size());

    if (have_arrival) {
        metrics.arrival_spread = Duration{elapsed_nanos(metrics.earliest_arrival, metrics.latest_arrival)};
    }
    if (bundle.window_start.valid() && bundle.window_end.valid() && bundle.window_end >= bundle.window_start) {
        metrics.window_width = Duration{elapsed_nanos(bundle.window_start, bundle.window_end)};
    }

    metrics.service_rate = bundle.capacity.service_rate;
    metrics.queue_capacity = bundle.capacity.queue_capacity;
    metrics.buffer_headroom = Bytes{bundle.capacity.buffer_capacity.count() > outstanding_total
                                        ? bundle.capacity.buffer_capacity.count() - outstanding_total
                                        : 0};

    if (const QueueObservation* worst = most_pressurized_queue(bundle); worst != nullptr) {
        metrics.queue_occupancy = worst->occupancy;
        metrics.queue_capacity = effective_capacity(*worst, bundle);
        metrics.high_watermark = worst->high_watermark;
        metrics.queue_pressure_bp = ratio_bp(metrics.queue_occupancy.count(), metrics.queue_capacity.count());
    }
    // Drops and marks count wherever they happen: a queue that drops collapses
    // service even when another one is fuller.
    const std::size_t queue_count = std::min(bundle.queues.size(), kMaxQueueObservations);
    for (std::size_t index = 0; index < queue_count; ++index) {
        metrics.drop_events = saturating_add(metrics.drop_events, bundle.queues[index].drop_events);
        metrics.ecn_marks = saturating_add(metrics.ecn_marks, bundle.queues[index].ecn_marks);
    }
    metrics.oversubscription_bp = ratio_bp(metrics.aggregate_offered.bytes_per_second(),
                                           metrics.service_rate.bytes_per_second());
    return metrics;
}

namespace {

SynchronizationEvidence compute_synchronization(const EvidenceBundle& bundle,
                                                FanInMetrics& metrics,
                                                const GovernorPolicy& policy) {
    SynchronizationEvidence evidence{};
    evidence.evaluated = true;
    evidence.population = metrics.active_senders;
    evidence.arrival_spread = metrics.arrival_spread;
    evidence.window_width = metrics.window_width;
    evidence.sync_window_bound = policy.synchronization.sync_window_bound;
    evidence.saturated = metrics.population_saturated;

    std::uint32_t occupied_bp = 10000;  // fraction of the window the arrivals occupy
    if (metrics.window_width.positive()) {
        const auto consumed = ratio_bp(static_cast<std::uint64_t>(metrics.arrival_spread.nanos()),
                                       static_cast<std::uint64_t>(metrics.window_width.nanos()));
        const std::uint32_t capped = consumed.value() > BasisPoints::kMax ? BasisPoints::kMax : consumed.value();
        occupied_bp = capped;
        evidence.arrival_compression_bp = BasisPoints{10000u > capped ? 10000u - capped : 0u};
    } else {
        evidence.arrival_compression_bp = BasisPoints{0};
    }

    std::uint64_t synchronized_offered = 0;
    std::unordered_set<std::uint64_t> synchronized_senders;
    for (const SenderObservation* row : distinct_rows(bundle, policy)) {
        if (!arrived_in_window(*row, bundle)) continue;
        if (!is_synchronized_sender(*row, metrics.earliest_arrival, evidence)) continue;
        synchronized_senders.insert(row->identity.sender.value());
        synchronized_offered = saturating_add(synchronized_offered, row->offered_rate.bytes_per_second());
    }
    evidence.synchronized_senders = static_cast<std::uint32_t>(synchronized_senders.size());
    metrics.synchronized_offered = Rate{synchronized_offered};
    metrics.synchronization_bp = evidence.arrival_compression_bp.value();
    evidence.synchronized_share_bp =
        ratio_bp(synchronized_offered, metrics.aggregate_offered.bytes_per_second());

    // The floor counts senders that are shown to be synchronized. Senders whose
    // arrival is not known, or lies elsewhere, do not make a synchronized crowd.
    evidence.population_floor_met =
        evidence.synchronized_senders >= policy.synchronization.min_synchronized_senders;

    // The window being narrower than the synchronization bound makes the
    // relative-compression test trivially satisfied; otherwise the arrivals
    // must occupy no more than the configured fraction of the window.
    const bool window_inside_bound = metrics.window_width.positive() &&
                                     metrics.window_width <= policy.synchronization.sync_window_bound;
    const bool relative_ok = window_inside_bound ||
                             occupied_bp <= policy.synchronization.sync_index_threshold_bp;
    const bool absolute_ok = metrics.arrival_spread <= policy.synchronization.sync_window_bound &&
                             metrics.active_senders > 0 && metrics.window_width.positive();
    evidence.window_compressed = absolute_ok && relative_ok;
    evidence.share_sufficient =
        evidence.synchronized_share_bp.value() >= policy.synchronization.min_aggregate_share_bp;
    evidence.synchronized = evidence.population_floor_met && evidence.window_compressed &&
                            evidence.share_sufficient;
    return evidence;
}

}  // namespace

AuthorityCheck check_authority(const EvidenceBundle& bundle,
                               const GovernorPolicy& policy,
                               const std::array<std::uint64_t, kEvidenceClassCount>& last_sequence) {
    AuthorityCheck check{};
    if (!policy.enabled) {
        check.reason = RefusalReason::PolicyDisabled;
        check.detail.assign("policy is disabled");
        return check;
    }
    if (!bundle.structurally_valid()) {
        check.reason = RefusalReason::MalformedBundle;
        check.detail.assign("evidence bundle failed structural validation");
        return check;
    }
    bool saw_provenance = false;
    for (std::size_t index = 0; index < kEvidenceClassCount; ++index) {
        const auto klass = static_cast<EvidenceClass>(index);
        const EvidenceStamp* stamp = stamp_for(bundle, klass);
        if (stamp == nullptr) continue;

        EvidenceState state = stamp->state;
        std::string detail;

        if (state == EvidenceState::Present) {
            if (!stamp->observed_at.valid()) {
                state = EvidenceState::Unknown;
                detail.assign("evidence has no observation instant");
            } else if (bundle.now.valid() && stamp->observed_at > bundle.now) {
                state = EvidenceState::Contradictory;
                detail.assign("evidence was observed after the evaluation instant");
            } else if (stamp->valid_until.valid() && bundle.now.valid() && bundle.now > stamp->valid_until) {
                state = EvidenceState::Stale;
                detail.assign("evidence passed its declared validity horizon");
            } else if (policy.authority.max_freshness_horizon_nanos > 0 && bundle.now.valid() &&
                       static_cast<std::uint64_t>(elapsed_nanos(stamp->observed_at, bundle.now)) >
                           static_cast<std::uint64_t>(policy.authority.max_freshness_horizon_nanos)) {
                state = EvidenceState::Stale;
                detail.assign("evidence is older than the configured freshness horizon");
            } else if (stamp->window != bundle.window) {
                state = EvidenceState::OutOfWindow;
                detail.assign("evidence belongs to a different window");
            } else if (stamp->window_generation.valid() && bundle.window_generation.valid() &&
                       stamp->window_generation != bundle.window_generation) {
                const bool older = bundle.window_generation.newer_than(stamp->window_generation);
                state = older ? EvidenceState::Superseded : EvidenceState::OutOfWindow;
                detail.assign(older ? "evidence belongs to a superseded generation of the window"
                                    : "evidence belongs to a different generation of the window");
            } else if (last_sequence[index] != 0 && stamp->sequence <= last_sequence[index]) {
                state = EvidenceState::Reordered;
                detail.assign("evidence sequence is not newer than the last accepted sequence");
            } else if (stamp->sequence == 0) {
                // Without a sequence a replay could not be told from new evidence.
                state = EvidenceState::Unknown;
                detail.assign("evidence carries no sequence");
            } else if ((klass == EvidenceClass::Provenance || policy.authority.require_provenance) &&
                       (!stamp->provenance.valid() || !stamp->provenance_generation.valid())) {
                state = EvidenceState::Unknown;
                detail.assign("provenance identity or generation is absent");
            } else {
                state = content_state(bundle, klass, detail);
            }
        } else if (detail.empty()) {
            detail.assign("evidence is not present");
        }

        check.classes[index] = state;
        if (klass == EvidenceClass::Provenance && state == EvidenceState::Present) saw_provenance = true;

        // A class that is not required may be absent. When it is supplied it is
        // validated like the others, and what fails validation denies authority.
        const bool required = policy.authority.required_classes[index];
        const bool denies = state != EvidenceState::Present && (required || state != EvidenceState::Unknown);
        if (denies && check.reason == RefusalReason::None) {
            check.reason = refusal_for_state(state);
            std::string composed(to_string(klass));
            composed.append(": ");
            composed.append(detail.empty() ? std::string("evidence not authoritative") : detail);
            check.detail = std::move(composed);
        }
    }

    if (policy.authority.require_provenance && !saw_provenance && check.reason == RefusalReason::None) {
        check.reason = RefusalReason::MissingEvidence;
        check.detail.assign("provenance evidence is required but not present");
    }

    // Authority bindings. These are checked before any classification outcome
    // can become actionable.
    if (check.reason == RefusalReason::None) {
        if (policy.authority.require_matching_boot && !bundle.boot.valid()) {
            check.reason = RefusalReason::BootMismatch;
            check.detail.assign("evidence carries no boot incarnation");
        } else if (policy.authority.require_valid_lease && !bundle.lease.valid()) {
            check.reason = RefusalReason::LeaseMissing;
            check.detail.assign("evidence carries no lease");
        } else if (policy.authority.require_valid_lease && bundle.lease_expiry.valid() && bundle.now.valid() &&
                   bundle.now > bundle.lease_expiry) {
            check.reason = RefusalReason::LeaseExpired;
            check.detail.assign("lease expired before the evaluation instant");
        } else if (policy.authority.require_matching_epoch && !bundle.epoch.valid()) {
            check.reason = RefusalReason::EpochMismatch;
            check.detail.assign("evidence carries no coordinator epoch");
        }
    }
    return check;
}

IncidentKind classify_instantaneous(const FanInMetrics& metrics,
                                    const SynchronizationEvidence& synchronization,
                                    const GovernorPolicy& policy) {
    if (!synchronization.evaluated) return IncidentKind::Unknown;
    if (metrics.active_senders < policy.synchronization.many_to_one_min_senders) {
        return IncidentKind::NoFanIn;
    }
    if (!synchronization.synchronized) {
        return IncidentKind::OrdinaryManyToOne;
    }

    const auto& pressure = policy.pressure;
    const bool collapse_rate = metrics.oversubscription_bp.value() >= pressure.collapse_oversubscription_bp;
    const bool saturated_queue = metrics.queue_pressure_bp.value() >= pressure.active_queue_pressure_bp;
    const bool dropping = metrics.drop_events >= pressure.drop_events_for_active;
    if (collapse_rate || saturated_queue || dropping) {
        return IncidentKind::ActiveIncast;
    }
    if (metrics.oversubscription_bp.value() >= pressure.risk_oversubscription_bp) {
        return IncidentKind::SynchronizedIncastRisk;
    }
    return IncidentKind::OrdinaryManyToOne;
}

namespace {

// The policy with its pressure thresholds lowered by the exit margin. An
// incident that was entered at a threshold is left only below this band.
[[nodiscard]] GovernorPolicy exit_band(const GovernorPolicy& policy) {
    const auto lowered = [&policy](std::uint32_t threshold) {
        const std::uint32_t margin = policy.hysteresis.exit_margin_bp;
        return threshold > margin ? threshold - margin : 1u;
    };
    GovernorPolicy band = policy;
    band.pressure.risk_oversubscription_bp = lowered(policy.pressure.risk_oversubscription_bp);
    band.pressure.collapse_oversubscription_bp = lowered(policy.pressure.collapse_oversubscription_bp);
    band.pressure.active_queue_pressure_bp = lowered(policy.pressure.active_queue_pressure_bp);
    return band;
}

}  // namespace

Severity derive_severity(IncidentKind kind, const FanInMetrics& metrics, const GovernorPolicy& policy) {
    const auto& pressure = policy.pressure;
    switch (kind) {
        case IncidentKind::Unknown:
        case IncidentKind::NoFanIn:
            return Severity::None;
        case IncidentKind::OrdinaryManyToOne:
            return Severity::Advisory;
        case IncidentKind::Recovery:
            return Severity::Advisory;
        case IncidentKind::SynchronizedIncastRisk:
            return metrics.oversubscription_bp.value() >= pressure.collapse_oversubscription_bp
                       ? Severity::Severe
                       : Severity::Elevated;
        case IncidentKind::ActiveIncast: {
            const bool critical = metrics.drop_events >= pressure.drop_events_for_active ||
                                  metrics.oversubscription_bp.value() >= pressure.collapse_oversubscription_bp ||
                                  metrics.queue_pressure_bp.value() >= 9500;
            return critical ? Severity::Critical : Severity::Severe;
        }
    }
    return Severity::None;
}

std::vector<SenderContribution> rank_contributions(const EvidenceBundle& bundle,
                                                   const GovernorPolicy& policy,
                                                   const FanInMetrics& metrics,
                                                   const SynchronizationEvidence& synchronization,
                                                   const std::vector<SenderCollision>& collisions) {
    std::unordered_set<std::uint64_t> collided;
    collided.reserve(collisions.size() * 2 + 1);
    for (const auto& collision : collisions) collided.insert(collision.sender.value());

    const std::vector<const SenderObservation*> rows = distinct_rows(bundle, policy);
    std::vector<SenderContribution> contributions;
    contributions.reserve(rows.size());

    for (const SenderObservation* row : rows) {
        const auto& sender = *row;
        SenderContribution contribution{};
        contribution.identity = sender.identity;
        contribution.service = sender.service;
        contribution.protected_obligation = is_protected_sender(sender, policy);
        contribution.collided = collided.count(sender.identity.sender.value()) != 0;
        contribution.offered_rate = sender.offered_rate;
        contribution.offered_share_bp =
            ratio_bp(sender.offered_rate.bytes_per_second(), metrics.aggregate_offered.bytes_per_second());
        contribution.aggregate_share_bp =
            ratio_bp(sender.offered_rate.bytes_per_second(), metrics.service_rate.bytes_per_second());
        if (sender.first_arrival.valid() && metrics.earliest_arrival.valid()) {
            contribution.arrival_offset = Duration{elapsed_nanos(metrics.earliest_arrival, sender.first_arrival)};
        }
        contribution.synchronized =
            synchronization.synchronized && arrived_in_window(sender, bundle) &&
            is_synchronized_sender(sender, metrics.earliest_arrival, synchronization);
        contribution.mitigable = contribution.synchronized && !contribution.protected_obligation &&
                                 !contribution.collided;

        if (contribution.collided) {
            contribution.disposition.assign("identity-collision: excluded from penalization");
        } else if (contribution.protected_obligation) {
            contribution.disposition.assign(
                sender.protected_obligation ? "protected-obligation: never penalized"
                                            : "protected-class: above the mitigable class ceiling");
        } else if (!contribution.synchronized) {
            contribution.disposition.assign("outside the synchronized arrival window");
        } else {
            contribution.disposition.assign("mitigable contributor");
        }
        contributions.push_back(contribution);
    }

    std::sort(contributions.begin(), contributions.end(),
              [](const SenderContribution& a, const SenderContribution& b) {
                  if (a.offered_rate != b.offered_rate) return a.offered_rate > b.offered_rate;
                  if (a.identity.incarnation != b.identity.incarnation) {
                      return a.identity.incarnation < b.identity.incarnation;
                  }
                  if (a.identity.flow != b.identity.flow) return a.identity.flow < b.identity.flow;
                  return a.identity.sender < b.identity.sender;
              });
    return contributions;
}

Classification classify(const EvidenceBundle& bundle,
                        const GovernorPolicy& policy,
                        std::vector<SenderCollision> collisions,
                        const ClassificationContext& context) {
    Classification classification{};
    classification.refusal = RefusalReason::None;
    classification.authoritative = true;

    FanInMetrics metrics = compute_metrics(bundle, policy);
    const SynchronizationEvidence synchronization = compute_synchronization(bundle, metrics, policy);
    classification.metrics = metrics;
    classification.synchronization = synchronization;

    {
        // A standalone classification never promotes refused evidence to an
        // incident. Ordering against previously accepted sequences is applied
        // by the governor, which owns that history; presence, freshness and
        // contradiction are decided here.
        const AuthorityCheck standalone = check_authority(bundle, policy, {});
        if (standalone.reason != RefusalReason::None) {
            classification.kind = IncidentKind::Unknown;
            classification.instantaneous_kind = IncidentKind::Unknown;
            classification.severity = Severity::None;
            classification.authoritative = false;
            classification.refusal = standalone.reason;
            classification.refusal_detail = standalone.detail;
            classification.notes.push_back(std::string("evidence refused: ") +
                                            std::string(to_string(standalone.reason)));
            return classification;
        }
    }
    if (!collisions.empty()) metrics.collisions = collisions;
    metrics.collided_senders = static_cast<std::uint32_t>(metrics.collisions.size());
    classification.metrics = metrics;

    const IncidentKind instantaneous = classify_instantaneous(metrics, synchronization, policy);
    classification.instantaneous_kind = instantaneous;
    IncidentKind effective = instantaneous;

    // Hysteresis: escalation is immediate, de-escalation requires a sustained
    // clean streak and steps down through Recovery instead of dropping straight
    // back to an ordinary classification.
    const int prior_rank = kind_rank(context.prior_kind);
    int current_rank = kind_rank(instantaneous);
    if (prior_rank > current_rank && prior_rank >= kind_rank(IncidentKind::SynchronizedIncastRisk)) {
        const IncidentKind banded = classify_instantaneous(metrics, synchronization, exit_band(policy));
        if (kind_rank(banded) > current_rank) {
            effective = kind_rank(banded) < prior_rank ? banded : context.prior_kind;
            current_rank = kind_rank(effective);
            classification.hysteresis_held = true;
            classification.notes.emplace_back("de-escalation held: still inside the exit margin");
        }
    }
    if (prior_rank > current_rank && prior_rank > 0) {
        classification.lower_streak = static_cast<std::uint32_t>(
            std::min<std::uint64_t>(std::uint64_t{context.lower_streak} + 1,
                                    std::numeric_limits<std::uint32_t>::max()));
        // A lower class that is itself an incident has no clean windows. Its
        // dwell counts the windows spent below the prior classification.
        const bool still_incident = current_rank >= kind_rank(IncidentKind::SynchronizedIncastRisk);
        const std::uint64_t dwelt = still_incident ? std::uint64_t{classification.lower_streak}
                                                   : std::uint64_t{context.clean_streak} + 1;
        const bool dwell_met = dwelt >= policy.hysteresis.min_dwell_windows;
        if (!dwell_met) {
            effective = context.prior_kind;
            classification.hysteresis_held = true;
            classification.notes.emplace_back("de-escalation held: minimum dwell not satisfied");
        } else if (context.prior_kind == IncidentKind::ActiveIncast &&
                   current_rank < kind_rank(IncidentKind::Recovery)) {
            effective = IncidentKind::Recovery;
            classification.hysteresis_held = true;
            classification.notes.emplace_back("de-escalation stepped down to Recovery");
        }
    }

    classification.kind = effective;
    classification.severity = derive_severity(effective, metrics, policy);
    classification.contributions = rank_contributions(bundle, policy, metrics, synchronization, metrics.collisions);

    if (!classification.contributions.empty()) {
        classification.notes.push_back(synchronization.summary());
    }
    if (metrics.population_saturated) {
        classification.notes.emplace_back(
            "sender population saturated: counts and aggregate offer are lower bounds");
    }
    if (metrics.collided_senders > 0) {
        classification.notes.emplace_back("identity collisions detected: affected senders are not penalized");
    }
    if (!metrics.protected_offered.positive() && metrics.active_senders > 0) {
        classification.notes.emplace_back("no protected demand observed in this window");
    }
    return classification;
}

}  // namespace incast
