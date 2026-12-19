"""Heuristic attack-surface scoring model for DeFi protocols.

Inputs are DefiLlama's public /hacks and /protocols payloads. The model turns
the hack taxonomy (13 DefiLlama classifications) into a per-protocol matrix
where every cell is a number of points and whose row sum is the protocol's
Attack Surface Score (0-100).

This is a transparent, reproducible heuristic -- not an audit, not a
prediction, and not investment advice. See docs/risk-methodology.md.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

# DefiLlama hack classifications, in descending order of all-time hack count.
VECTORS: list[str] = [
    "Access Control",
    "Protocol Logic",
    "Token & Share Accounting",
    "Key Compromise",
    "Oracle Manipulation",
    "Frontend & Infrastructure",
    "Input Validation",
    "Reentrancy",
    "Social Engineering",
    "Bridge & Cross-Chain",
    "Rugpull",
    "Governance",
    "Market Manipulation",
]

PILLAR_CAPS: dict[str, float] = {
    "history_direct": 25.0,
    "history_family": 8.0,
    "category": 20.0,
    "audits": 18.0,
    "maturity": 10.0,
    "complexity": 10.0,
    "value": 9.0,
}
PILLARS: list[str] = list(PILLAR_CAPS)
PILLAR_TITLES: dict[str, str] = {
    "history_direct": "Direct exploitation history",
    "history_family": "Family exploitation history",
    "category": "Category threat baseline",
    "audits": "Audit coverage",
    "maturity": "Maturity (time since listing)",
    "complexity": "Cross-chain reach / complexity",
    "value": "Value at risk (TVL)",
}

# Bands are upper bounds (exclusive) on the 0-100 score.
BANDS: list[tuple[float, str]] = [
    (20.0, "Low"),
    (32.0, "Moderate"),
    (44.0, "Elevated"),
    (56.0, "High"),
    (math.inf, "Very High"),
]

# ---- Model constants (documented in docs/risk-methodology.md) ----------------
MIN_TVL_DEFAULT = 500_000.0
VALUE_CEILING_TVL = 10_000_000_000.0  # TVL at which the "value" pillar is maxed out
VALUE_CAP_PER_HACK = 50_000_000.0  # winsorisation cap for amount-weighted vector shares
CATEGORY_PRIOR_PROTOCOLS = 20.0  # pseudo-protocols in the category frequency prior
CATEGORY_PRIOR_TVL = 500_000_000.0  # pseudo-TVL in the category loss-ratio prior
CATEGORY_VECTOR_SMOOTHING = 8.0  # pseudo-hack-units shrinking category vector mix to global
CATEGORY_FLOOR_POINTS = 2.0  # every category keeps a small baseline; the scale runs 2..20
YOUNG_PROTOCOL_YEARS = 2.0  # "young at hack time" cutoff for the maturity vector mix
MULTICHAIN_CUTOFF = 5  # chains needed to count as multi-chain for the complexity mix
AUDIT_DECAY = 0.6  # audit points = 18 * exp(-0.6 * audits)
AUDITS_ZERO_POINTS = 18.0

CODE_VECTORS: list[str] = [
    "Access Control",
    "Protocol Logic",
    "Token & Share Accounting",
    "Oracle Manipulation",
    "Input Validation",
    "Reentrancy",
]

DAY = 86_400.0
YEAR_DAYS = 365.25
YEAR = YEAR_DAYS * DAY


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def as_float(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) and math.isfinite(value):
        return int(value)
    if isinstance(value, str):
        try:
            return int(float(value))
        except ValueError:
            return None
    return None


def clean_text(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        value = str(value)
    value = " ".join(value.split())
    return value or None


def normalize_name(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def iso_date(epoch: Any) -> str | None:
    value = as_int(epoch)
    if value is None or value <= 0:
        return None
    return datetime.fromtimestamp(value, tz=timezone.utc).date().isoformat()


def hack_timestamp(hack: dict[str, Any]) -> float:
    """Hack date as a UTC epoch float (0.0 when missing or malformed)."""
    return as_float(hack.get("date")) or 0.0


def family_key(protocol: dict[str, Any]) -> str:
    parent = protocol.get("parentProtocol")
    if isinstance(parent, str) and parent.startswith("parent#"):
        return parent[len("parent#") :]
    return str(protocol.get("slug") or "")


def band_for(score: float) -> str:
    for upper, label in BANDS:
        if score < upper:
            return label
    return BANDS[-1][1]


# ---------------------------------------------------------------------------
# Hack <-> protocol linking
# ---------------------------------------------------------------------------


def link_hacks_to_protocols(hacks: list[dict[str, Any]], protocols: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Map each hack to a protocol (direct) and/or a protocol family.

    Match types, in priority order:
      direct_id          defillamaId is a current protocol id
      family_parent_id   defillamaId is "parent#<family>"
      direct_name        no usable id, but the normalized name equals exactly one slug
      family_name        no usable id, but the normalized name equals a known family key
    """
    by_id = {str(p["id"]): p for p in protocols if p.get("id") is not None}
    slug_candidates: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for protocol in protocols:
        slug_candidates[normalize_name(protocol.get("slug"))].append(protocol)
    family_keys = {family_key(p) for p in protocols if p.get("slug")}

    links: list[dict[str, Any]] = []
    for index, hack in enumerate(hacks):
        raw_id = hack.get("defillamaId")
        raw_id_str = str(raw_id) if raw_id is not None else ""
        link: dict[str, Any] = {"hack_index": index, "hack": hack, "match": None, "protocol": None, "family": None}

        if raw_id_str and raw_id_str in by_id:
            protocol = by_id[raw_id_str]
            link.update(match="direct_id", protocol=protocol, family=family_key(protocol))
        elif raw_id_str.startswith("parent#"):
            key = raw_id_str[len("parent#") :]
            if key in family_keys:
                link.update(match="family_parent_id", family=key)
        elif raw_id is None or raw_id_str.isdigit():
            normalized = normalize_name(hack.get("name"))
            if normalized:
                candidates = slug_candidates.get(normalized, [])
                if len(candidates) == 1:
                    protocol = candidates[0]
                    link.update(match="direct_name", protocol=protocol, family=family_key(protocol))
                elif normalized in family_keys:
                    link.update(match="family_name", family=normalized)
        links.append(link)
    return links


# ---------------------------------------------------------------------------
# Weights and allocation helpers
# ---------------------------------------------------------------------------


def recency_weight_history(age_days: float) -> float:
    """Weight of a hack in the exploitation-history pillars."""
    if age_days <= 2.0 * YEAR_DAYS:
        return 1.0
    if age_days <= 5.0 * YEAR_DAYS:
        return 0.6
    return 0.3


def recency_weight_category(age_days: float) -> float:
    """Weight of a hack in the category threat baseline."""
    if age_days <= 2.0 * YEAR_DAYS:
        return 1.0
    if age_days <= 4.0 * YEAR_DAYS:
        return 0.6
    if age_days <= 6.0 * YEAR_DAYS:
        return 0.3
    return 0.15


def severity_bonus(amount: float | None) -> float:
    """Extra history weight for expensive hacks."""
    if amount is None:
        return 0.0
    if amount >= 100_000_000:
        return 1.0
    if amount >= 10_000_000:
        return 0.5
    if amount >= 1_000_000:
        return 0.25
    return 0.0


def hack_unit(hack: dict[str, Any], now: float) -> float:
    age_days = max(0.0, (now - hack_timestamp(hack)) / DAY)
    amount = as_float(hack.get("amount"))
    return recency_weight_history(age_days) * (1.0 + severity_bonus(amount))


def allocate_tenths(total_tenths: int, weights: list[float]) -> list[int]:
    """Split integer tenths proportionally to weights (largest remainder method).

    The returned integers always sum exactly to total_tenths.
    """
    n = len(weights)
    if total_tenths <= 0:
        return [0] * n
    cleaned = [max(0.0, float(w)) if math.isfinite(w) else 0.0 for w in weights]
    total_weight = sum(cleaned)
    if total_weight <= 0:
        cleaned = [1.0] * n
        total_weight = float(n)
    exact = [total_tenths * w / total_weight for w in cleaned]
    floors = [int(math.floor(x)) for x in exact]
    remainder = total_tenths - sum(floors)
    order = sorted(range(n), key=lambda i: (-(exact[i] - floors[i]), -cleaned[i], i))
    for i in order[:remainder]:
        floors[i] += 1
    return floors


def normalize_counter(counter: dict[str, float]) -> dict[str, float]:
    total = sum(counter.values())
    if total <= 0:
        return {}
    return {key: value / total for key, value in counter.items() if value > 0}


def add_vector_weight(
    target: dict[str, float],
    classification: Any,
    weight: float,
    fallback: dict[str, float] | None,
) -> None:
    """Add weight to a classification; unclassified hacks follow the fallback mix."""
    if weight <= 0:
        return
    if classification in VECTORS:
        target[classification] += weight
    elif fallback:
        for vector in VECTORS:
            target[vector] += weight * fallback.get(vector, 0.0)


def _shares(counter: dict[str, float], fallback: dict[str, float]) -> dict[str, float]:
    shares = normalize_counter({vector: counter.get(vector, 0.0) for vector in VECTORS})
    return shares if shares else dict(fallback)


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------


def score_protocols(
    protocols: list[dict[str, Any]],
    hacks: list[dict[str, Any]],
    now: float,
    min_tvl: float = MIN_TVL_DEFAULT,
) -> dict[str, Any]:
    """Score every protocol with TVL >= min_tvl and return all derived tables."""
    protocols = [p for p in protocols if isinstance(p, dict)]
    hacks = [h for h in hacks if isinstance(h, dict)]

    links = link_hacks_to_protocols(hacks, protocols)
    direct_by_pid: dict[str, list[dict[str, Any]]] = defaultdict(list)
    family_links: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for link in links:
        if link["protocol"] is not None:
            direct_by_pid[str(link["protocol"]["id"])].append(link)
        if link["family"]:
            family_links[link["family"]].append(link)

    direct_links = [link for link in links if link["protocol"] is not None]

    def hack_age_days(hack: dict[str, Any]) -> float:
        return max(0.0, (now - hack_timestamp(hack)) / DAY)

    # ---- Global and pillar-specific vector mixes (from all direct-linked hacks) ----
    global_counter: dict[str, float] = defaultdict(float)
    for link in direct_links:
        hack = link["hack"]
        if hack.get("classification") in VECTORS:
            global_counter[hack["classification"]] += recency_weight_history(hack_age_days(hack))
    global_mix = _shares(global_counter, {})

    code_counter: dict[str, float] = defaultdict(float)
    young_counter: dict[str, float] = defaultdict(float)
    multi_counter: dict[str, float] = defaultdict(float)
    value_counter: dict[str, float] = defaultdict(float)
    for link in direct_links:
        hack = link["hack"]
        protocol = link["protocol"]
        classification = hack.get("classification")
        recency = recency_weight_history(hack_age_days(hack))

        if classification in CODE_VECTORS:
            code_counter[classification] += recency

        listed = as_float(protocol.get("listedAt"))
        if listed is not None and listed > 0:
            age_at_hack = (hack_timestamp(hack) - listed) / YEAR
            if 0.0 <= age_at_hack <= YOUNG_PROTOCOL_YEARS:
                add_vector_weight(young_counter, classification, 1.0, global_mix)

        if len(protocol.get("chains") or []) >= MULTICHAIN_CUTOFF:
            add_vector_weight(multi_counter, classification, 1.0, global_mix)

        amount = as_float(hack.get("amount")) or 0.0
        if amount > 0:
            add_vector_weight(value_counter, classification, min(amount, VALUE_CAP_PER_HACK), global_mix)

    code_mix = _shares(code_counter, global_mix)
    young_mix = _shares(young_counter, global_mix)
    multi_mix = _shares(multi_counter, global_mix)
    value_mix = _shares(value_counter, global_mix)

    pillar_mixes: dict[str, dict[str, float]] = {
        "audits": code_mix,
        "maturity": young_mix,
        "complexity": multi_mix,
        "value": value_mix,
    }

    # ---- Scope: protocols at or above the TVL threshold ----
    scope: list[dict[str, Any]] = []
    for protocol in protocols:
        tvl = as_float(protocol.get("tvl"))
        if tvl is not None and tvl >= min_tvl and protocol.get("slug"):
            scope.append(protocol)
    scope_ids = {str(p["id"]) for p in scope}

    # ---- Category threat baseline (in-scope protocols, direct-linked hacks) ----
    category_members: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for protocol in scope:
        category_members[clean_text(protocol.get("category")) or "Uncategorized"].append(protocol)

    category_hack_units: dict[str, float] = defaultdict(float)
    category_hack_units_by_vector: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    category_all_hacks: dict[str, int] = defaultdict(int)
    category_hacks_recent: dict[str, int] = defaultdict(int)
    category_losses_all: dict[str, float] = defaultdict(float)
    category_weighted_losses: dict[str, float] = defaultdict(float)
    for link in direct_links:
        protocol = link["protocol"]
        if str(protocol["id"]) not in scope_ids:
            continue
        hack = link["hack"]
        category = clean_text(protocol.get("category")) or "Uncategorized"
        weight = recency_weight_category(hack_age_days(hack))
        amount = as_float(hack.get("amount")) or 0.0
        category_hack_units[category] += weight
        category_weighted_losses[category] += weight * amount
        category_all_hacks[category] += 1
        if hack_age_days(hack) <= 2.0 * YEAR_DAYS:
            category_hacks_recent[category] += 1
        category_losses_all[category] += amount
        add_vector_weight(category_hack_units_by_vector[category], hack.get("classification"), weight, global_mix)

    total_scope_protocols = len(scope)
    total_scope_tvl = sum(as_float(p.get("tvl")) or 0.0 for p in scope)
    total_hack_units = sum(category_hack_units.values())
    total_weighted_losses = sum(category_weighted_losses.values())
    global_freq_rate = total_hack_units / total_scope_protocols if total_scope_protocols else 0.0
    global_loss_rate = total_weighted_losses / total_scope_tvl if total_scope_tvl else 0.0

    category_components: dict[str, dict[str, float]] = {}
    for category, members in category_members.items():
        count = len(members)
        tvl = sum(as_float(p.get("tvl")) or 0.0 for p in members)
        units = category_hack_units.get(category, 0.0)
        weighted_losses = category_weighted_losses.get(category, 0.0)
        smoothed_freq = (units + CATEGORY_PRIOR_PROTOCOLS * global_freq_rate) / (count + CATEGORY_PRIOR_PROTOCOLS)
        smoothed_loss = (weighted_losses + CATEGORY_PRIOR_TVL * global_loss_rate) / (tvl + CATEGORY_PRIOR_TVL)
        vector_units = category_hack_units_by_vector.get(category, {})
        total_vector_units = sum(vector_units.get(vector, 0.0) for vector in VECTORS)
        vector_distribution = {
            vector: (vector_units.get(vector, 0.0) + CATEGORY_VECTOR_SMOOTHING * global_mix.get(vector, 0.0))
            / (total_vector_units + CATEGORY_VECTOR_SMOOTHING)
            for vector in VECTORS
        }
        distribution_total = sum(vector_distribution.values()) or 1.0
        vector_distribution = {vector: value / distribution_total for vector, value in vector_distribution.items()}
        category_components[category] = {
            "protocols": count,
            "tvl_usd": tvl,
            "hacks_all": category_all_hacks.get(category, 0),
            "hacks_24m": category_hacks_recent.get(category, 0),
            "losses_usd": category_losses_all.get(category, 0.0),
            "weighted_hacks": units,
            "weighted_losses_usd": weighted_losses,
            "smoothed_freq": smoothed_freq,
            "smoothed_loss": smoothed_loss,
            "vector_distribution": vector_distribution,
        }

    freq_values = [components["smoothed_freq"] for components in category_components.values()]
    loss_values = [components["smoothed_loss"] for components in category_components.values()]

    def log_index(value: float, values: list[float]) -> float:
        if not values:
            return 0.0
        low = math.log10(max(min(values), 1e-12))
        high = math.log10(max(max(values), 1e-12))
        if high - low <= 1e-12:
            return 0.0
        clamped = min(max(math.log10(max(value, 1e-12)), low), high)
        return (clamped - low) / (high - low)

    category_rows: list[dict[str, Any]] = []
    for category, components in category_components.items():
        freq_index = log_index(components["smoothed_freq"], freq_values)
        loss_index = log_index(components["smoothed_loss"], loss_values)
        # Linear mix of the two indices, mapped onto [CATEGORY_FLOOR_POINTS, 20] points.
        mix = 0.5 * freq_index + 0.5 * loss_index
        points_tenths = int(
            round((CATEGORY_FLOOR_POINTS + (PILLAR_CAPS["category"] - CATEGORY_FLOOR_POINTS) * mix) * 10.0)
        )
        components["freq_index"] = freq_index
        components["loss_index"] = loss_index
        components["points_tenths"] = points_tenths
        top_mix = sorted(
            ((vector, share) for vector, share in components["vector_distribution"].items() if share > 0),
            key=lambda item: (-item[1], VECTORS.index(item[0])),
        )[:3]
        category_rows.append(
            {
                "category": category,
                "protocols": components["protocols"],
                "tvl_usd": round(components["tvl_usd"], 2),
                "direct_hacks_all": components["hacks_all"],
                "direct_hacks_24m": components["hacks_24m"],
                "losses_usd": round(components["losses_usd"], 2),
                "weighted_hacks": round(components["weighted_hacks"], 3),
                "weighted_losses_usd": round(components["weighted_losses_usd"], 2),
                "smoothed_hacks_per_protocol": round(components["smoothed_freq"], 5),
                "smoothed_loss_ratio": round(components["smoothed_loss"], 6),
                "freq_index": round(freq_index, 4),
                "loss_index": round(loss_index, 4),
                "category_points": points_tenths / 10.0,
                "vector_mix": "; ".join(f"{vector} {share * 100:.0f}%" for vector, share in top_mix),
            }
        )
    category_rows.sort(key=lambda row: (-row["category_points"], row["category"].lower()))

    # ---- Per-protocol scoring ----
    records: list[dict[str, Any]] = []
    for protocol in scope:
        pid = str(protocol["id"])
        slug = clean_text(protocol.get("slug")) or pid
        name = clean_text(protocol.get("name")) or slug
        category = clean_text(protocol.get("category")) or "Uncategorized"
        tvl = float(as_float(protocol.get("tvl")) or 0.0)
        chains = sorted({clean_text(c) for c in (protocol.get("chains") or []) if clean_text(c)}, key=str.lower)
        chain_count = len(chains)
        audits_raw = as_int(protocol.get("audits"))
        audits_missing = audits_raw is None
        audits = max(0, audits_raw or 0)

        listed_raw = as_float(protocol.get("listedAt"))
        if listed_raw is not None and listed_raw > 0:
            listed_at = iso_date(listed_raw)
            age_years: float | None = max(0.0, (now - listed_raw) / YEAR)
        else:
            listed_at = None
            age_years = None

        # Direct and family-only hacks
        direct_entries = direct_by_pid.get(pid, [])
        fkey = family_key(protocol)
        family_entries = [
            link
            for link in family_links.get(fkey, [])
            if not (link["protocol"] is not None and str(link["protocol"]["id"]) == pid)
        ]

        # Pillar 1: direct exploitation history
        direct_units_total = 0.0
        direct_vector_weights: dict[str, float] = defaultdict(float)
        for link in direct_entries:
            hack = link["hack"]
            unit = hack_unit(hack, now)
            direct_units_total += unit
            add_vector_weight(direct_vector_weights, hack.get("classification"), unit, global_mix)
        direct_tenths = int(round(min(PILLAR_CAPS["history_direct"], 10.0 * direct_units_total) * 10.0))

        # Pillar 2: family exploitation history
        family_units_total = 0.0
        family_vector_weights: dict[str, float] = defaultdict(float)
        for link in family_entries:
            hack = link["hack"]
            unit = hack_unit(hack, now)
            family_units_total += unit
            add_vector_weight(family_vector_weights, hack.get("classification"), unit, global_mix)
        family_tenths = int(round(min(PILLAR_CAPS["history_family"], 5.0 * family_units_total) * 10.0))

        # Pillar 3: category baseline
        category_tenths = int(category_components[category]["points_tenths"])
        category_weights = [category_components[category]["vector_distribution"].get(v, 0.0) for v in VECTORS]

        # Pillar 4: audit coverage. DefiLlama's `audits` field counts smart-contract
        # audits, so it is not applicable to centralized exchanges (CEX).
        is_cex = category == "CEX"
        if is_cex:
            audit_tenths = 0
        else:
            audit_tenths = int(round(min(AUDITS_ZERO_POINTS, AUDITS_ZERO_POINTS * math.exp(-AUDIT_DECAY * audits)) * 10.0))

        # Pillar 5: maturity
        if age_years is None:
            maturity_tenths = 60  # neutral-high: unknown listing date
        elif age_years < 0.5:
            maturity_tenths = 100
        elif age_years < 1.0:
            maturity_tenths = 80
        elif age_years < 2.0:
            maturity_tenths = 55
        elif age_years < 3.0:
            maturity_tenths = 35
        elif age_years < 5.0:
            maturity_tenths = 15
        else:
            maturity_tenths = 5

        # Pillar 6: cross-chain reach / complexity
        complexity_tenths = int(
            round(10.0 * min(1.0, math.log2(max(1, chain_count)) / math.log2(50.0)) * 10.0)
        )

        # Pillar 7: value at risk
        value_ratio = (math.log10(max(tvl, 1.0)) - math.log10(MIN_TVL_DEFAULT)) / (
            math.log10(VALUE_CEILING_TVL) - math.log10(MIN_TVL_DEFAULT)
        )
        value_tenths = int(round(10.0 * PILLAR_CAPS["value"] * min(1.0, max(0.0, value_ratio))))

        pillar_tenths: dict[str, int] = {
            "history_direct": direct_tenths,
            "history_family": family_tenths,
            "category": category_tenths,
            "audits": audit_tenths,
            "maturity": maturity_tenths,
            "complexity": complexity_tenths,
            "value": value_tenths,
        }

        # Allocate every pillar's points across the 13 attack vectors.
        vector_tenths: dict[str, int] = {vector: 0 for vector in VECTORS}

        def spread(points: int, vector_weights: dict[str, float] | list[float]) -> None:
            if isinstance(vector_weights, dict):
                weights = [vector_weights.get(vector, 0.0) for vector in VECTORS]
            else:
                weights = vector_weights
            for vector, portion in zip(VECTORS, allocate_tenths(points, weights)):
                vector_tenths[vector] += portion

        spread(direct_tenths, direct_vector_weights)
        spread(family_tenths, family_vector_weights)
        spread(category_tenths, category_weights)
        spread(audit_tenths, pillar_mixes["audits"])
        spread(maturity_tenths, pillar_mixes["maturity"])
        spread(complexity_tenths, pillar_mixes["complexity"])
        spread(value_tenths, pillar_mixes["value"])

        total_tenths = sum(vector_tenths.values())
        assert total_tenths == sum(pillar_tenths.values())
        score = total_tenths / 10.0

        sorted_vectors = sorted(
            ((vector, tenths) for vector, tenths in vector_tenths.items() if tenths > 0),
            key=lambda item: (-item[1], VECTORS.index(item[0])),
        )
        top_vectors = [{"vector": vector, "points": tenths / 10.0} for vector, tenths in sorted_vectors[:3]]

        def hack_brief(link: dict[str, Any], include_via: bool) -> dict[str, Any]:
            hack = link["hack"]
            brief = {
                "date": iso_date(hack.get("date")),
                "name": clean_text(hack.get("name")),
                "classification": hack.get("classification"),
                "technique": hack.get("technique"),
                "amount_usd": as_float(hack.get("amount")),
                "match": link["match"],
            }
            if include_via:
                via = link["protocol"]
                brief["via_protocol"] = clean_text(via.get("slug")) if via is not None else None
            return brief

        direct_history = sorted(direct_entries, key=lambda link: -hack_timestamp(link["hack"]))
        family_history = sorted(family_entries, key=lambda link: -hack_timestamp(link["hack"]))
        last_direct_ts = hack_timestamp(direct_history[0]["hack"]) or None if direct_history else None
        last_family_ts = hack_timestamp(family_history[0]["hack"]) or None if family_history else None

        flags: list[str] = []
        if is_cex:
            flags.append("audits_not_applicable_cex")
        else:
            if audits == 0:
                flags.append("no_audit_on_record")
            if audits_missing:
                flags.append("audits_field_missing")
        if age_years is None:
            flags.append("age_unknown")
        elif age_years < 1.0:
            flags.append("listed_lt_1y")
        if last_direct_ts is not None:
            if now - last_direct_ts <= 2.0 * YEAR:
                flags.append("hacked_direct_24m")
            elif now - last_direct_ts <= 5.0 * YEAR:
                flags.append("hacked_direct_5y")
        if len(direct_history) >= 2:
            flags.append("repeat_hack_target")
        if family_history:
            flags.append("family_hack_history")
        if chain_count >= 10:
            flags.append("chains_10plus")
        if tvl >= 1_000_000_000:
            flags.append("tvl_1b_plus")
        if not is_cex and audits == 0 and tvl >= 100_000_000:
            flags.append("combo_unaudited_large")
        if not is_cex and audits == 0 and age_years is not None and age_years < 1.0:
            flags.append("combo_unaudited_new")

        record = {
            "rank": 0,  # filled after sorting
            "name": name,
            "slug": slug,
            "defillama_id": pid,
            "category": category,
            "tvl_usd": round(tvl, 2),
            "chain_count": chain_count,
            "chains": chains,
            "audits": audits_raw,
            "audits_missing": audits_missing,
            "listed_at": listed_at,
            "age_years": None if age_years is None else round(age_years, 2),
            "score": score,
            "band": band_for(score),
            "pillars": {pillar: pillar_tenths[pillar] / 10.0 for pillar in PILLARS},
            "vectors": {vector: vector_tenths[vector] / 10.0 for vector in VECTORS},
            "top_vectors": top_vectors,
            "flags": flags,
            "direct_hacks": len(direct_history),
            "family_hacks": len(family_history),
            "direct_losses_usd": round(sum(as_float(link["hack"].get("amount")) or 0.0 for link in direct_history), 2),
            "family_losses_usd": round(sum(as_float(link["hack"].get("amount")) or 0.0 for link in family_history), 2),
            "last_direct_hack": iso_date(last_direct_ts) if last_direct_ts else None,
            "last_family_hack": iso_date(last_family_ts) if last_family_ts else None,
            "hack_history": {
                "direct": [hack_brief(link, include_via=False) for link in direct_history],
                "family": [hack_brief(link, include_via=True) for link in family_history],
            },
            "defillama_url": "https://defillama.com/protocol/" + quote(slug, safe=""),
        }

        # `parent` is kept for convenience (child -> parent family key) only when it differs from slug.
        parent = protocol.get("parentProtocol")
        record["parent"] = parent[len("parent#") :] if isinstance(parent, str) and parent.startswith("parent#") else None
        records.append(record)

    records.sort(key=lambda rec: (-rec["score"], -rec["tvl_usd"], rec["name"].lower(), rec["slug"]))
    for rank, record in enumerate(records, start=1):
        record["rank"] = rank

    # Flattened hack links for the scored snapshot (direct + family evidence).
    record_by_pid = {record["defillama_id"]: record for record in records}
    hack_link_rows: list[dict[str, Any]] = []
    for protocol in scope:
        pid = str(protocol["id"])
        record = record_by_pid.get(pid)
        if record is None:
            continue
        for link in direct_by_pid.get(pid, []):
            hack = link["hack"]
            hack_link_rows.append(
                {
                    "hack_date": iso_date(hack.get("date")),
                    "hack_name": clean_text(hack.get("name")),
                    "classification": hack.get("classification") or "",
                    "technique": hack.get("technique") or "",
                    "amount_usd": hack.get("amount"),
                    "target_type": hack.get("targetType") or "",
                    "link_type": link["match"],
                    "counted_as": "direct",
                    "via_protocol_slug": record["slug"],
                    "protocol_name": record["name"],
                    "protocol_slug": record["slug"],
                    "protocol_category": record["category"],
                    "protocol_tvl_usd": record["tvl_usd"],
                }
            )
        for link in family_links.get(family_key(protocol), []):
            if link["protocol"] is not None and str(link["protocol"]["id"]) == pid:
                continue
            hack = link["hack"]
            hack_link_rows.append(
                {
                    "hack_date": iso_date(hack.get("date")),
                    "hack_name": clean_text(hack.get("name")),
                    "classification": hack.get("classification") or "",
                    "technique": hack.get("technique") or "",
                    "amount_usd": hack.get("amount"),
                    "target_type": hack.get("targetType") or "",
                    "link_type": link["match"],
                    "counted_as": "family",
                    "via_protocol_slug": clean_text(link["protocol"].get("slug")) if link["protocol"] is not None else "",
                    "protocol_name": record["name"],
                    "protocol_slug": record["slug"],
                    "protocol_category": record["category"],
                    "protocol_tvl_usd": record["tvl_usd"],
                }
            )
    hack_link_rows.sort(key=lambda row: (row["hack_date"] or "", row["protocol_slug"]), reverse=True)

    vector_weight_rows: list[dict[str, Any]] = []
    bases = {
        "audits": "Global recency-weighted classification mix of hacks among code/process vectors (Access Control, Protocol Logic, Token & Share Accounting, Oracle Manipulation, Input Validation, Reentrancy)",
        "maturity": "Classification mix of hacks against young protocols (listed <= 2 years before the hack)",
        "complexity": "Classification mix of hacks against multi-chain protocols (>= 5 chains)",
        "value": "Loss-weighted classification mix, each hack capped at $50M",
    }
    for pillar in ("audits", "maturity", "complexity", "value"):
        mix = pillar_mixes[pillar]
        for vector in VECTORS:
            vector_weight_rows.append(
                {
                    "pillar": pillar,
                    "vector": vector,
                    "share_pct": round(mix.get(vector, 0.0) * 100.0, 2),
                    "basis": bases[pillar],
                }
            )
    vector_weight_rows.sort(key=lambda row: (("audits", "maturity", "complexity", "value").index(row["pillar"]), -row["share_pct"], row["vector"]))

    band_counts = Counter(record["band"] for record in records)
    band_order = [label for _, label in BANDS]

    return {
        "records": records,
        "category_rows": category_rows,
        "vector_weight_rows": vector_weight_rows,
        "hack_link_rows": hack_link_rows,
        "global_mix": global_mix,
        "pillar_mixes": pillar_mixes,
        "links": links,
        "band_order": band_order,
        "band_counts": {label: band_counts.get(label, 0) for label in band_order},
        "reference": {
            "global_freq_rate": global_freq_rate,
            "global_loss_rate": global_loss_rate,
            "total_scope_tvl": total_scope_tvl,
            "total_scope_protocols": total_scope_protocols,
            "direct_links": len(direct_links),
            "family_only_links": sum(1 for link in links if link["protocol"] is None and link["family"]),
            "unlinked_hacks": sum(1 for link in links if link["protocol"] is None and not link["family"]),
        },
    }
