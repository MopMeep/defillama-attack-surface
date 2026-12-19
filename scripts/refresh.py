#!/usr/bin/env python3
"""Refresh the DefiLlama hacks dataset and the protocol attack-surface matrix.

Fetches DefiLlama's public /hacks and /protocols endpoints, flattens and
aggregates every hack, links hacks to protocols, scores every protocol with
TVL >= --min-tvl on the attack-surface model (see scripts/risk_model.py and
docs/risk-methodology.md) and rewrites the CSV/JSON files plus the marker
sections of README.md.

Only the Python standard library is required (Python 3.10+).
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import math
import re
import statistics
import sys
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import risk_model as rm  # noqa: E402

API_BASE = "https://api.llama.fi"
HACKS_URL = f"{API_BASE}/hacks"
PROTOCOLS_URL = f"{API_BASE}/protocols"
USER_AGENT = "MopMeep/defillama-attack-surface (+https://github.com/MopMeep/defillama-attack-surface)"
DEFAULT_MIN_TVL = 500_000.0
DEFAULT_LARGE_TVL = 100_000_000.0

# ---------------------------------------------------------------------------
# Column definitions
# ---------------------------------------------------------------------------

HACK_COLUMNS = [
    "date",
    "year",
    "name",
    "classification",
    "technique",
    "amount_usd",
    "returned_funds_usd",
    "bridge_hack",
    "chains",
    "chain_count",
    "target_type",
    "language",
    "defillama_id",
    "parent_protocol_id",
    "source",
    "description",
    "link_type",
    "link_scope",
    "linked_protocol_slug",
    "linked_protocol_name",
    "family_key",
    "in_risk_matrix",
]
YEAR_COLUMNS = [
    "year",
    "hacks",
    "hacks_with_amount",
    "losses_usd",
    "median_loss_usd",
    "returned_funds_usd",
    "bridge_hacks",
    "bridge_losses_usd",
]
CLASSIFICATION_COLUMNS = [
    "classification",
    "hacks",
    "share_of_hacks_pct",
    "hacks_last_2y",
    "losses_usd",
    "losses_last_2y_usd",
    "share_of_losses_pct",
    "median_loss_usd",
    "top_technique",
    "top_target_type",
]
TECHNIQUE_COLUMNS = [
    "technique",
    "dominant_classification",
    "hacks",
    "share_of_hacks_pct",
    "hacks_last_2y",
    "losses_usd",
    "losses_last_2y_usd",
    "median_loss_usd",
]
TARGET_TYPE_COLUMNS = [
    "target_type",
    "hacks",
    "share_of_hacks_pct",
    "hacks_last_2y",
    "losses_usd",
    "losses_last_2y_usd",
    "share_of_losses_pct",
    "median_loss_usd",
]
CHAIN_COLUMNS = [
    "chain",
    "hacks_mentioned",
    "share_of_chain_mentions_pct",
    "hacks_last_2y",
    "losses_attributed_usd",
    "losses_attributed_last_2y_usd",
]
PROTOCOL_CATEGORY_HACK_COLUMNS = [
    "category",
    "protocols_in_scope",
    "protocols_with_direct_hacks",
    "hacks_all",
    "hacks_last_2y",
    "losses_usd",
    "losses_last_2y_usd",
    "distinct_vectors",
    "top_classification",
]
HISTORY_COLUMNS = [
    "hack_date",
    "hack_name",
    "classification",
    "technique",
    "amount_usd",
    "target_type",
    "link_type",
    "counted_as",
    "via_protocol_slug",
    "protocol_name",
    "protocol_slug",
    "protocol_category",
    "protocol_tvl_usd",
]
PILLAR_COLUMN_KEYS = {pillar: f"pillar_{pillar}" for pillar in rm.PILLARS}
VECTOR_COLUMN_KEYS = {
    vector: "vector_" + re.sub(r"[^a-z0-9]+", "_", vector.lower()).strip("_") for vector in rm.VECTORS
}
RISK_PROTOCOL_COLUMNS = [
    "rank",
    "name",
    "slug",
    "defillama_id",
    "category",
    "tvl_usd",
    "chain_count",
    "audits",
    "audits_missing",
    "listed_at",
    "age_years",
    "score",
    "band",
    *PILLAR_COLUMN_KEYS.values(),
    *VECTOR_COLUMN_KEYS.values(),
    "top_vectors",
    "flags",
    "direct_hacks",
    "family_hacks",
    "direct_losses_usd",
    "family_losses_usd",
    "last_direct_hack",
    "last_family_hack",
    "defillama_url",
]
MATRIX_COLUMNS = [
    "protocol_rank",
    "protocol_name",
    "protocol_slug",
    "protocol_category",
    "protocol_tvl_usd",
    "vector",
    "points",
    "share_of_score_pct",
]
RISK_CATEGORY_COLUMNS = [
    "category",
    "protocols",
    "tvl_usd",
    "direct_hacks_all",
    "direct_hacks_24m",
    "losses_usd",
    "weighted_hacks",
    "weighted_losses_usd",
    "smoothed_hacks_per_protocol",
    "smoothed_loss_ratio",
    "freq_index",
    "loss_index",
    "category_points",
    "vector_mix",
]
VECTOR_WEIGHT_COLUMNS = ["pillar", "vector", "share_pct", "basis"]

FLAG_LABELS = {
    "no_audit_on_record": "no audit on record",
    "audits_field_missing": "audits field missing",
    "age_unknown": "listing date unknown",
    "listed_lt_1y": "listed < 1y ago",
    "hacked_direct_24m": "direct hack in last 24m",
    "hacked_direct_5y": "direct hack 2-5y ago",
    "repeat_hack_target": "hacked 2+ times",
    "family_hack_history": "family hack history",
    "chains_10plus": "10+ chains",
    "tvl_1b_plus": "TVL ≥ $1B",
    "combo_unaudited_large": "unaudited + TVL ≥ $100M",
    "combo_unaudited_new": "unaudited + listed < 1y",
    "audits_not_applicable_cex": "audits n/a (CEX)",
}
README_FLAG_ORDER = list(FLAG_LABELS)

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def clean(value: Any) -> str:
    if value is None:
        return ""
    return " ".join(str(value).split())


def iso_utc(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def most_common_label(counter: Counter) -> str:
    if not counter:
        return ""
    return min(counter.items(), key=lambda item: (-item[1], item[0]))[0]


def share(part: float, total: float) -> float:
    return (part / total * 100.0) if total else 0.0


def format_cell(column: str, value: Any) -> Any:
    """Render a value for CSV: blanks for None, plain ints, tidy floats."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if column in {"age_years"}:
            return f"{value:.2f}"
        if column in {"weighted_hacks"}:
            return f"{value:.3f}"
        if column in {"freq_index", "loss_index"}:
            return f"{value:.4f}"
        if column == "smoothed_hacks_per_protocol":
            return f"{value:.5f}"
        if column == "smoothed_loss_ratio":
            return f"{value:.6f}"
        if column.endswith("_usd") or column.endswith("_pct") or column == "median_loss_usd":
            return f"{value:.2f}"
        if column.startswith("pillar_") or column.startswith("vector_") or column in {"score", "points", "category_points"}:
            return f"{value:.1f}"
        return f"{value:g}"
    return str(value)


def write_csv(path: Path, columns: list[str], rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({column: format_cell(column, row.get(column)) for column in columns})


def write_json(path: Path, payload: Any) -> None:
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
        handle.write("\n")


# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------


def fetch_json(url: str, *, retries: int = 4, timeout: float = 120.0) -> Any:
    """GET a JSON document with retries and gzip support."""
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "application/json",
                "Accept-Encoding": "gzip",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = response.read()
                if response.headers.get("Content-Encoding", "").lower() == "gzip":
                    body = gzip.decompress(body)
                return json.loads(body)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
            last_error = error
            if attempt == retries:
                break
            delay = min(2**attempt, 20)
            print(
                f"  ! {url} attempt {attempt}/{retries} failed ({error}); retrying in {delay}s",
                file=sys.stderr,
            )
            time.sleep(delay)
    raise SystemExit(f"error: failed to fetch {url}: {last_error}")


# ---------------------------------------------------------------------------
# Hack flattening and aggregates
# ---------------------------------------------------------------------------


def hack_sort_key(hack: dict[str, Any]) -> tuple[float, str, float]:
    return (-rm.hack_timestamp(hack), clean(hack.get("name")).lower(), -(rm.as_float(hack.get("amount")) or 0.0))


def hack_chains(hack: dict[str, Any]) -> list[str]:
    seen: list[str] = []
    for chain in hack.get("chain") or []:
        label = clean(chain)
        if label and label not in seen:
            seen.append(label)
    return seen


def flatten_hacks(
    hacks: list[dict[str, Any]],
    links: list[dict[str, Any]],
    scope_ids: set[str],
) -> list[dict[str, Any]]:
    """One row per hack, with raw fields plus derived linking columns."""
    link_by_index = {link["hack_index"]: link for link in links}
    rows: list[dict[str, Any]] = []
    for index, hack in enumerate(hacks):
        link = link_by_index.get(index, {"match": None, "protocol": None, "family": None})
        protocol = link["protocol"]
        date = rm.iso_date(hack.get("date")) or ""
        chains = hack_chains(hack)
        if protocol is not None:
            scope = "direct_in_scope" if str(protocol["id"]) in scope_ids else "direct_out_of_scope"
        elif link.get("family"):
            scope = "family_only"
        else:
            scope = "unlinked"
        raw_id = hack.get("defillamaId")
        raw_parent = hack.get("parentProtocolId")
        rows.append(
            {
                "date": date,
                "year": date[:4],
                "name": clean(hack.get("name")),
                "classification": clean(hack.get("classification")),
                "technique": clean(hack.get("technique")),
                "amount_usd": rm.as_float(hack.get("amount")),
                "_amount_key": rm.as_float(hack.get("amount")) or 0.0,
                "returned_funds_usd": rm.as_float(hack.get("returnedFunds")),
                "bridge_hack": bool(hack.get("bridgeHack")),
                "chains": "; ".join(chains),
                "chain_count": len(chains),
                "target_type": clean(hack.get("targetType")),
                "language": clean(hack.get("language")),
                "defillama_id": "" if raw_id is None else str(raw_id),
                "parent_protocol_id": "" if raw_parent is None else str(raw_parent),
                "source": clean(hack.get("source")),
                "description": clean(hack.get("description")),
                "link_type": link.get("match") or "",
                "link_scope": scope,
                "linked_protocol_slug": clean(protocol.get("slug")) if protocol is not None else "",
                "linked_protocol_name": clean(protocol.get("name")) if protocol is not None else "",
                "family_key": link.get("family") or "",
                "in_risk_matrix": "yes" if scope == "direct_in_scope" else "no",
            }
        )
    rows.sort(key=lambda row: (row["name"].lower(), row["_amount_key"]))
    rows.sort(key=lambda row: (row["date"], row["_amount_key"]), reverse=True)
    for row in rows:
        row.pop("_amount_key", None)
    return rows


def amount_list(hacks: list[dict[str, Any]]) -> list[float]:
    return [value for value in (rm.as_float(hack.get("amount")) for hack in hacks) if value is not None]


def build_by_year(hacks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for hack in hacks:
        date = rm.iso_date(hack.get("date"))
        if date:
            groups[date[:4]].append(hack)
    rows: list[dict[str, Any]] = []
    for year in sorted(groups):
        items = groups[year]
        amounts = amount_list(items)
        bridge = [hack for hack in items if hack.get("bridgeHack")]
        rows.append(
            {
                "year": int(year),
                "hacks": len(items),
                "hacks_with_amount": len(amounts),
                "losses_usd": round(sum(amounts), 2),
                "median_loss_usd": round(statistics.median(amounts), 2) if amounts else None,
                "returned_funds_usd": round(sum(rm.as_float(h.get("returnedFunds")) or 0.0 for h in items), 2),
                "bridge_hacks": len(bridge),
                "bridge_losses_usd": round(sum(rm.as_float(h.get("amount")) or 0.0 for h in bridge), 2),
            }
        )
    return rows


def build_by_classification(hacks: list[dict[str, Any]], recent_cutoff: float) -> list[dict[str, Any]]:
    total_hacks = len(hacks)
    total_losses = sum(rm.as_float(hack.get("amount")) or 0.0 for hack in hacks)
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for hack in hacks:
        groups[clean(hack.get("classification")) or "Unclassified"].append(hack)
    rows: list[dict[str, Any]] = []
    for label, items in groups.items():
        amounts = amount_list(items)
        recent = [hack for hack in items if rm.hack_timestamp(hack) >= recent_cutoff]
        techniques = Counter(clean(hack.get("technique")) or "Unknown" for hack in items)
        targets = Counter(clean(hack.get("targetType")) or "Unspecified" for hack in items)
        rows.append(
            {
                "classification": label,
                "hacks": len(items),
                "share_of_hacks_pct": round(share(len(items), total_hacks), 2),
                "hacks_last_2y": len(recent),
                "losses_usd": round(sum(amounts), 2),
                "losses_last_2y_usd": round(sum(rm.as_float(h.get("amount")) or 0.0 for h in recent), 2),
                "share_of_losses_pct": round(share(sum(amounts), total_losses), 2),
                "median_loss_usd": round(statistics.median(amounts), 2) if amounts else None,
                "top_technique": most_common_label(techniques),
                "top_target_type": most_common_label(targets),
            }
        )
    rows.sort(key=lambda row: (-row["hacks"], row["classification"].lower()))
    return rows


def build_by_technique(hacks: list[dict[str, Any]], recent_cutoff: float) -> list[dict[str, Any]]:
    total_hacks = len(hacks)
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for hack in hacks:
        groups[clean(hack.get("technique")) or "Unknown"].append(hack)
    rows: list[dict[str, Any]] = []
    for label, items in groups.items():
        amounts = amount_list(items)
        recent = [hack for hack in items if rm.hack_timestamp(hack) >= recent_cutoff]
        labels = Counter(clean(hack.get("classification")) or "Unclassified" for hack in items)
        rows.append(
            {
                "technique": label,
                "dominant_classification": most_common_label(labels),
                "hacks": len(items),
                "share_of_hacks_pct": round(share(len(items), total_hacks), 2),
                "hacks_last_2y": len(recent),
                "losses_usd": round(sum(amounts), 2),
                "losses_last_2y_usd": round(sum(rm.as_float(h.get("amount")) or 0.0 for h in recent), 2),
                "median_loss_usd": round(statistics.median(amounts), 2) if amounts else None,
            }
        )
    rows.sort(key=lambda row: (-row["hacks"], -row["losses_usd"], row["technique"].lower()))
    return rows


def build_by_target_type(hacks: list[dict[str, Any]], recent_cutoff: float) -> list[dict[str, Any]]:
    total_hacks = len(hacks)
    total_losses = sum(rm.as_float(hack.get("amount")) or 0.0 for hack in hacks)
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for hack in hacks:
        groups[clean(hack.get("targetType")) or "Unspecified"].append(hack)
    rows: list[dict[str, Any]] = []
    for label, items in groups.items():
        amounts = amount_list(items)
        recent = [hack for hack in items if rm.hack_timestamp(hack) >= recent_cutoff]
        rows.append(
            {
                "target_type": label,
                "hacks": len(items),
                "share_of_hacks_pct": round(share(len(items), total_hacks), 2),
                "hacks_last_2y": len(recent),
                "losses_usd": round(sum(amounts), 2),
                "losses_last_2y_usd": round(sum(rm.as_float(h.get("amount")) or 0.0 for h in recent), 2),
                "share_of_losses_pct": round(share(sum(amounts), total_losses), 2),
                "median_loss_usd": round(statistics.median(amounts), 2) if amounts else None,
            }
        )
    rows.sort(key=lambda row: (-row["hacks"], -row["losses_usd"], row["target_type"].lower()))
    return rows


def build_by_chain(hacks: list[dict[str, Any]], recent_cutoff: float) -> list[dict[str, Any]]:
    """Per-chain totals. A hack is attributed in full to every chain it lists."""
    stats: dict[str, dict[str, float]] = defaultdict(lambda: {"hacks": 0, "recent": 0, "losses": 0.0, "recent_losses": 0.0})
    for hack in hacks:
        amount = rm.as_float(hack.get("amount")) or 0.0
        is_recent = rm.hack_timestamp(hack) >= recent_cutoff
        for chain in hack_chains(hack):
            entry = stats[chain]
            entry["hacks"] += 1
            entry["losses"] += amount
            if is_recent:
                entry["recent"] += 1
                entry["recent_losses"] += amount
    total_mentions = sum(entry["hacks"] for entry in stats.values())
    rows = [
        {
            "chain": chain,
            "hacks_mentioned": int(entry["hacks"]),
            "share_of_chain_mentions_pct": round(share(entry["hacks"], total_mentions), 2),
            "hacks_last_2y": int(entry["recent"]),
            "losses_attributed_usd": round(entry["losses"], 2),
            "losses_attributed_last_2y_usd": round(entry["recent_losses"], 2),
        }
        for chain, entry in stats.items()
    ]
    rows.sort(key=lambda row: (-row["hacks_mentioned"], -row["losses_attributed_usd"], row["chain"].lower()))
    return rows


def build_protocol_category_hacks(
    protocols: list[dict[str, Any]],
    links: list[dict[str, Any]],
    scope_ids: set[str],
    recent_cutoff: float,
) -> list[dict[str, Any]]:
    """Hack counts and losses grouped by the DefiLlama category of the victim protocol."""
    scope_protocols: dict[str, dict[str, Any]] = {}
    for protocol in protocols:
        pid = str(protocol.get("id"))
        if pid in scope_ids:
            scope_protocols[pid] = protocol

    protocols_per_category: Counter = Counter()
    for protocol in scope_protocols.values():
        protocols_per_category[clean(protocol.get("category")) or "Uncategorized"] += 1

    category_hacks: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for link in links:
        protocol = link["protocol"]
        if protocol is None:
            continue
        pid = str(protocol["id"])
        if pid not in scope_ids:
            continue
        category = clean(protocol.get("category")) or "Uncategorized"
        category_hacks[category].append(link["hack"])

    rows: list[dict[str, Any]] = []
    for category, count in protocols_per_category.items():
        items = category_hacks.get(category, [])
        amounts = amount_list(items)
        recent = [hack for hack in items if rm.hack_timestamp(hack) >= recent_cutoff]
        hacked_protocols = {
            str(link["protocol"]["id"])
            for link in links
            if link["protocol"] is not None
            and str(link["protocol"]["id"]) in scope_ids
            and (clean(link["protocol"].get("category")) or "Uncategorized") == category
        }
        labels = Counter(clean(hack.get("classification")) or "Unclassified" for hack in items)
        rows.append(
            {
                "category": category,
                "protocols_in_scope": count,
                "protocols_with_direct_hacks": len(hacked_protocols),
                "hacks_all": len(items),
                "hacks_last_2y": len(recent),
                "losses_usd": round(sum(amounts), 2),
                "losses_last_2y_usd": round(sum(rm.as_float(h.get("amount")) or 0.0 for h in recent), 2),
                "distinct_vectors": len(labels),
                "top_classification": most_common_label(labels),
            }
        )
    rows.sort(key=lambda row: (-row["hacks_all"], -row["losses_usd"], row["category"].lower()))
    return rows


# ---------------------------------------------------------------------------
# README rendering
# ---------------------------------------------------------------------------


def md_escape(text: Any) -> str:
    return str(text).replace("\\", "\\\\").replace("|", "\\|")


def fmt_usd(value: float | None) -> str:
    """Compact USD: $27.74B, $848.0M, $645K, $0."""
    if value is None:
        return "–"
    number = float(value)
    sign = "-" if number < 0 else ""
    number = abs(number)
    for suffix, scale in (("T", 1e12), ("B", 1e9), ("M", 1e6), ("K", 1e3)):
        if number >= scale:
            if suffix == "K":
                if number >= 100_000:
                    return f"{sign}${number / scale:,.0f}K"
                if number >= 10_000:
                    return f"{sign}${number / scale:,.1f}K"
                return f"{sign}${number / scale:.2f}K"
            return f"{sign}${number / scale:.2f}{suffix}"
    return f"{sign}${number:,.0f}"


def fmt_audits(record: dict[str, Any]) -> str:
    if record["category"] == "CEX":
        return "n/a (CEX)"
    if record["audits"] is None:
        return "missing"
    return str(record["audits"])


def fmt_hacks_cell(record: dict[str, Any]) -> str:
    return f"{record['direct_hacks']} + {record['family_hacks']}"


def fmt_top_vectors(record: dict[str, Any], limit: int = 3) -> str:
    parts = [f"{item['vector']} {item['points']:.1f}" for item in record["top_vectors"][:limit]]
    return "; ".join(parts) if parts else "–"


def render_stats(snapshot: dict[str, Any]) -> str:
    generated = snapshot["generated_at"].replace("T", " ").rstrip("Z")
    hacks = snapshot["hacks"]
    risk = snapshot["risk"]
    linking = hacks["linking"]
    bands = " · ".join(
        f"{entry['band']} {entry['protocols']:,}" for entry in reversed(risk["bands"])
    )
    return "\n".join(
        [
            f"- **Snapshot (UTC):** {generated}",
            f"- **Sources:** [DefiLlama `/hacks`]({hacks['source_url']}) — {hacks['records']:,} incidents "
            f"({hacks['first_date']} → {hacks['last_date']}); "
            f"[DefiLlama `/protocols`]({snapshot['sources']['protocols']}) — "
            f"{snapshot['protocols_listed_by_source']:,} protocols listed",
            f"- **Recorded losses (gross):** {fmt_usd(hacks['total_losses_usd'])} across "
            f"{hacks['with_amount']:,} incidents with an amount; `returnedFunds` is populated for "
            f"{hacks['returned_funds_records']} incidents totalling {fmt_usd(hacks['returned_funds_usd'])}",
            f"- **Bridge hacks:** {hacks['bridge_hacks']:,} incidents, {fmt_usd(hacks['bridge_losses_usd'])}",
            f"- **Last 24 months (since {hacks['last_2y']['since']}):** {hacks['last_2y']['records']:,} incidents, "
            f"{fmt_usd(hacks['last_2y']['losses_usd'])}",
            f"- **Risk matrix:** {risk['protocols_scored']:,} protocols with TVL ≥ "
            f"{fmt_usd(risk['min_tvl_usd'])} scored on {len(rm.PILLARS)} pillars × {len(rm.VECTORS)} attack vectors; "
            f"scored TVL {fmt_usd(risk['total_tvl_usd'])}",
            f"- **Band distribution:** {bands}",
            f"- **Hack → protocol linking:** {linking['direct_in_scope_hacks']:,} hacks linked directly to scored "
            f"protocols ({linking['scored_protocols_with_direct_hacks']:,} protocols), "
            f"{linking['family_only_hacks']:,} linked only via protocol family, "
            f"{linking['direct_out_of_scope_hacks']:,} linked to protocols outside the scored set, "
            f"{linking['unlinked_hacks']:,} unlinked",
        ]
    )


def render_top_hacks(hacks: list[dict[str, Any]], limit: int) -> str:
    lines = [
        "| # | Date | Incident | Target type | Classification | Technique | Loss (gross) |",
        "|---:|---|---|---|---|---|---:|",
    ]
    by_amount = sorted(
        hacks,
        key=lambda hack: (
            -(rm.as_float(hack.get("amount")) or 0.0),
            rm.hack_timestamp(hack),
            clean(hack.get("name")).lower(),
        ),
    )
    for rank, hack in enumerate(by_amount[:limit], start=1):
        lines.append(
            f"| {rank} | {rm.iso_date(hack.get('date')) or '–'} | {md_escape(clean(hack.get('name')) or '–')} | "
            f"{md_escape(clean(hack.get('targetType')) or '–')} | "
            f"{md_escape(clean(hack.get('classification')) or 'Unclassified')} | "
            f"{md_escape(clean(hack.get('technique')) or 'Unknown')} | "
            f"{fmt_usd(rm.as_float(hack.get('amount')))} |"
        )
    return "\n".join(lines)


def render_classifications(rows: list[dict[str, Any]]) -> str:
    lines = [
        "| Classification | Incidents | Last 24m | Losses (gross) | Last 24m losses | Median loss | Most common technique |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    for row in rows:
        lines.append(
            f"| {md_escape(row['classification'])} | {row['hacks']:,} | {row['hacks_last_2y']:,} | "
            f"{fmt_usd(row['losses_usd'])} | {fmt_usd(row['losses_last_2y_usd'])} | "
            f"{fmt_usd(row['median_loss_usd'])} | {md_escape(row['top_technique'])} |"
        )
    return "\n".join(lines)


def render_band_table(snapshot: dict[str, Any]) -> str:
    lines = [
        "| Band | Score | Protocols | Share |",
        "|---|---|---:|---:|",
    ]
    for entry in reversed(snapshot["risk"]["bands"]):
        upper = entry["max_score_exclusive"]
        lower = entry["min_score_inclusive"]
        if upper is None:
            span = f"≥ {lower:.1f}"
        elif lower == 0:
            span = f"< {upper:.1f}"
        else:
            span = f"{lower:.1f} – <{upper:.1f}"
        lines.append(
            f"| {entry['band']} | {span} | {entry['protocols']:,} | {entry['share_pct']:.2f}% |"
        )
    return "\n".join(lines)


def render_risk_table(records: list[dict[str, Any]], limit: int) -> str:
    lines = [
        "| # | Protocol | Category | TVL | Score | Band | Audits | Hacks (direct + family) | Top vectors (points) |",
        "|---:|---|---|---:|---:|---|---:|---:|---|",
    ]
    for record in records[:limit]:
        lines.append(
            f"| {record['rank']} | [{md_escape(record['name'])}]({record['defillama_url']}) | "
            f"{md_escape(record['category'])} | {fmt_usd(record['tvl_usd'])} | {record['score']:.1f} | "
            f"{record['band']} | {fmt_audits(record)} | {fmt_hacks_cell(record)} | "
            f"{md_escape(fmt_top_vectors(record))} |"
        )
    return "\n".join(lines)


def render_category_baseline(rows: list[dict[str, Any]], limit: int) -> str:
    lines = [
        "| Category | Protocols | Direct hacks (all / 24m) | Direct losses | Baseline points (of 20) | Top vectors |",
        "|---|---:|---:|---:|---:|---|",
    ]
    for row in rows[:limit]:
        lines.append(
            f"| {md_escape(row['category'])} | {row['protocols']:,} | "
            f"{row['direct_hacks_all']:,} / {row['direct_hacks_24m']:,} | {fmt_usd(row['losses_usd'])} | "
            f"{row['category_points']:.1f} | {md_escape(row['vector_mix'])} |"
        )
    return "\n".join(lines)


def update_readme(path: Path, sections: dict[str, str]) -> bool:
    """Replace the content between <!-- NAME:START --> / <!-- NAME:END --> markers."""
    if not path.is_file():
        print(f"  ! {path} not found; skipping README update (use --no-readme to silence)", file=sys.stderr)
        return False
    text = path.read_text(encoding="utf-8")
    for key, body in sections.items():
        start_marker, end_marker = f"<!-- {key}:START -->", f"<!-- {key}:END -->"
        start = text.find(start_marker)
        end = text.find(end_marker)
        if start == -1 or end == -1 or end < start:
            print(f"  ! README markers for {key} not found; skipping that section", file=sys.stderr)
            continue
        text = text[: start + len(start_marker)] + "\n" + body.strip() + "\n" + text[end:]
    path.write_text(text, encoding="utf-8")
    return True


# ---------------------------------------------------------------------------
# Output assembly
# ---------------------------------------------------------------------------


def collect_rows(model: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Turn the model's nested records into flat rows for protocols.csv and matrix.csv."""
    protocol_rows: list[dict[str, Any]] = []
    matrix_rows: list[dict[str, Any]] = []
    for record in model["records"]:
        row: dict[str, Any] = {
            "rank": record["rank"],
            "name": record["name"],
            "slug": record["slug"],
            "defillama_id": record["defillama_id"],
            "category": record["category"],
            "tvl_usd": record["tvl_usd"],
            "chain_count": record["chain_count"],
            "audits": record["audits"],
            "audits_missing": record["audits_missing"],
            "listed_at": record["listed_at"] or "",
            "age_years": record["age_years"],
            "score": record["score"],
            "band": record["band"],
            "top_vectors": "; ".join(f"{item['vector']} {item['points']:.1f}" for item in record["top_vectors"]),
            "flags": "; ".join(record["flags"]),
            "direct_hacks": record["direct_hacks"],
            "family_hacks": record["family_hacks"],
            "direct_losses_usd": record["direct_losses_usd"],
            "family_losses_usd": record["family_losses_usd"],
            "last_direct_hack": record["last_direct_hack"] or "",
            "last_family_hack": record["last_family_hack"] or "",
            "defillama_url": record["defillama_url"],
        }
        for pillar, column in PILLAR_COLUMN_KEYS.items():
            row[column] = record["pillars"][pillar]
        for vector, column in VECTOR_COLUMN_KEYS.items():
            row[column] = record["vectors"][vector]
        protocol_rows.append(row)

        for vector in rm.VECTORS:
            points = record["vectors"][vector]
            matrix_rows.append(
                {
                    "protocol_rank": record["rank"],
                    "protocol_name": record["name"],
                    "protocol_slug": record["slug"],
                    "protocol_category": record["category"],
                    "protocol_tvl_usd": record["tvl_usd"],
                    "vector": vector,
                    "points": points,
                    "share_of_score_pct": round(share(points, record["score"]), 2),
                }
            )
    return protocol_rows, matrix_rows


def build_snapshot(
    *,
    now: float,
    min_tvl: float,
    raw_protocols: list[dict[str, Any]],
    hacks: list[dict[str, Any]],
    model: dict[str, Any],
    year_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    records = model["records"]
    scores = [record["score"] for record in records]
    sorted_scores = sorted(scores)
    amounts = amount_list(hacks)
    bridge = [hack for hack in hacks if hack.get("bridgeHack")]
    recent_cutoff = now - 2.0 * rm.YEAR
    recent = [hack for hack in hacks if rm.hack_timestamp(hack) >= recent_cutoff]
    dates = [rm.iso_date(hack.get("date")) for hack in hacks if rm.iso_date(hack.get("date"))]

    scope_ids = {record["defillama_id"] for record in records}
    direct_in_scope = sum(
        1 for link in model["links"] if link["protocol"] is not None and str(link["protocol"]["id"]) in scope_ids
    )
    direct_out = sum(
        1 for link in model["links"] if link["protocol"] is not None and str(link["protocol"]["id"]) not in scope_ids
    )
    family_only = sum(1 for link in model["links"] if link["protocol"] is None and link["family"])
    unlinked = sum(1 for link in model["links"] if link["protocol"] is None and not link["family"])

    bands: list[dict[str, Any]] = []
    lower = 0.0
    for upper, label in rm.BANDS:
        count = model["band_counts"].get(label, 0)
        bands.append(
            {
                "band": label,
                "min_score_inclusive": lower,
                "max_score_exclusive": None if math.isinf(upper) else upper,
                "protocols": count,
                "share_pct": round(share(count, len(records)), 2),
            }
        )
        lower = upper

    pillar_means = {
        pillar: round(statistics.mean([record["pillars"][pillar] for record in records]) if records else 0.0, 2)
        for pillar in rm.PILLARS
    }
    vector_totals = {
        vector: round(sum(record["vectors"][vector] for record in records), 1) for vector in rm.VECTORS
    }

    return {
        "generated_at": iso_utc(now),
        "sources": {"hacks": HACKS_URL, "protocols": PROTOCOLS_URL},
        "protocols_listed_by_source": len(raw_protocols),
        "hacks": {
            "source_url": HACKS_URL,
            "records": len(hacks),
            "first_date": min(dates) if dates else None,
            "last_date": max(dates) if dates else None,
            "years": len(year_rows),
            "with_amount": len(amounts),
            "total_losses_usd": round(sum(amounts), 2),
            "median_loss_usd": round(statistics.median(amounts), 2) if amounts else None,
            "returned_funds_records": sum(1 for hack in hacks if rm.as_float(hack.get("returnedFunds")) is not None),
            "returned_funds_usd": round(sum(rm.as_float(hack.get("returnedFunds")) or 0.0 for hack in hacks), 2),
            "bridge_hacks": len(bridge),
            "bridge_losses_usd": round(sum(rm.as_float(hack.get("amount")) or 0.0 for hack in bridge), 2),
            "last_2y": {
                "since": rm.iso_date(recent_cutoff),
                "records": len(recent),
                "losses_usd": round(sum(rm.as_float(hack.get("amount")) or 0.0 for hack in recent), 2),
            },
            "unclassified": sum(1 for hack in hacks if clean(hack.get("classification")) == ""),
            "unknown_technique": sum(1 for hack in hacks if clean(hack.get("technique")) == ""),
            "missing_chain": sum(1 for hack in hacks if not hack_chains(hack)),
            "linking": {
                "direct_in_scope_hacks": direct_in_scope,
                "direct_out_of_scope_hacks": direct_out,
                "family_only_hacks": family_only,
                "unlinked_hacks": unlinked,
                "scored_protocols_with_direct_hacks": sum(1 for record in records if record["direct_hacks"]),
                "scored_protocols_with_family_only_hacks": sum(
                    1 for record in records if record["family_hacks"] and not record["direct_hacks"]
                ),
                "scored_protocols_with_any_hack_link": sum(
                    1 for record in records if record["direct_hacks"] or record["family_hacks"]
                ),
            },
        },
        "risk": {
            "model_version": "1.0",
            "min_tvl_usd": min_tvl,
            "protocols_scored": len(records),
            "total_tvl_usd": round(sum(record["tvl_usd"] for record in records), 2),
            "score": {
                "min": min(scores) if scores else None,
                "median": round(statistics.median(scores), 2) if scores else None,
                "mean": round(statistics.mean(scores), 2) if scores else None,
                "p90": sorted_scores[int(0.90 * (len(sorted_scores) - 1))] if sorted_scores else None,
                "p99": sorted_scores[int(0.99 * (len(sorted_scores) - 1))] if sorted_scores else None,
                "max": max(scores) if scores else None,
            },
            "bands": bands,
            "pillar_caps": dict(rm.PILLAR_CAPS),
            "pillar_means": pillar_means,
            "vector_total_points": vector_totals,
            "reference": {
                "global_freq_rate": round(model["reference"]["global_freq_rate"], 6),
                "global_loss_rate": round(model["reference"]["global_loss_rate"], 6),
                "direct_links": model["reference"]["direct_links"],
                "family_only_links": model["reference"]["family_only_links"],
                "unlinked_links": model["reference"]["unlinked_hacks"],
            },
        },
        "model_constants": {
            "vectors": rm.VECTORS,
            "pillars": rm.PILLARS,
            "bands": [
                {"band": label, "upper_bound_exclusive": None if math.isinf(upper) else upper}
                for upper, label in rm.BANDS
            ],
            "category_floor_points": rm.CATEGORY_FLOOR_POINTS,
            "category_prior_protocols": rm.CATEGORY_PRIOR_PROTOCOLS,
            "category_prior_tvl_usd": rm.CATEGORY_PRIOR_TVL,
            "category_vector_smoothing": rm.CATEGORY_VECTOR_SMOOTHING,
            "young_protocol_years": rm.YOUNG_PROTOCOL_YEARS,
            "multichain_cutoff": rm.MULTICHAIN_CUTOFF,
            "audit_decay": rm.AUDIT_DECAY,
            "audits_zero_points": rm.AUDITS_ZERO_POINTS,
            "value_ceiling_tvl_usd": rm.VALUE_CEILING_TVL,
            "value_cap_per_hack_usd": rm.VALUE_CAP_PER_HACK,
        },
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Fetch DefiLlama hacks and protocols, rebuild the hacks dataset, "
            "score protocols on the attack-surface matrix and refresh README tables."
        )
    )
    parser.add_argument(
        "--min-tvl",
        type=float,
        default=DEFAULT_MIN_TVL,
        help=f"minimum TVL in USD for a protocol to be scored (default: {DEFAULT_MIN_TVL:,.0f}; use 0 for all)",
    )
    parser.add_argument("--output-dir", type=Path, default=Path("data"), help="directory for generated data files")
    parser.add_argument("--readme", type=Path, default=Path("README.md"), help="README file whose marker sections are refreshed")
    parser.add_argument("--no-readme", action="store_true", help="do not touch the README")
    parser.add_argument("--top-hacks", type=int, default=20, help="rows in the README largest-hacks table (default: 20)")
    parser.add_argument("--top", type=int, default=20, help="rows in the README overall risk table (default: 20)")
    parser.add_argument("--top-large", type=int, default=15, help="rows in the README large-DeFi risk table (default: 15)")
    parser.add_argument(
        "--large-tvl",
        type=float,
        default=DEFAULT_LARGE_TVL,
        help=f"TVL threshold for the README large-DeFi table (default: {DEFAULT_LARGE_TVL:,.0f})",
    )
    parser.add_argument("--categories", type=int, default=20, help="rows in the README category baseline table (default: 20)")
    parser.add_argument("--timeout", type=float, default=120.0, help="HTTP timeout per request in seconds (default: 120)")
    args = parser.parse_args(argv)
    if not math.isfinite(args.min_tvl) or args.min_tvl < 0:
        parser.error("--min-tvl must be a finite number >= 0")
    if not math.isfinite(args.large_tvl) or args.large_tvl < 0:
        parser.error("--large-tvl must be a finite number >= 0")
    if min(args.top_hacks, args.top, args.top_large, args.categories) < 0:
        parser.error("--top-hacks, --top, --top-large and --categories must be >= 0")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    started = time.monotonic()

    print(f"Fetching hacks from {HACKS_URL} ...")
    raw_hacks = fetch_json(HACKS_URL, timeout=args.timeout)
    if not isinstance(raw_hacks, list):
        raise SystemExit("error: unexpected /hacks payload (expected a list)")
    hacks = [item for item in raw_hacks if isinstance(item, dict)]
    print(f"  {len(hacks):,} hack records received")

    print(f"Fetching protocols from {PROTOCOLS_URL} ...")
    raw_protocols = fetch_json(PROTOCOLS_URL, timeout=args.timeout)
    if not isinstance(raw_protocols, list):
        raise SystemExit("error: unexpected /protocols payload (expected a list)")
    protocols = [item for item in raw_protocols if isinstance(item, dict)]
    print(f"  {len(protocols):,} protocol records received")

    now = time.time()
    recent_cutoff = now - 2.0 * rm.YEAR

    print("Scoring protocols and linking hacks ...")
    model = rm.score_protocols(protocols, hacks, now, min_tvl=args.min_tvl)
    records = model["records"]
    scope_ids = {record["defillama_id"] for record in records}
    print(f"  {len(records):,} protocols scored; {len(model['hack_link_rows']):,} hack-to-protocol links")

    # ---- Hacks dataset ----
    hack_rows = flatten_hacks(hacks, model["links"], scope_ids)
    by_year = build_by_year(hacks)
    by_classification = build_by_classification(hacks, recent_cutoff)
    by_technique = build_by_technique(hacks, recent_cutoff)
    by_target_type = build_by_target_type(hacks, recent_cutoff)
    by_chain = build_by_chain(hacks, recent_cutoff)
    by_protocol_category = build_protocol_category_hacks(protocols, model["links"], scope_ids, recent_cutoff)

    # ---- Risk matrix ----
    protocol_rows, matrix_rows = collect_rows(model)
    category_rows = model["category_rows"]
    vector_weight_rows = model["vector_weight_rows"]
    history_rows = model["hack_link_rows"]

    snapshot = build_snapshot(
        now=now,
        min_tvl=args.min_tvl,
        raw_protocols=protocols,
        hacks=hacks,
        model=model,
        year_rows=by_year,
    )

    # ---- Write everything ----
    output_dir: Path = args.output_dir
    risk_dir = output_dir / "risk"
    risk_dir.mkdir(parents=True, exist_ok=True)

    write_json(output_dir / "hacks.json", sorted(hacks, key=hack_sort_key))
    write_csv(output_dir / "hacks.csv", HACK_COLUMNS, hack_rows)
    write_csv(output_dir / "by_year.csv", YEAR_COLUMNS, by_year)
    write_csv(output_dir / "by_classification.csv", CLASSIFICATION_COLUMNS, by_classification)
    write_csv(output_dir / "by_technique.csv", TECHNIQUE_COLUMNS, by_technique)
    write_csv(output_dir / "by_target_type.csv", TARGET_TYPE_COLUMNS, by_target_type)
    write_csv(output_dir / "by_chain.csv", CHAIN_COLUMNS, by_chain)
    write_csv(output_dir / "by_protocol_category.csv", PROTOCOL_CATEGORY_HACK_COLUMNS, by_protocol_category)
    write_csv(output_dir / "protocol_hack_history.csv", HISTORY_COLUMNS, history_rows)

    write_csv(risk_dir / "protocols.csv", RISK_PROTOCOL_COLUMNS, protocol_rows)
    write_csv(risk_dir / "matrix.csv", MATRIX_COLUMNS, matrix_rows)
    write_json(risk_dir / "protocols.json", records)
    write_csv(risk_dir / "categories.csv", RISK_CATEGORY_COLUMNS, category_rows)
    write_csv(risk_dir / "vector_weights.csv", VECTOR_WEIGHT_COLUMNS, vector_weight_rows)
    write_json(output_dir / "snapshot.json", snapshot)

    print(
        f"Wrote {output_dir / 'hacks.json'}, hacks.csv ({len(hack_rows):,} rows), "
        f"{len(by_year)} year, {len(by_classification)} classification, {len(by_technique)} technique, "
        f"{len(by_target_type)} target-type, {len(by_chain)} chain and {len(by_protocol_category)} category rows"
    )
    print(
        f"Wrote {risk_dir / 'protocols.csv'} ({len(protocol_rows):,} rows), matrix.csv ({len(matrix_rows):,} rows), "
        f"protocols.json, categories.csv ({len(category_rows)} rows), vector_weights.csv"
    )
    print(f"Wrote {output_dir / 'snapshot.json'}")

    if not args.no_readme:
        large_records = [
            record
            for record in records
            if record["category"] != "CEX" and record["tvl_usd"] >= args.large_tvl
        ]
        sections = {
            "STATS": render_stats(snapshot),
            "TOP_HACKS": render_top_hacks(hacks, args.top_hacks),
            "CLASSIFICATIONS": render_classifications(by_classification),
            "BANDS": render_band_table(snapshot),
            "RISK_TOP": render_risk_table(records, args.top),
            "RISK_LARGE": render_risk_table(large_records, args.top_large),
            "RISK_CATEGORIES": render_category_baseline(category_rows, args.categories),
        }
        if update_readme(args.readme, sections):
            print(f"Updated tables in {args.readme}")

    print(
        f"Done in {time.monotonic() - started:.1f}s — {len(hacks):,} hacks, "
        f"{len(records):,} protocols scored (TVL >= ${args.min_tvl:,.0f})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
