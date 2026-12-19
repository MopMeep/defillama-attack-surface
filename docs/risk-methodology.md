# Attack-Surface Model — Methodology (v1.0)

This document describes exactly how the Attack Surface Score (0–100) and the 7-pillar × 13-vector matrix are computed, so anyone can reproduce, audit or modify the model.

> **Disclaimer.** The score is a transparent, reproducible **heuristic index** built from public data. It is **not** an audit, a security rating, a prediction that a protocol will be exploited, or investment advice. Pillar caps, decay rates, priors and band cut-offs are design choices, not statistically validated probabilities. DefiLlama has not reviewed or endorsed these scores.

The implementation lives in [`scripts/risk_model.py`](../scripts/risk_model.py); [`scripts/refresh.py`](../scripts/refresh.py) feeds it the live API payloads and writes the outputs. Figures quoted below are from the 2026-12-19 snapshot (see [`data/snapshot.json`](../data/snapshot.json)).

---

## 1. Inputs and scope

| Input | Source | Used for |
|---|---|---|
| Hacks | [`https://api.llama.fi/hacks`](https://api.llama.fi/hacks) | Linking, history pillars, category baseline, all empirical vector mixes |
| Protocols | [`https://api.llama.fi/protocols`](https://api.llama.fi/protocols) | Scored universe, TVL, category, chains, `audits`, `listedAt`, family key |

- **Scored universe:** every `/protocols` entry with a non-empty `slug` and `tvl >= --min-tvl` (default **$500,000**). In the current snapshot that is **1,360 protocols** with combined TVL of **$373.06B**.
- **Hacks:** all records from `/hacks` (1,423 in the current snapshot) are kept in the dataset; only linked hacks contribute to the risk model. "Now" is the snapshot timestamp, so recency windows move with each refresh.
- `YEAR` = 365.25 days. Ages are computed in days as `(now − hack.date) / 86,400`.

---

## 2. Linking hacks to protocols

DefiLlama hack records carry a `defillamaId` that is a protocol `id` (numeric string), a `parent#<family>` id, a `chain#<chain>` id, or `null`. Protocol entries carry an `id`, a `slug`, and an optional `parentProtocol` (`parent#<family>`).

Definitions:

- **Normalized name:** `re.sub(r"[^a-z0-9]", "", value.lower())`.
- **Family key** of a protocol: the part after `parent#` in `parentProtocol`, otherwise its own `slug`. Parent protocols are mostly not standalone entries in `/protocols`, so the family key is how sibling contracts (e.g. `aave-v2`, `aave-v3`) share a family history.

Each hack is linked once, in this priority order:

| Priority | `link_type` | Rule | Snapshot count |
|---|---|---|---:|
| 1 | `direct_id` | `str(defillamaId)` equals a protocol `id` | 606 |
| 2 | `family_parent_id` | `defillamaId` starts with `parent#`, and the suffix is a known family key | 2 |
| 3 | `direct_name` | `defillamaId` is `null` or an unmatched numeric id, and the normalized hack name equals the normalized slug of **exactly one** protocol | 41 |
| 4 | `family_name` | same condition, but the normalized name equals a known family key | 33 |
| — | `unlinked` | everything else, including `chain#…` ids (31 hacks) and names that match no protocol or match ambiguously | 741 |

Derived fields and scopes used by the model:

- **Direct links** = rows 1 and 3 (647 hacks). For a scored protocol, `direct_hacks` counts links whose matched protocol is that protocol; those hacks always belong to the protocol's own family.
- **Family links** for a protocol = every link whose family matches the protocol's family key, excluding the protocol's own direct links. These include hacks direct-linked to sibling protocols and `family_*` links. They can be shared by several sibling protocols.
- **`direct_in_scope`** = a direct link whose protocol is in the scored universe (218 hacks → 152 protocols). **`direct_out_of_scope`** = a direct link to a `/protocols` entry below the TVL threshold or otherwise outside the scored universe (429 hacks). **`family_only`** = `family_parent_id` or `family_name` links (35 hacks; they can attach to several scored siblings — 115 scored protocols have family links and no direct hacks). **`unlinked`** = 741.
- 267 of 1,360 scored protocols have at least one direct or family link; the remaining 1,093 receive no history points.

In the flat files, `data/hacks.csv` shows each hack's link (`link_type`, `link_scope`, `linked_protocol_slug`, `family_key`), and `data/protocol_hack_history.csv` expands every scored protocol link (`counted_as` = `direct` or `family`; 405 rows).

**Known linking limitations.** Name matching is automatic and can miss rebrands or collide; family links deliberately spread a sibling's incident across the family, which can overstate a specific child contract; hacks with no matching protocol (chains, tokens, unlisted projects, generic incidents) are not attributed to any scored protocol.

---

## 3. Vector mixes learned from hack history

The 13 attack vectors are DefiLlama's hack classifications:

`Access Control`, `Protocol Logic`, `Token & Share Accounting`, `Key Compromise`, `Oracle Manipulation`, `Frontend & Infrastructure`, `Input Validation`, `Reentrancy`, `Social Engineering`, `Bridge & Cross-Chain`, `Rugpull`, `Governance`, `Market Manipulation`.

Four pillars (audits, maturity, complexity, value) are not tied to a specific past incident of the protocol, so their points are spread across vectors using empirical classification mixes. Mixes are computed from **all direct-linked hacks across all protocols** (not only the scored universe) and are written to [`data/risk/vector_weights.csv`](../data/risk/vector_weights.csv).

The recency and severity functions used by the two history pillars (and, in its recency-only form, as a building block of the mixes):

```
recency_history(age)  = 1.0 if age <= 2y; 0.6 if age <= 5y; else 0.3
severity_bonus(amount) = +1.0 if amount >= $100M; +0.5 if >= $10M; +0.25 if >= $1M; else 0
history_unit(hack)    = recency_history(age) * (1 + severity_bonus(amount))
```

(`amount = null` gives no bonus.) The global direct-linked mix `g` is the `recency_history(age)`-weighted share of each classification among direct-linked hacks that carry a recognized classification. The four pillar mixes use the weights listed in the table below; a hack with a null/unrecognized classification is routed to the fallback `g` in the maturity, complexity and value mixes, while the audit mix simply ignores it (as it does classifications outside the six code vectors).

| Mix | Basis | Snapshot shares (nonzero) |
|---|---|---|
| **Audit** | `recency_history`-weighted distribution restricted to the six code/process vectors: Access Control, Protocol Logic, Token & Share Accounting, Oracle Manipulation, Input Validation, Reentrancy. Normalized over those six. | Protocol Logic 23.6%, Access Control 22.5%, Oracle Manipulation 20.6%, Token & Share Accounting 18.1%, Input Validation 8.7%, Reentrancy 6.5% |
| **Maturity** | Each direct-linked hack where the protocol's `listedAt` exists and `0 <= (hack.date − listedAt)/YEAR <= 2` contributes weight 1.0 on its classification. | Oracle 20.4%, Protocol Logic 15.5%, Access Control 15.4%, Token & Share 11.6%, Key Compromise 10.0%, … |
| **Complexity** | Each direct-linked hack whose matched protocol lists `>= 5` chains contributes weight 1.0 on its classification. | Key Compromise 16.4%, Protocol Logic 11.7%, Oracle 11.7%, Access Control 10.3%, Token & Share 10.3%, Frontend 8.9%, … |
| **Value** | Each direct-linked hack with `amount > 0` contributes `min(amount, $50,000,000)` on its classification (winsorised so single mega-hacks do not dominate). | Key Compromise 25.1%, Oracle 12.7%, Token & Share 11.7%, Access Control 9.6%, Frontend 8.0%, Input Validation 7.8%, Reentrancy 6.9%, Social Engineering 6.3%, Protocol Logic 3.9%, … |

If a mix has no weight (e.g. an empty `/hacks` payload), it falls back to the global mix; if that is empty too, points are split equally across the 13 vectors.

Why these bases?

- Audit coverage is about code and process quality, so it uses the vectors that audits can plausibly reduce (the six code/process classes).
- Young protocols have historically been hit disproportionately by oracle, logic and access-control mistakes (and key compromise), so the maturity pillar leans toward that observed mix.
- Multi-chain protocols add cross-chain messaging and more contracts/keys; the observed mix for protocols with ≥5 chains weights key compromise, logic and bridge incidents more heavily.
- The value pillar answers "if this protocol's value is at risk, which vectors have historically produced large losses?" — hence the loss-weighted mix.

---

## 4. Category threat baseline (max 20 points)

The category pillar captures the base rate of hacks for a protocol's DefiLlama category (e.g. `Lending`, `Dexs`, `CEX`, `Bridge`). It uses **only direct-linked hacks whose victim protocol is in the scored universe**, grouped by the protocol's category (`Uncategorized` if blank).

Category recency weight:

```
recency_category(age) = 1.0 if age <= 2y; 0.6 if <= 4y; 0.3 if <= 6y; else 0.15
```

For category *c* with `n_c` scored protocols, combined TVL `T_c`, recency-weighted hack units `U_c = Σ recency_category`, and recency-weighted losses `L_c = Σ recency_category × max(amount, 0)`:

```
F̄ = Σ_c U_c / N                       # global recency-weighted hacks per scored protocol
R̄ = Σ_c L_c / Σ_c T_c                 # global recency-weighted loss / TVL

f_c = (U_c + P_N · F̄) / (n_c + P_N)     # smoothed hacks per protocol,       P_N = 20
l_c = (L_c + P_T · R̄) / (T_c + P_T)     # smoothed loss ratio,               P_T = $500,000,000
```

Priors act as pseudo-observations so small categories shrink toward the global rate. Each smoothed rate is then converted to a 0–1 index by **log min–max normalization across all scored categories**:

```
index(x) = (log10(max(x, 1e-12)) − log10(min_c(x))) / (log10(max_c(x)) − log10(min_c(x)))
           (0 if max = min)
mix_c    = 0.5 · index(f_c) + 0.5 · index(l_c)
points_c = 2 + 18 · mix_c               # from 2 to 20 points, rounded to 0.1
```

The 2-point floor means every category keeps a small non-zero baseline; the scale tops out at 20 for the riskiest observed category. Because the scale is relative and log-compressed, categories with one or two recent hacks can rank near the top — the baseline measures *relative* threat, not an absolute probability. Category points are stored with two-decimal rates and indices in [`data/risk/categories.csv`](../data/risk/categories.csv).

**Category vector weights.** A category's points are spread across vectors using its own observed classification mix, smoothed toward the global mix `g`:

```
A_c,v = Σ recency_category over direct in-scope hacks in category c with classification v
d_c,v = (A_c,v + S · g_v) / (Σ_v A_c,v + S)        S = 8 pseudo-units
```

---

## 5. Per-protocol pillars (sum = score, max 100)

All pillar points are computed in **tenths of a point** (integers) so the matrix allocates exactly. Pillar caps are fixed:

| # | Pillar | Key | Max | Formula (points, rounded to 0.1) |
|---:|---|---|---:|---|
| 1 | Direct exploitation history | `history_direct` | 25 | `min(25, 10 × Σ history_unit(hack))` over the protocol's direct hacks |
| 2 | Family exploitation history | `history_family` | 8 | `min(8, 5 × Σ history_unit(hack))` over the protocol's family hacks (excluding its own direct hacks) |
| 3 | Category threat baseline | `category` | 20 | `points_c` from §4 |
| 4 | Audit coverage | `audits` | 18 | `0` for `CEX`; otherwise `min(18, 18 · e^(−0.6 · audits))`, with `audits = 0` when missing |
| 5 | Maturity | `maturity` | 10 | step table below, from time since `listedAt` |
| 6 | Cross-chain reach / complexity | `complexity` | 10 | `10 × min(1, log2(max(1, chain_count)) / log2(50))` |
| 7 | Value at risk | `value` | 9 | `9 × clamp((log10(max(TVL,1)) − log10(500,000)) / (log10(10^10) − log10(500,000)), 0, 1)` |

### 5.1 History units (pillars 1–2)

```
history_unit(hack) = recency_history(age) × (1 + severity_bonus(amount))
recency_history:   1.0 (≤ 2y), 0.6 (2–5y), 0.3 (> 5y)
severity_bonus:    +1.0 (≥ $100M), +0.5 (≥ $10M), +0.25 (≥ $1M), else 0
```

Examples: a recent hack with no/unknown amount is 1.0 unit; a recent $5M hack is 1.25 units; a 3-year-old $50M hack is 0.9 units; a 7-year-old $200M hack is 0.6 units. For direct history, 10 units reach the 25-point cap (e.g. one recent ≥$100M hack gives 2.0 units → 20 points; two give 40 → capped at 25). For family history, 1.6 units reach the 8-point cap.

### 5.2 Audit coverage (pillar 4)

DefiLlama's `audits` field counts smart-contract audits and is effectively a small tier (almost always 0, 1 or 2; a handful of 3s; a few missing). For non-CEX protocols, missing is treated the same as `0`.

| `audits` | Points |
|---:|---:|
| 0 or missing | 18.0 |
| 1 | 9.9 |
| 2 | 5.4 |
| 3 | 3.0 |
| 4 | 1.6 |

`CEX` entries always receive **0 audit points** (and the flag `audits_not_applicable_cex`), because exchange security is not measured by smart-contract audit counts. This is a modelling choice, not a claim that exchanges are audited.

### 5.3 Maturity (pillar 5)

Age = `(now − listedAt) / YEAR`, floored at 0. Younger and unknown-age protocols are treated as having less observed operating history.

| Age since `listedAt` | Points |
|---|---:|
| `< 0.5y` | 10.0 |
| `0.5y – < 1y` | 8.0 |
| `1y – < 2y` | 5.5 |
| `2y – < 3y` | 3.5 |
| `3y – < 5y` | 1.5 |
| `≥ 5y` | 0.5 |
| missing (`age_unknown`) | 6.0 (neutral-high) |

`listedAt` is DefiLlama's listing date, not necessarily the protocol's launch date, and it can postdate old hacks; such negative listing ages are excluded from the maturity vector mix (§3).

### 5.4 Complexity (pillar 6)

Chain count is the number of distinct chains in the protocol's `chains` array. The scale is logarithmic and saturates at 50 chains: 1 chain → 0.0; 2 → 1.8; 3 → 2.8; 5 → 4.1; 10 → 5.9; 21 → 7.8; 50+ → 10.0. More deployments mean more contracts, bridges, admins and keys to secure.

### 5.5 Value at risk (pillar 7)

TVL is log-scaled from $500K (0 points) to $10B+ (9 points): every 10× in TVL adds about 2.1 points. TVL is an incentive for attackers and a proxy for value at risk; it is the only TVL-proportional pillar (max 9 of 100 points), so the score is an *attack-surface* index rather than an expected-dollar-loss model. TVL is DefiLlama's current estimate and moves continuously.

---

## 6. Allocating pillars into the 13-vector matrix

Every pillar's points are spread across the 13 vectors, and the cells are stored in tenths so that **the row sum equals the protocol score exactly**:

| Pillar | Vector weights |
|---|---|
| Direct history | Each direct hack's `history_unit` on its own classification; unclassified hacks follow the global mix `g` |
| Family history | Each family hack's `history_unit` on its own classification; unclassified hacks follow `g` |
| Category baseline | The category's smoothed vector distribution `d_c,v` (§4) |
| Audit coverage | Audit mix (§3) |
| Maturity | Maturity mix (§3) |
| Complexity | Complexity mix (§3) |
| Value at risk | Value mix (§3) |

Allocation uses the **largest remainder method**: for a pillar with `P` tenths and non-negative weights `w_v` (sum `W`), exact shares are `P·w_v/W`; each vector gets `floor(exact)`, and remaining tenths go to the vectors with the largest fractional remainders (ties broken by larger weight, then by the fixed vector order in `rm.VECTORS`). If all weights are zero, the pillar splits equally. Rounding can make an individual pillar's cell sum differ from an independently rounded float, but the final matrix row always sums to the score to the tenth.

**Outputs:** wide matrix in [`data/risk/protocols.csv`](../data/risk/protocols.csv) (`pillar_*` and `vector_*` columns), long format in [`data/risk/matrix.csv`](../data/risk/matrix.csv) (`points`, `share_of_score_pct`), and nested records with hack-level evidence in [`data/risk/protocols.json`](../data/risk/protocols.json).

### Worked example — Yearn Finance (rank 1, score 67.1)

| Pillar | Points | How |
|---|---:|---|
| Direct history | 23.5 | 3 direct hacks: 2025-12-16 $300K (recent, 1.0) + 2023-04-13 $11.54M (3y, 0.6×1.5 = 0.9) + 2021-02-05 $11M (>5y, 0.3×1.5 = 0.45) → 2.35 units × 10 |
| Family history | 6.2 | 2025-11-30 Yearn Ether $9M via `yearn-ether` → 1.25 units × 5 = 6.25 → 6.2 (tenths rounding) |
| Category | 16.0 | `Yield Aggregator` baseline |
| Audits | 5.4 | 2 audits → 18·e^(−1.2) = 5.42 |
| Maturity | 6.0 | `listedAt` missing → neutral 6.0 |
| Complexity | 5.0 | 7 chains → 10·log2(7)/log2(50) = 4.97 |
| Value | 5.0 | TVL $128.7M → 5.04 |
| **Total** | **67.1** | |

Vector cells (`data/risk/protocols.csv`): Access Control 6.3, Protocol Logic 5.9, Token & Share Accounting 21.9, Key Compromise 3.6, Oracle Manipulation 19.4, Frontend & Infrastructure 2.2, Input Validation 2.3, Reentrancy 2.0, Social Engineering 1.1, Bridge & Cross-Chain 1.1, Rugpull 0.6, Governance 0.4, Market Manipulation 0.3 — sum **67.1**.

---

## 7. Bands and flags

### 7.1 Bands

| Band | Score range (upper bound exclusive) | Snapshot protocols |
|---|---|---:|
| Low | `< 20.0` | 67 |
| Moderate | `20.0 – < 32.0` | 492 |
| Elevated | `32.0 – < 44.0` | 611 |
| High | `44.0 – < 56.0` | 166 |
| Very High | `≥ 56.0` | 24 |

Band cut-offs were chosen after inspecting the score distribution (snapshot: min 9.0, median 34.6, mean 34.4, p90 45.6, p99 59.5, max 67.1) so that the top band stays small (≈2%) and the middle bands split the bulk of protocols. They are descriptive labels, not probability estimates.

### 7.2 Flags

Flags are boolean signals stored as a semicolon-separated list in `protocols.csv` and as an array in `protocols.json`:

| Flag | Condition |
|---|---|
| `no_audit_on_record` | non-CEX and `audits == 0` |
| `audits_field_missing` | non-CEX and `audits` is missing/null |
| `audits_not_applicable_cex` | `category == "CEX"` |
| `age_unknown` | no `listedAt` |
| `listed_lt_1y` | age since `listedAt` < 1 year |
| `hacked_direct_24m` | latest direct hack ≤ 2 years ago |
| `hacked_direct_5y` | latest direct hack 2–5 years ago |
| `repeat_hack_target` | ≥ 2 direct hacks |
| `family_hack_history` | ≥ 1 family hack |
| `chains_10plus` | deployed on ≥ 10 chains |
| `tvl_1b_plus` | TVL ≥ $1B |
| `combo_unaudited_large` | non-CEX, 0 audits, TVL ≥ $100M |
| `combo_unaudited_new` | non-CEX, 0 audits, listed < 1 year ago |

Snapshot flag counts (out of 1,360): `no_audit_on_record` 650, `listed_lt_1y` 300, `age_unknown` 216, `combo_unaudited_new` 199, `chains_10plus` 132, `family_hack_history` 129, `hacked_direct_24m` 98, `combo_unaudited_large` 81, `audits_not_applicable_cex` 66, `repeat_hack_target` 51, `tvl_1b_plus` 50, `hacked_direct_5y` 38, `audits_field_missing` 4.

---

## 8. Limitations and how to challenge the model

1. **It is an index, not a probability.** No calibration against future exploits exists; weights are judgment calls informed by hack history.
2. **History is not per-dollar.** A previously hacked small protocol can outrank an untouched $10B protocol (e.g. Yearn Finance #1 vs Aave V3 #56 in the snapshot). The value pillar adds at most 9 points; if you want a value-weighted ranking, weight the score by TVL yourself or change `PILLAR_CAPS`.
3. **Category baselines are relative and small-sample sensitive.** The 2-point floor, log min–max scaling and priors mean one recent hack can lift an entire category. Adjust `CATEGORY_PRIOR_PROTOCOLS`, `CATEGORY_PRIOR_TVL`, `CATEGORY_VECTOR_SMOOTHING`, `CATEGORY_FLOOR_POINTS`.
4. **Audit coverage is coarse and incomplete.** `audits` is a small tier from DefiLlama; 0 might mean "unaudited", "audit not recorded" or "audits are private". CEX entries get 0 audit points by design.
5. **Listing dates are noisy.** `listedAt` is DefiLlama's listing time and is missing for many protocols; the missing-age default (6/10) is deliberately conservative-high.
6. **Linking is automatic.** Normalized-name matching can miss rebrands and collisions; family linking spreads sibling incidents. 741 hacks remain unlinked and the 429 direct links to out-of-scope protocols do not enter the model.
7. **Loss amounts are gross and incomplete.** 74 hacks have no amount; `returnedFunds` is sparse. History units therefore use count plus coarse severity bands, not precise dollars.
8. **TVL, chains, categories and audits change continuously.** Scores are a snapshot; the daily workflow re-computes everything.

**Changing the model.** All constants live at the top of `scripts/risk_model.py` (pillar caps, bands, priors, decay, cut-offs) and vector weights are re-derived on every run. Run `python3 scripts/refresh.py` to rebuild every output from the live API, or modify `score_protocols` for different formulas. Automated validations should assert `score == sum(vectors) == sum(pillars)` and `0 <= score <= 100` for every record.
