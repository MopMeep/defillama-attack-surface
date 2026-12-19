# Hack Taxonomy and Lessons

This document explains how DefiLlama's hacks are classified, how they were linked to protocols, what the 13 attack vectors look like in the data, and what that implies for the attack-surface matrix. Figures are from the **2026-12-19 snapshot**; the live tables in [`data/`](../data) and the README are rebuilt on every refresh.

- **Source:** [`https://api.llama.fi/hacks`](https://api.llama.fi/hacks), the public feed behind <https://defillama.com/hacks>.
- **Coverage:** 1,423 incidents from 2011-06-19 to 2026-12-18; 1,349 carry a USD amount; gross recorded losses total **$27.74B**; median loss **$845,800**.
- **Returned funds:** `returnedFunds` is populated for 30 incidents ($8.73B in total, dominated by the 2026 Binance CEX incident). It is **not** used to compute net losses; `amount` is treated as gross loss throughout.
- **Bridge flag:** 109 incidents ($3.72B) are marked `bridgeHack`.
- **Last 24 months** (since 2024-12-18): 565 incidents, **$11.63B** gross.

---

## 1. How DefiLlama classifies an incident

Each hack record has two label fields plus target metadata:

| Field | Meaning | Values in the snapshot |
|---|---|---|
| `classification` | The **attack vector** — the root-cause category. This is what the risk matrix uses. | 13 classes + `null` (6 hacks) |
| `technique` | The specific mechanism (e.g. `Spot Price Manipulation`, `Incorrect Share Accounting`). | 79 named techniques, plus the literal value `Unknown` (73 hacks) and `null` (6 hacks) |
| `targetType` | The kind of victim. | 22 values (`DeFi Protocol` 1,041; `CEX` 122; `Token` 99; `Chain` 39; `Wallet` 28; `NFTfi` 25; `Other` 25; `Gaming` 12; `Layer 1` 8; …) |
| `chain` | Chains touched (list). | 167 distinct chains; 25 hacks list no chain |
| `amount` | Gross loss in USD. | 74 null, 6 zero |
| `bridgeHack` | Whether DefiLlama flags it as a bridge hack. | 109 true |
| `language` | Smart-contract language where relevant. | Solidity 910, Rust 59, C++, Go, Move, …; 370 null |
| `defillamaId` | Protocol id, `parent#<family>`, `chain#<chain>`, or null. | 613 numeric, 2 `parent#`, 31 `chain#`, 777 null |

Missing labels are shown as `Unclassified` (classification) and `Unknown` (technique) in the aggregate CSVs; the raw-blank vs labelled distinction is preserved in `hacks.csv` (blank = missing).

The **13 vectors** used by the matrix, ordered by all-time incident count:

1. Access Control
2. Protocol Logic
3. Token & Share Accounting
4. Key Compromise
5. Oracle Manipulation
6. Frontend & Infrastructure
7. Input Validation
8. Reentrancy
9. Social Engineering
10. Bridge & Cross-Chain
11. Rugpull
12. Governance
13. Market Manipulation

---

## 2. The 13 vectors at a glance

Gross losses and medians use incidents with a recorded amount. "Last 24m" = incidents since 2024-12-18.

| Vector | Incidents (last 24m) | Gross losses (last 24m) | Median loss | Dominant techniques (count) | Typical targets |
|---|---:|---:|---:|---|---|
| Access Control | 236 (93) | $1.97B ($508.70M) | $645K | Improper Access Control (146), Arbitrary External Call (33), Token Approval Abuse (23) | DeFi protocol (184), Token (17), CEX (12) |
| Protocol Logic | 209 (93) | $306.81M ($102.34M) | $248K | Unknown (71), Swap Logic Flaw (41), Withdrawal Logic Flaw (36) | DeFi protocol (177), Token (15) |
| Token & Share Accounting | 177 (85) | $1.47B ($665.59M) | $339K | Incorrect Share Accounting (49), Arithmetic Error (38), Infinite Mint (37) | DeFi protocol (136), Token (26) |
| Key Compromise | 174 (68) | $9.17B ($1.07B) | $5.30M | Private Key Compromised (77), Hot Wallet Key Compromised (60), Weak Key Generation (12) | DeFi protocol (82), CEX (54) |
| Oracle Manipulation | 166 (64) | $900.36M ($114.17M) | $850K | Spot Price Manipulation (137), Oracle Misconfiguration (19), Stale Oracle Price (8) | DeFi protocol (141), Token (21) |
| Frontend & Infrastructure | 114 (38) | $7.54B ($6.65B) | $2.00M | Key Leaked via Infrastructure (46), DNS Hijack (20), Supply Chain Attack (11) | DeFi protocol (50), CEX (37), Wallet (12) |
| Input Validation | 79 (33) | $765.09M ($30.87M) | $446.5K | Missing Input Validation (57), Signature Verification Flaw (18), Signature Replay (2) | DeFi protocol (69) |
| Reentrancy | 63 (7) | $458.13M ($44.64M) | $1.70M | Reentrancy (58), Read-Only Reentrancy (4), Vyper Compiler Bug (1) | DeFi protocol (61) |
| Social Engineering | 62 (14) | $2.96B ($1.55B) | $2.00M | Phishing (29), Malware (13), Impersonation Scam (8) | DeFi protocol (29), CEX (12), NFTfi (7) |
| Bridge & Cross-Chain | 59 (41) | $1.54B ($720.30M) | $1.83M | Forged Proof (19), Bridge Logic Flaw (18), Cross-Chain Message Spoofing (8) | DeFi protocol (45), Chain (10) |
| Rugpull | 42 (6) | $284.68M ($11.61M) | $2.12M | Admin Drain (21), Liquidity Rug (9), Backdoor Contract (8) | DeFi protocol (35), Token (5) |
| Governance | 24 (13) | $250.03M ($47.92M) | $1.88M | Malicious Proposal (19), Flashloan Governance Attack (5) | DeFi protocol (19), Token (4) |
| Market Manipulation | 12 (4) | $135.41M ($108.75M) | $945K | Risk Parameter Abuse (8), stale-price arbitrage, market-maker bot exploit | DeFi protocol (8), Layer 1 (2) |
| Unclassified | 6 (6) | $145.30K ($145.30K) | $72.65K | Unknown (6) | DeFi protocol (5), Chain (1) |

Machine-readable versions: [`by_classification.csv`](../data/by_classification.csv), [`by_technique.csv`](../data/by_technique.csv), [`by_target_type.csv`](../data/by_target_type.csv), [`by_chain.csv`](../data/by_chain.csv), [`by_year.csv`](../data/by_year.csv).

---

## 3. Lessons from the data

### 3.1 Access control is the most frequent failure, but not the most expensive

Access Control is the largest classification by incident count (236; 93 in the last 24 months) and `Improper Access Control` is the single most common technique (146). The median loss is only $645K, but the tail is severe: Poly Network ($611M, 2021, improper access control) and Drift Trade ($295M, 2026, proxy upgrade hijack) are top-15 incidents. Authorization mistakes are cheap to make and appear in every codebase: missing modifiers, public initializers, arbitrary external calls, unprotected upgrade or withdraw functions, and token approvals. They remain a live DeFi risk (Drift Trade 2026; TokenWorks 2026) rather than a historical curiosity.

### 3.2 Key compromise and frontend/infrastructure attacks drive dollar losses

Key Compromise has the highest gross losses of any classification ($9.17B across 174 incidents, median $5.30M) despite ranking fourth by count. Frontend & Infrastructure ($7.54B across 114, median $2.00M) and Social Engineering ($2.96B across 62, median $2.00M) are similarly top-heavy: phishing signers, leaked hot-wallet keys, DNS hijacks, CDN/supply-chain compromises and private-key theft produce the biggest single losses:

- Binance CEX, 2026-10-29 — Frontend & Infrastructure, `Key Leaked via Infrastructure`, $6.36B
- LuBian, 2020-12-28 — Key Compromise, `Weak Key Generation`, $3.50B
- Bybit, 2025-02-21 — Social Engineering, `Signer Phishing`, $1.40B
- Ronin Bridge, 2022-03-23 — Key Compromise, `Validator Key Compromised`, $624M
- Coincheck, 2018-01-26 — Key Compromise, `Hot Wallet Key Compromised`, $534M

DeFi protocols are still the largest victim type by count in both classes, but centralized exchanges account for a disproportionate share of the dollars (e.g. Binance CEX, Bybit, Coincheck, Mt. Gox, Bitget). For DeFi protocols the practical lessons are operational: multisig and validator key hygiene, signer verification, domain/DNS and frontend supply-chain monitoring, and limiting what a single leaked key can move.

### 3.3 Oracle manipulation is the defining DeFi lending attack

`Spot Price Manipulation` is the second most common technique overall (137 incidents) and Oracle Manipulation is the fourth-largest classification (166 incidents, 64 in the last 24 months). 141 of 166 target DeFi protocols, and the victims skew toward lending markets and derivatives: CREAM Lending ($130M, 2021), Mango Markets ($115M, 2022), Venus Protocol ($100M, 2021). Dependence on spot or stale prices, thin-liquidity markets and misconfigured oracle feeds remains a core attack surface for any protocol that accepts collateral or settles trades on-chain.

### 3.4 Share-accounting and arithmetic bugs are growing

Token & Share Accounting is the third-largest classification all-time (177 incidents) and third-most frequent in the last 24 months (85 incidents, $665.59M recent losses, behind Access Control and Protocol Logic at 93 each). Incorrect share accounting, arithmetic errors, infinite mints and donation attacks target DeFi protocols (136 of 177) and include some of the largest recent DeFi losses: Cetus CLMM ($223M, 2025, arithmetic error), Euler V1 ($197M, 2023, donation attack), Compound V2 ($147M, 2021, arithmetic error). Vaults, lending markets, AMMs and LST/LRT protocols need invariant-based review of rounding, share/asset conversions, first-depositor and donation edge cases.

### 3.5 Bridges and cross-chain logic are the weakest link per unit of time

Bridge & Cross-Chain is notable for recency: 41 of 59 incidents (69%) occurred in the last 24 months, with $720.30M lost in that window. `Forged Proof` (19) and `Bridge Logic Flaw` (18) lead, followed by cross-chain message spoofing. The 2026 incidents Liquid Network ($320M, unbacked cross-chain mint) and Kelp ($293M, cross-chain message spoofing) show the vector has not been solved. The 2022 Binance Bridge exploit ($570M, technique `Proof Verifier Bug`) is also classified here. Cross-chain messaging, mint authority and message verification are high-value targets.

### 3.6 Social engineering, governance and market manipulation are high-leverage, low-frequency

- **Social Engineering** (62 incidents, 14 recent) is rare but expensive (median $2.00M); Bybit's $1.40B signer-phishing incident alone accounts for about 90% of recent losses in this class.
- **Governance** (24 incidents, 13 recent) is small in count but >50% recent; `Malicious Proposal` (19) leads and flash-loan governance attacks still matter (Beanstalk, $181M, 2022; TermFinance Vaults, $8.5M, 2026).
- **Market Manipulation** (12 incidents, 4 recent, $135.41M) splits among risk-parameter abuse (8 incidents, mostly perp/DEX venues), market-maker bot exploitation (Bitget, $100M, 2025), MEV-bot draining (JaredFromSubway, $7.5M, 2026), funding-rate arbitrage (Mars Perps, 2025) and stale-price arbitrage (GMX V1, 2022).
- **Rugpull** (42 incidents, only 6 recent) has cooled sharply — admin drains, liquidity rugs and backdoor contracts peaked in 2023–24 (19 incidents across those two years) and fell to 6 in the last 24 months — so it is no longer a leading live vector, though the all-time count keeps it in the taxonomy.

### 3.7 Reentrancy is rare in recent data

Reentrancy has only 7 incidents in the last 24 months versus 63 all-time (median $1.70M). It was one of the earliest DeFi exploits (The DAO, 2016, $60M) and still caused $44.64M of recent losses, but the vector is far less frequent than access-control, oracle or accounting issues. Read-only reentrancy and compiler bugs (Vyper, Curve DEX 2023) are modern variants worth tracking.

### 3.8 What changed in the last 24 months

| Vector | Share of its all-time incidents in the last 24m |
|---|---:|
| Bridge & Cross-Chain | 69% |
| Governance | 54% |
| Token & Share Accounting | 48% |
| Protocol Logic | 44% |
| Input Validation | 42% |
| Access Control | 39% |
| Key Compromise | 39% |
| Oracle Manipulation | 39% |
| Frontend & Infrastructure | 33% |
| Market Manipulation | 33% |
| Social Engineering | 23% |
| Rugpull | 14% |
| Reentrancy | 11% |

Recent losses are highly concentrated: Frontend & Infrastructure's $6.65B is 96% one incident (Binance CEX $6.36B), and Social Engineering's $1.55B is 90% Bybit ($1.40B). Incident *counts* are more evenly spread — Access Control, Protocol Logic and Token & Share Accounting each had 85–93 incidents in the window. Treat single mega-loss years with care when comparing vectors by dollars; see [`by_year.csv`](../data/by_year.csv) for the full yearly series.

### 3.9 Audit data is coarse and often absent

DefiLlama's `audits` field is effectively a tier: among the 1,360 scored protocols, 650 non-CEX protocols have `0` on record, 66 are CEX (audits not applicable), and only 4 have a missing value; the rest have 1, 2 or 3. About half of scored non-CEX protocols therefore show no audit on record, and the field does not say whether an audit was private, unaudited, or simply unrecorded. This is why the model treats audit coverage as a tiered signal (0 → 18 points, decaying exponentially) rather than a precise count, and why the audit pillar is only 18 of 100 points.

---

## 4. Linking hacks to protocols

The risk matrix needs to attach incidents to the current protocol list. The `/hacks` payload does not always carry a usable protocol id, so [`scripts/risk_model.py`](../scripts/risk_model.py) uses this deterministic cascade:

| `link_type` | Rule | Hacks |
|---|---|---:|
| `direct_id` | `str(defillamaId)` equals a `/protocols` `id` | 606 |
| `family_parent_id` | `defillamaId` is `parent#<family>` and `<family>` is a known family key | 2 |
| `direct_name` | id is null/unmatched; normalized hack name equals the normalized slug of exactly one protocol | 41 |
| `family_name` | id is null/unmatched; normalized hack name equals a known family key | 33 |
| `unlinked` | everything else, including 31 `chain#…` ids | 741 |

- **Direct links** (647 hacks, 606 + 41) attach to 530 distinct protocols across all TVLs. 218 of those hacks hit 152 protocols in the scored universe ($500K+ TVL); 429 hit protocols outside the scored universe (below threshold or otherwise not scored).
- **Family links** (35 hacks, 2 + 33) attach only at the family level. The family key is the protocol's `parent#<family>` suffix, or its own slug when it has no parent. Every protocol in a family sees sibling hacks as *family history*; a protocol never counts its own direct hacks as family history. 115 scored protocols have family links but no direct hacks.
- **Total coverage for the scored universe:** 267 of 1,360 protocols (152 with direct hacks + 115 family-only) have at least one hack link. The remaining 741 hacks are unlinked (chain incidents, tokens, unlisted or renamed projects) and still appear in the hacks dataset and global aggregates.

`hacks.csv` records the outcome for every hack (`link_type`, `link_scope`, `linked_protocol_slug`, `family_key`); `protocol_hack_history.csv` expands the scored-protocol links (218 direct + 187 family rows = 405). Link quality is the main source of attribution error: name matching is automatic and deliberately skips ambiguous names (when a normalized name maps to multiple slugs it refuses to match), but renamed projects and family-level attribution can still miss or overstate incidents.

---

## 5. Repeat victims and multi-vector protocols

Exploitation history is not just a count of incidents; the *variety* of vectors a protocol has suffered matters. Across the 530 direct-linked protocols (any TVL):

- **94 protocols** have been hacked two or more times; 20 have three or more; three have four (DEUS Finance, Multichain, THORChain DEX).
- **72 protocols** have direct hacks spanning two or more distinct vectors. Among scored protocols: 42 of the 152 with direct hacks are multi-vector, and 51 have two or more direct hacks.

Protocols with three or more direct hacks (hacks × distinct vectors): DEUS Finance 4×2, Multichain 4×2, THORChain DEX 4×2, Abracadabra Spell 3×3, Balancer V2 3×3, DeltaPrime 3×3, Drift Trade 3×3, Gamma 3×3, Hegic 3×3, Merlin 3×2, Moonwell Lending 3×1, Ooki 3×2, Peapods Finance 3×3, Platypus Finance 3×2, Poly Network 3×3, Rari Capital 3×2, SushiSwap 3×3, Tectonic 3×2, ValueDefi 3×3, Yearn Finance 3×2.

Co-occurring vector pairs among the 72 multi-vector protocols:

| Vector pair | Protocols |
|---|---:|
| Access Control + Key Compromise | 6 |
| Oracle Manipulation + Token & Share Accounting | 6 |
| Access Control + Protocol Logic | 5 |
| Oracle Manipulation + Protocol Logic | 5 |
| Protocol Logic + Token & Share Accounting | 5 |
| Oracle Manipulation + Reentrancy | 4 |
| Reentrancy + Token & Share Accounting | 4 |
| Access Control + Token & Share Accounting | 4 |
| Access Control + Frontend & Infrastructure | 4 |
| Key Compromise + Oracle Manipulation | 3 |

Within the scored universe the same pattern holds: Access Control + Key Compromise (5 protocols) and Oracle Manipulation + Token & Share Accounting (4) are the most common pairings. This is why the matrix uses the actual classification of each historical hack for the two history pillars, rather than spreading history points evenly: a protocol hacked once through an oracle and once through an accounting bug should show both cells.

---

## 6. From taxonomy to risk matrix

The matrix is deliberately built on the 13 `classification` values, because they are the closest thing to a shared vulnerability vocabulary across 15 years of incidents. Each of the 7 pillars is mapped to a vector mix:

- **Direct history** places each hack's recency/severity weight on its own classification.
- **Family history** does the same for sibling/family incidents.
- **Category baseline** spreads category points using the category's observed classification mix (smoothed to the global mix).
- **Audit coverage** uses the recency-weighted mix of the six code/process vectors (`Protocol Logic` 23.6%, `Access Control` 22.5%, `Oracle Manipulation` 20.6%, `Token & Share Accounting` 18.1%, `Input Validation` 8.7%, `Reentrancy` 6.5%).
- **Maturity** uses the mix observed for hacks against young protocols (≤2 years after listing): `Oracle Manipulation` 20.4%, `Protocol Logic` 15.5%, `Access Control` 15.4%, `Token & Share Accounting` 11.6%, `Key Compromise` 10.0%, and so on.
- **Complexity** uses the mix for protocols deployed on ≥5 chains, where `Key Compromise` (16.4%), `Protocol Logic` (11.7%), `Oracle Manipulation` (11.7%) and `Frontend & Infrastructure` (8.9%) are more prominent.
- **Value at risk** uses the loss-weighted mix (each hack capped at $50M): `Key Compromise` 25.1%, `Oracle Manipulation` 12.7%, `Token & Share Accounting` 11.7%, `Access Control` 9.6%, `Frontend & Infrastructure` 8.0%.

The full walkthrough, formulas and worked example are in [`risk-methodology.md`](risk-methodology.md); the raw mixes are in [`data/risk/vector_weights.csv`](../data/risk/vector_weights.csv).

---

## 7. Caveats of the taxonomy

- **One classification per hack.** DefiLlama assigns a single `classification` and `technique`; multi-step exploits are assigned to their root cause, so counts understate overlapping weaknesses.
- **Labels are curated, not audited.** A small number of hacks are unclassified (6) or lack a technique (79: 73 labelled `Unknown` in the API plus 6 nulls). `Protocol Logic` in particular relies heavily on `Unknown` (71 of 209).
- **Amounts are incomplete.** 74 incidents have no USD amount and 6 have zero; returned funds are tracked for only 30 incidents. Median and loss totals exclude missing amounts.
- **The dataset is live.** DefiLlama backfills historical incidents; the latest year can change materially between snapshots.
- **Chain and language fields are descriptive only.** Multi-chain incidents are attributed in full to every listed chain in `by_chain.csv`, and 25 hacks list no chain; neither field enters the risk score.
