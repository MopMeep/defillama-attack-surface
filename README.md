# DefiLlama Hacks & DeFi Attack-Surface Matrix

Every incident in [DefiLlama's hacks dataset](https://defillama.com/hacks) (pulled from DefiLlama's public API), plus a heuristic **attack-surface matrix** for [DefiLlama's protocol list](https://defillama.com/protocols): every protocol with at least **$500,000 TVL** is scored 0–100 and broken down across **7 risk pillars** and **13 hack-derived attack vectors**.

> **Disclaimer:** This is a transparent, reproducible research heuristic built from public data. It is **not** an audit, a security rating, a prediction that a protocol will be exploited, or investment advice. See [Methodology & caveats](#methodology--caveats) and [`docs/risk-methodology.md`](docs/risk-methodology.md).

## Current snapshot

<!-- STATS:START -->
- **Snapshot (UTC):** 2026-12-20 12:53:14
- **Sources:** [DefiLlama `/hacks`](https://api.llama.fi/hacks) — 1,426 incidents (2011-06-19 → 2026-12-19); [DefiLlama `/protocols`](https://api.llama.fi/protocols) — 9,307 protocols listed
- **Recorded losses (gross):** $27.74B across 1,352 incidents with an amount; `returnedFunds` is populated for 30 incidents totalling $8.73B
- **Bridge hacks:** 110 incidents, $3.72B
- **Last 24 months (since 2024-12-20):** 568 incidents, $11.64B
- **Risk matrix:** 1,358 protocols with TVL ≥ $500K scored on 7 pillars × 13 attack vectors; scored TVL $370.71B
- **Band distribution:** Very High 24 · High 166 · Elevated 608 · Moderate 492 · Low 68
- **Hack → protocol linking:** 219 hacks linked directly to scored protocols (153 protocols), 36 linked only via protocol family, 431 linked to protocols outside the scored set, 740 unlinked
<!-- STATS:END -->

## Largest hacks on record

Largest incidents by gross loss (`amount` as recorded by DefiLlama). Every incident is in [`data/hacks.csv`](data/hacks.csv) and [`data/hacks.json`](data/hacks.json).

<!-- TOP_HACKS:START -->
| # | Date | Incident | Target type | Classification | Technique | Loss (gross) |
|---:|---|---|---|---|---|---:|
| 1 | 2026-10-29 | Binance CEX | CEX | Frontend & Infrastructure | Key Leaked via Infrastructure | $6.36B |
| 2 | 2020-12-28 | LuBian | Other | Key Compromise | Weak Key Generation | $3.50B |
| 3 | 2025-02-21 | Bybit | CEX | Social Engineering | Signer Phishing | $1.40B |
| 4 | 2022-03-23 | Ronin Bridge | DeFi Protocol | Key Compromise | Validator Key Compromised | $624.00M |
| 5 | 2021-08-10 | Poly Network | DeFi Protocol | Access Control | Improper Access Control | $611.00M |
| 6 | 2022-10-06 | Binance Bridge | DeFi Protocol | Bridge & Cross-Chain | Proof Verifier Bug | $570.00M |
| 7 | 2018-01-26 | Coincheck | CEX | Key Compromise | Hot Wallet Key Compromised | $534.00M |
| 8 | 2014-02-07 | Mt. Gox | CEX | Key Compromise | Private Key Compromised | $470.00M |
| 9 | 2022-11-12 | FTX | CEX | Social Engineering | Phishing | $450.00M |
| 10 | 2026-09-24 | Bitget | CEX | Key Compromise | Hot Wallet Key Compromised | $387.00M |
| 11 | 2022-02-02 | Portal | DeFi Protocol | Input Validation | Signature Verification Flaw | $326.00M |
| 12 | 2026-09-06 | Liquid Network | Chain | Bridge & Cross-Chain | Unbacked Cross-Chain Mint | $320.00M |
| 13 | 2024-05-31 | DMM Bitcoin | CEX | Social Engineering | Phishing | $305.00M |
| 14 | 2026-04-01 | Drift Trade | DeFi Protocol | Access Control | Proxy Upgrade Hijack | $295.00M |
| 15 | 2026-04-18 | Kelp | DeFi Protocol | Bridge & Cross-Chain | Cross-Chain Message Spoofing | $293.00M |
| 16 | 2024-02-09 | PlayDapp | DeFi Protocol | Key Compromise | Hot Wallet Key Compromised | $290.00M |
| 17 | 2020-09-29 | KuCoin | CEX | Key Compromise | Hot Wallet Key Compromised | $281.00M |
| 18 | 2018-04-21 | Gate | CEX | Key Compromise | Private Key Compromised | $235.00M |
| 19 | 2024-07-18 | WazirX: India | CEX | Social Engineering | Signer Phishing | $234.90M |
| 20 | 2025-05-22 | Cetus CLMM | DeFi Protocol | Token & Share Accounting | Arithmetic Error | $223.00M |
<!-- TOP_HACKS:END -->

## What the hacks teach us

DefiLlama tags every incident with a `classification` (the attack vector) and a more specific `technique`. Mapping two years of incidents onto those vectors gives the threat model behind the risk matrix:

- **Access control is the most frequent failure mode.** Missing or broken authorization (improper access control, arbitrary external calls, token-approval abuse) is the single largest classification by incident count, and `Improper Access Control` alone is the most common technique. Median losses are modest, but the tail is severe (Poly Network, Drift Trade, BitGrail).
- **Key compromise and frontend/infrastructure attacks drive the dollar losses.** Private-key, hot-wallet and leaked-infrastructure incidents have far higher median losses than code-logic bugs, and centralized exchanges and bridges are recurring victims. Social engineering (phishing of signers) is rare but extremely expensive (Bybit).
- **Oracle manipulation remains the defining DeFi lending attack.** `Spot Price Manipulation` is the second most common technique overall; most oracle incidents target DeFi protocols, especially lending markets.
- **Share-accounting and arithmetic bugs are on the rise.** Incorrect share accounting, arithmetic errors, infinite mints and donation attacks cluster in recent years (Cetus CLMM, Euler, Compound V2) and mostly hit DeFi protocols rather than exchanges.
- **Bridges and cross-chain logic are still the weakest link per dollar of TVL.** Most `Bridge & Cross-Chain` incidents happened in the last 24 months, and `Forged Proof` / `Bridge Logic Flaw` are the dominant techniques.
- **Reentrancy is rare in recent data but not extinct.** It was one of the earliest DeFi exploits (The DAO) and still appears, though far less often than access-control or oracle issues.
- **Audit data is coarse and thin.** DefiLlama's `audits` field is effectively a small tier (0, 1, 2 or 3), and roughly half of scored non-CEX protocols have `0` audits on record, so audit coverage is treated as a tiered signal rather than a precise count.

### Incidents by classification

Every classification, including `Unclassified`. Loss figures are gross (`amount`), before returned funds.

<!-- CLASSIFICATIONS:START -->
| Classification | Incidents | Last 24m | Losses (gross) | Last 24m losses | Median loss | Most common technique |
|---|---:|---:|---:|---:|---:|---|
| Access Control | 236 | 93 | $1.97B | $508.70M | $645K | Improper Access Control |
| Protocol Logic | 209 | 93 | $306.81M | $102.34M | $248K | Unknown |
| Token & Share Accounting | 178 | 86 | $1.47B | $665.99M | $340K | Incorrect Share Accounting |
| Key Compromise | 174 | 68 | $9.17B | $1.07B | $5.30M | Private Key Compromised |
| Oracle Manipulation | 166 | 64 | $900.36M | $114.17M | $850K | Spot Price Manipulation |
| Frontend & Infrastructure | 114 | 38 | $7.54B | $6.65B | $2.00M | Key Leaked via Infrastructure |
| Input Validation | 79 | 33 | $765.09M | $30.87M | $446K | Missing Input Validation |
| Reentrancy | 63 | 7 | $458.13M | $44.64M | $1.70M | Reentrancy |
| Social Engineering | 62 | 14 | $2.96B | $1.55B | $2.00M | Phishing |
| Bridge & Cross-Chain | 59 | 41 | $1.54B | $720.30M | $1.83M | Forged Proof |
| Rugpull | 42 | 6 | $284.68M | $11.61M | $2.12M | Admin Drain |
| Governance | 24 | 13 | $250.03M | $47.92M | $1.88M | Malicious Proposal |
| Market Manipulation | 12 | 4 | $135.41M | $108.75M | $945K | Risk Parameter Abuse |
| Unclassified | 8 | 8 | $5.95M | $5.95M | $650K | Unknown |
<!-- CLASSIFICATIONS:END -->

The full breakdown by technique, target type, chain and year is in [`data/`](data), and the narrative taxonomy is in [`docs/hack-taxonomy.md`](docs/hack-taxonomy.md).

## Attack-surface matrix

Each scored protocol gets an **Attack Surface Score from 0 to 100**. The score is the sum of 7 pillar scores, and every pillar's points are allocated across the 13 DefiLlama hack classifications (the attack vectors), so the 13 matrix cells for a protocol **sum exactly to its score**.

| Pillar | Max points | What it measures |
|---|---:|---|
| Direct exploitation history | 25 | Recency- and severity-weighted hacks linked directly to the protocol |
| Family exploitation history | 8 | Hacks linked to sibling protocols in the same DefiLlama family |
| Category threat baseline | 20 | Smoothed hack frequency and loss rate of the protocol's category |
| Audit coverage | 18 | DefiLlama's `audits` tier (`0` ⇒ full 18 points; decays 18·e^(−0.6·audits); n/a for `CEX`) |
| Maturity | 10 | Time since DefiLlama listed the protocol (younger ⇒ more points; unknown ⇒ 6) |
| Cross-chain reach / complexity | 10 | Number of chains the protocol is deployed on (log-scaled, capped at 50 chains) |
| Value at risk | 9 | TVL, log-scaled from $500K (0 points) to $10B+ (full 9 points) |

The pillars are allocated to vectors with weights learned from the hack data — e.g. the audit pillar spreads its points using the classification mix of code-level hacks, the value pillar uses the loss-weighted mix (each hack capped at $50M), and history pillars assign points to the actual classifications of the protocol's hacks. The exact formulas, constants and allocation rules are in [`docs/risk-methodology.md`](docs/risk-methodology.md); the learned vector mixes are in [`data/risk/vector_weights.csv`](data/risk/vector_weights.csv).

### Score bands

<!-- BANDS:START -->
| Band | Score | Protocols | Share |
|---|---|---:|---:|
| Very High | ≥ 56.0 | 24 | 1.77% |
| High | 44.0 – <56.0 | 166 | 12.22% |
| Elevated | 32.0 – <44.0 | 608 | 44.77% |
| Moderate | 20.0 – <32.0 | 492 | 36.23% |
| Low | < 20.0 | 68 | 5.01% |
<!-- BANDS:END -->

### Highest attack-surface scores — all scored protocols

Highest-scoring protocols in the current snapshot. Full list with all pillars, vector points and flags: [`data/risk/protocols.csv`](data/risk/protocols.csv); long-format matrix: [`data/risk/matrix.csv`](data/risk/matrix.csv). `#` is the overall rank and `Hacks` shows direct + family-linked incidents. Because direct exploitation history carries the largest single cap and previously hacked small protocols score high, treat this as a watchlist for *attack surface*, not as a ranking of expected dollar loss.

<!-- RISK_TOP:START -->
| # | Protocol | Category | TVL | Score | Band | Audits | Hacks (direct + family) | Top vectors (points) |
|---:|---|---|---:|---:|---|---:|---:|---|
| 1 | [Yearn Finance](https://defillama.com/protocol/yearn-finance) | Yield Aggregator | $129.02M | 67.1 | Very High | 2 | 3 + 1 | Token & Share Accounting 22.0; Oracle Manipulation 19.4; Access Control 6.3 |
| 2 | [Balancer V2](https://defillama.com/protocol/balancer-v2) | Dexs | $12.29M | 66.7 | Very High | 2 | 3 + 3 | Token & Share Accounting 24.7; Protocol Logic 9.5; Oracle Manipulation 9.4 |
| 3 | [Binance CEX](https://defillama.com/protocol/binance-cex) | CEX | $97.62B | 62.2 | Very High | n/a (CEX) | 2 + 0 | Frontend & Infrastructure 24.9; Key Compromise 14.0; Social Engineering 4.0 |
| 4 | [Bitget](https://defillama.com/protocol/bitget) | CEX | $4.73B | 62.2 | Very High | n/a (CEX) | 2 + 0 | Key Compromise 21.9; Market Manipulation 13.4; Frontend & Infrastructure 4.9 |
| 5 | [Curve LlamaLend](https://defillama.com/protocol/curve-llamalend) | Lending | $82.57M | 61.1 | Very High | 0 | 1 + 2 | Token & Share Accounting 17.5; Oracle Manipulation 8.9; Protocol Logic 7.9 |
| 6 | [Multichain](https://defillama.com/protocol/multichain) | Bridge | $31.63M | 61.1 | Very High | 2 | 4 + 0 | Key Compromise 19.5; Input Validation 15.0; Oracle Manipulation 4.8 |
| 7 | [Curve DEX](https://defillama.com/protocol/curve-dex) | Dexs | $877.43M | 60.9 | Very High | 2 | 2 + 1 | Reentrancy 11.2; Token & Share Accounting 10.5; Frontend & Infrastructure 9.5 |
| 8 | [TokenWorks](https://defillama.com/protocol/tokenworks) | NFT Automated Strategies | $1.62M | 60.7 | Very High | 0 | 2 + 0 | Access Control 30.1; Protocol Logic 7.2; Oracle Manipulation 6.7 |
| 9 | [TermFinance Vaults](https://defillama.com/protocol/termfinance-vaults) | Yield | $1.73M | 60.6 | Very High | 0 | 1 + 1 | Oracle Manipulation 13.7; Governance 13.4; Access Control 7.6 |
| 10 | [NEAR Intents](https://defillama.com/protocol/near-intents) | Bridge | $147.46M | 60.4 | Very High | 0 | 1 + 0 | Bridge & Cross-Chain 14.4; Oracle Manipulation 7.3; Protocol Logic 7.2 |
| 11 | [Gamma](https://defillama.com/protocol/gamma) | Liquidity Manager | $1.69M | 60.4 | Very High | 2 | 3 + 0 | Oracle Manipulation 15.6; Token & Share Accounting 12.1; Reentrancy 11.2 |
| 12 | [CoinDCX](https://defillama.com/protocol/coindcx) | CEX | $121.44M | 60.0 | Very High | n/a (CEX) | 2 + 0 | Key Compromise 33.5; Frontend & Infrastructure 4.5; Social Engineering 3.7 |
| 13 | [Venus Core Pool](https://defillama.com/protocol/venus-core-pool) | Lending | $748.83M | 59.8 | Very High | 2 | 2 + 0 | Token & Share Accounting 28.5; Oracle Manipulation 7.2; Protocol Logic 5.7 |
| 14 | [Polymarket International](https://defillama.com/protocol/polymarket-international) | Prediction Market | $291.71M | 59.7 | Very High | 2 | 2 + 2 | Frontend & Infrastructure 30.4; Key Compromise 6.7; Social Engineering 4.7 |
| 15 | [Arcus Perps](https://defillama.com/protocol/arcus-perps) | Derivatives | $47.62M | 59.5 | Very High | 0 | 1 + 0 | Protocol Logic 20.6; Oracle Manipulation 9.2; Access Control 8.0 |
| 16 | [Papertrade](https://defillama.com/protocol/papertrade) | Derivatives | $19.26M | 58.7 | Very High | 0 | 1 + 0 | Oracle Manipulation 21.6; Protocol Logic 8.0; Access Control 7.9 |
| 17 | [THORChain DEX](https://defillama.com/protocol/thorchain-dex) | Dexs | $46.96M | 58.5 | Very High | 3 | 4 + 0 | Bridge & Cross-Chain 23.1; Protocol Logic 9.3; Token & Share Accounting 4.4 |
| 18 | [Cetus CLMM](https://defillama.com/protocol/cetus-clmm) | Dexs | $16.66M | 58.3 | Very High | 0 | 1 + 0 | Token & Share Accounting 26.1; Protocol Logic 7.7; Access Control 6.2 |
| 19 | [Bybit](https://defillama.com/protocol/bybit) | CEX | $12.49B | 57.5 | Very High | n/a (CEX) | 1 + 0 | Social Engineering 24.0; Key Compromise 9.5; Frontend & Infrastructure 4.8 |
| 20 | [Portal](https://defillama.com/protocol/portal) | Bridge | $887.00M | 57.3 | Very High | 0 | 1 + 0 | Input Validation 16.5; Token & Share Accounting 6.7; Access Control 6.6 |
<!-- RISK_TOP:END -->

### Highest scores among large DeFi protocols (TVL ≥ $100M, excluding CEX)

DeFi protocols with TVL of at least $100M, excluding `CEX`, in overall rank order. This filters out tiny previously-hacked protocols and centralized exchanges.

<!-- RISK_LARGE:START -->
| # | Protocol | Category | TVL | Score | Band | Audits | Hacks (direct + family) | Top vectors (points) |
|---:|---|---|---:|---:|---|---:|---:|---|
| 1 | [Yearn Finance](https://defillama.com/protocol/yearn-finance) | Yield Aggregator | $129.02M | 67.1 | Very High | 2 | 3 + 1 | Token & Share Accounting 22.0; Oracle Manipulation 19.4; Access Control 6.3 |
| 7 | [Curve DEX](https://defillama.com/protocol/curve-dex) | Dexs | $877.43M | 60.9 | Very High | 2 | 2 + 1 | Reentrancy 11.2; Token & Share Accounting 10.5; Frontend & Infrastructure 9.5 |
| 10 | [NEAR Intents](https://defillama.com/protocol/near-intents) | Bridge | $147.46M | 60.4 | Very High | 0 | 1 + 0 | Bridge & Cross-Chain 14.4; Oracle Manipulation 7.3; Protocol Logic 7.2 |
| 13 | [Venus Core Pool](https://defillama.com/protocol/venus-core-pool) | Lending | $748.83M | 59.8 | Very High | 2 | 2 + 0 | Token & Share Accounting 28.5; Oracle Manipulation 7.2; Protocol Logic 5.7 |
| 14 | [Polymarket International](https://defillama.com/protocol/polymarket-international) | Prediction Market | $291.71M | 59.7 | Very High | 2 | 2 + 2 | Frontend & Infrastructure 30.4; Key Compromise 6.7; Social Engineering 4.7 |
| 20 | [Portal](https://defillama.com/protocol/portal) | Bridge | $887.00M | 57.3 | Very High | 0 | 1 + 0 | Input Validation 16.5; Token & Share Accounting 6.7; Access Control 6.6 |
| 21 | [Aero Slipstream](https://defillama.com/protocol/aero-slipstream) | Dexs | $129.15M | 57.1 | Very High | 0 | 0 + 1 | Protocol Logic 9.5; Oracle Manipulation 8.2; Frontend & Infrastructure 8.2 |
| 23 | [SolvBTC](https://defillama.com/protocol/solvbtc) | Bridge | $271.09M | 57.0 | Very High | 0 | 1 + 0 | Token & Share Accounting 19.1; Access Control 6.6; Protocol Logic 6.6 |
| 28 | [Kelp](https://defillama.com/protocol/kelp) | Liquid Restaking | $434.51M | 55.1 | High | 2 | 1 + 1 | Bridge & Cross-Chain 22.8; Token & Share Accounting 7.7; Oracle Manipulation 4.6 |
| 45 | [Hyperliquid Earn](https://defillama.com/protocol/hyperliquid-earn) | Lending | $1.50B | 52.3 | High | 0 | 0 + 1 | Oracle Manipulation 10.1; Protocol Logic 8.6; Token & Share Accounting 8.2 |
| 46 | [CCIP](https://defillama.com/protocol/ccip) | Bridge | $1.65B | 52.1 | High | 0 | 0 + 0 | Oracle Manipulation 7.9; Access Control 7.6; Protocol Logic 7.6 |
| 48 | [Raydium AMM](https://defillama.com/protocol/raydium-amm) | Dexs | $668.43M | 51.7 | High | 2 | 2 + 0 | Token & Share Accounting 17.0; Social Engineering 8.5; Protocol Logic 5.5 |
| 56 | [Aave V3](https://defillama.com/protocol/aave-v3) | Lending | $12.66B | 50.7 | High | 2 | 1 + 1 | Oracle Manipulation 16.9; Access Control 7.5; Token & Share Accounting 5.9 |
| 60 | [EtherFi Borrowing Market](https://defillama.com/protocol/etherfi-borrowing-market) | Lending | $313.65M | 50.2 | High | 0 | 0 + 1 | Access Control 12.0; Oracle Manipulation 9.2; Protocol Logic 8.0 |
| 62 | [Fluid Lite](https://defillama.com/protocol/fluid-lite) | Yield Aggregator | $135.52M | 50.1 | High | missing | 0 + 1 | Access Control 8.6; Protocol Logic 8.2; Key Compromise 7.9 |
<!-- RISK_LARGE:END -->

### Category threat baseline

Categories ranked by the category pillar (0–20 points), computed only from hacks against scored protocols. The category's points are spread across vectors using the category's learned classification mix (smoothed toward the global mix). Every category is listed in [`data/risk/categories.csv`](data/risk/categories.csv).

<!-- RISK_CATEGORIES:START -->
| Category | Protocols | Direct hacks (all / 24m) | Direct losses | Baseline points (of 20) | Top vectors |
|---|---:|---:|---:|---:|---|
| CEX | 66 | 30 / 11 | $9.58B | 17.4 | Key Compromise 32%; Frontend & Infrastructure 18%; Social Engineering 16% |
| Liquid Restaking | 13 | 1 / 1 | $293.00M | 16.3 | Bridge & Cross-Chain 15%; Protocol Logic 14%; Access Control 14% |
| Cross Chain Bridge | 10 | 4 / 4 | $6.54M | 16.2 | Bridge & Cross-Chain 20%; Protocol Logic 19%; Frontend & Infrastructure 13% |
| DEX Aggregator | 1 | 2 / 1 | $5.72M | 16.2 | Access Control 23%; Protocol Logic 13%; Frontend & Infrastructure 13% |
| Liquidity Manager | 15 | 7 / 2 | $48.21M | 16.2 | Oracle Manipulation 28%; Reentrancy 14%; Token & Share Accounting 11% |
| NFT Automated Strategies | 1 | 2 / 2 | $0 | 16.1 | Access Control 32%; Protocol Logic 13%; Oracle Manipulation 11% |
| Yield Aggregator | 39 | 13 / 3 | $284.19M | 16.0 | Access Control 20%; Token & Share Accounting 18%; Protocol Logic 18% |
| Options | 4 | 3 / 2 | $2.91M | 15.6 | Oracle Manipulation 21%; Key Compromise 18%; Protocol Logic 14% |
| Indexes | 10 | 3 / 3 | $384K | 15.2 | Token & Share Accounting 18%; Frontend & Infrastructure 15%; Reentrancy 12% |
| NFT Lending | 1 | 1 / 1 | $230K | 15.0 | Access Control 25%; Protocol Logic 14%; Oracle Manipulation 12% |
| Prediction Market | 12 | 3 / 3 | $6.10M | 15.0 | Frontend & Infrastructure 33%; Protocol Logic 12%; Access Control 11% |
| Derivatives | 54 | 9 / 6 | $87.03M | 14.9 | Oracle Manipulation 20%; Protocol Logic 15%; Access Control 14% |
| Launchpad | 16 | 3 / 3 | $7.56M | 14.9 | Protocol Logic 21%; Access Control 20%; Rugpull 10% |
| Leveraged Farming | 8 | 3 / 0 | $11.78M | 14.9 | Access Control 19%; Key Compromise 15%; Protocol Logic 13% |
| Options Vault | 4 | 2 / 1 | $2.71M | 14.9 | Access Control 24%; Protocol Logic 14%; Oracle Manipulation 12% |
| Reserve Currency | 2 | 1 / 1 | $324K | 14.8 | Protocol Logic 25%; Access Control 14%; Oracle Manipulation 12% |
| Yield Lottery | 3 | 1 / 1 | $157K | 14.6 | Access Control 25%; Protocol Logic 14%; Oracle Manipulation 12% |
| Dual-Token Stablecoin | 5 | 1 / 1 | $5.19M | 14.5 | Oracle Manipulation 24%; Protocol Logic 14%; Access Control 14% |
| Token Locker | 7 | 2 / 1 | $15.89M | 14.3 | Token & Share Accounting 22%; Protocol Logic 14%; Access Control 13% |
| Payments | 7 | 2 / 1 | $9.65M | 14.2 | Protocol Logic 14%; Social Engineering 13%; Access Control 13% |
<!-- RISK_CATEGORIES:END -->

## Files

| File | Description |
|---|---|
| [`data/hacks.json`](data/hacks.json) | Full DefiLlama `/hacks` payload: every incident with all original fields, sorted newest first. |
| [`data/hacks.csv`](data/hacks.csv) | One row per incident, flattened, plus derived columns showing how it links to a protocol. |
| [`data/by_classification.csv`](data/by_classification.csv) | Aggregates per hack classification (attack vector), all-time and last 24 months. |
| [`data/by_technique.csv`](data/by_technique.csv) | Aggregates per technique with its dominant classification. |
| [`data/by_target_type.csv`](data/by_target_type.csv) | Aggregates per target type (DeFi Protocol, CEX, Token, …). |
| [`data/by_chain.csv`](data/by_chain.csv) | Incidents and attributed losses per chain. A multi-chain incident counts in full for each chain it lists. |
| [`data/by_protocol_category.csv`](data/by_protocol_category.csv) | Hack counts and losses grouped by the DefiLlama category of the victim protocol (scored protocols only). |
| [`data/by_year.csv`](data/by_year.csv) | Incidents, losses, returned funds and bridge losses per year. |
| [`data/protocol_hack_history.csv`](data/protocol_hack_history.csv) | Every direct and family-level hack link for scored protocols, one row per link. |
| [`data/risk/protocols.csv`](data/risk/protocols.csv) | Scored protocols sorted by score: pillars, all 13 vector cells, flags, hack counts, TVL, audits. |
| [`data/risk/matrix.csv`](data/risk/matrix.csv) | Long-format matrix: one row per protocol × attack vector with points and share of score. |
| [`data/risk/protocols.json`](data/risk/protocols.json) | Full typed records: nested pillars, vectors, flags, and the protocol's direct/family hack history. |
| [`data/risk/categories.csv`](data/risk/categories.csv) | Category threat baseline: smoothed rates, indices, points and top vectors per category. |
| [`data/risk/vector_weights.csv`](data/risk/vector_weights.csv) | Empirical vector mixes used to spread the audit, maturity, complexity and value pillars. |
| [`data/snapshot.json`](data/snapshot.json) | Snapshot metadata: timestamps, source URLs, headline totals, linking counts, band counts, model constants. |
| [`scripts/refresh.py`](scripts/refresh.py) | Standard-library-only script that rebuilds all data files and the tables in this README. |
| [`scripts/risk_model.py`](scripts/risk_model.py) | The linking + attack-surface scoring model used by `refresh.py`. |
| [`docs/hack-taxonomy.md`](docs/hack-taxonomy.md) | What each attack vector means, how the hacks were linked to protocols, and lessons from the data. |
| [`docs/risk-methodology.md`](docs/risk-methodology.md) | Full pillar formulas, constants, allocation rules, bands, limitations and disclaimer. |
| [`docs/data-dictionary.md`](docs/data-dictionary.md) | Column reference for every CSV/JSON file. |
| [`.github/workflows/refresh.yml`](.github/workflows/refresh.yml) | Daily scheduled refresh that commits data changes. |

## Methodology & caveats

- **Sources:** [`https://api.llama.fi/hacks`](https://api.llama.fi/hacks) and [`https://api.llama.fi/protocols`](https://api.llama.fi/protocols). DefiLlama's GitHub hosts adapter code, not this data; the public API is the canonical feed behind <https://defillama.com/hacks>. The `/hacks` payload is stored in full in `data/hacks.json`; the only transformation is sorting newest first.
- **Loss figures are gross.** `amount` is DefiLlama's recorded loss in USD; incidents with a null amount are left out of loss totals and medians, while zero-amount incidents count as $0. `returnedFunds` is populated for only a small minority of incidents, so `amount − returnedFunds` is **not** a reliable net-loss figure and is not computed here.
- **Hack → protocol linking is name/id based, not manual.** A hack links directly when its `defillamaId` equals a protocol `id`, or when its normalized name equals a unique protocol slug. It links at family level when `defillamaId` is `parent#<family>` or its normalized name equals a protocol family key. Everything else (chains, tokens, unlisted projects, generic incidents) is `unlinked`. Just under half of all incidents are linked directly or by family; the rest remain in the hacks dataset and the global aggregates.
- **History is gross, not per-dollar.** A hack of a $2M protocol with $1M lost adds the same recency/severity-weighted history units as a $2M loss on a $1B protocol. The value pillar (max 9 points) is the only TVL-proportional term. This is deliberate for an *attack-surface* score, but it means small previously-hacked protocols can outrank large blue-chip protocols.
- **Category baselines are relative.** Categories are scored against each other on a log scale, smoothed with Bayesian priors (20 pseudo-protocols for frequency, $500M pseudo-TVL for loss ratio) and floored at 2 of 20 points, so small categories with one or two recent hacks can score near the top.
- **Audit data is coarse.** DefiLlama's `audits` value is effectively a small tier (almost always 0, 1 or 2, with a handful of 3s) and a few scored protocols have the field missing. `0` or missing earns the full 18 audit points. `CEX` entries do not get audit points because DefiLlama's audit count is a smart-contract metric.
- **Maturity uses DefiLlama's listing date.** `listedAt` is missing for many scored protocols and can postdate old hacks (e.g. exchanges listed long after they were first hacked); missing dates get a neutral-high 6 of 10 points and negative listing ages are excluded from the maturity vector mix.
- **Scores are a heuristic.** Pillar caps, decay rates, priors and band cut-offs are design choices, not statistically validated probabilities. Do not use them as an audit substitute, a safety label, or a trading signal. Re-run the model with different constants if you want to test sensitivity.
- **CEX entries are kept** to mirror DefiLlama's listing. Filter on `category != "CEX"` for DeFi only.
- Numbers change as DefiLlama updates TVL, adds protocols and backfills hacks. Always check `generated_at` in [`data/snapshot.json`](data/snapshot.json).

## Refreshing locally

Requires Python 3.10+ (no third-party packages):

```bash
python3 scripts/refresh.py                      # rebuild data/ and README tables (TVL >= $500k)
python3 scripts/refresh.py --min-tvl 1000000    # different TVL threshold for the risk matrix
python3 scripts/refresh.py --min-tvl 0          # score every protocol with a reported TVL
python3 scripts/refresh.py --no-readme          # rebuild data files only
python3 scripts/refresh.py --help
```

The scheduled workflow runs `python3 scripts/refresh.py` daily at 06:43 UTC and pushes a commit only when generated files changed. It can also be triggered manually from the Actions tab (`workflow_dispatch`).

## Attribution

Data is sourced from [DefiLlama](https://defillama.com/hacks) and belongs to its contributors; this repository reorganizes their public API output and adds an independent heuristic analysis. DefiLlama has not reviewed or endorsed the risk scores.
