# NeonZK — Zero-Knowledge Confidential Bounty & Selective-Disclosure Payout Protocol

> **Built for Stellar Hacks: Full Orbit (DoraHacks)**
> Powered by **Stellar Soroban Protocol 30** native **BLS12-381 (CAP-0059)** host functions — **Zero Trusted Setup**, **1-of-N Anonymous XLM Payouts**, **Unlinkable Nullifiers**, and **Verifiable ElGamal Selective Disclosure**.

[![Network](https://img.shields.io/badge/Stellar-Soroban%20Testnet%20P30-00f5ff?style=for-the-badge)](https://stellar.expert/explorer/testnet/contract/CB6QY2DX375LMJHDAKK2WWAFCJ2UUWPP33SNA7FS2MWBZWPVN7JUF4PX)
[![Curve](https://img.shields.io/badge/ZK%20Curve-BLS12--381%20Native-ff00cc?style=for-the-badge)](#cryptographic-design)
[![Setup](https://img.shields.io/badge/Trusted%20Setup-NONE%20(Transparent)-39ff14?style=for-the-badge)](#cryptographic-design)

---

## Live Deployment (Stellar Testnet)

| Resource | Value |
| :--- | :--- |
| **Live Cyberpunk Dashboard** | `http://94.241.172.185:3081/` |
| **Contract ID** | [`CB6QY2DX375LMJHDAKK2WWAFCJ2UUWPP33SNA7FS2MWBZWPVN7JUF4PX`](https://stellar.expert/explorer/testnet/contract/CB6QY2DX375LMJHDAKK2WWAFCJ2UUWPP33SNA7FS2MWBZWPVN7JUF4PX) |
| **WASM Hash (SHA-256)** | `a2ce914b5770e873ef5c109dcc0fcad6cce1f24ea5e56cd8d54c33d39cf812b5` (18.3 KB optimized) |
| **XLM SAC (Testnet)** | [`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`](https://stellar.expert/explorer/testnet/contract/CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC) |
| **RPC Endpoint** | `https://soroban-testnet.stellar.org` (Protocol 30) |

### Verified Live Testnet Proof-of-Execution (Pool #1)
- **Contract Deploy Tx:** [`0fd3be9f...4f003f`](https://stellar.expert/explorer/testnet/tx/0fd3be9f643b6199398fbbd2abc55d7f25cfa9c765ed61f9f22015eb8c4f003f)
- **Pool Creation (`create_pool`):** [`c15230cc...622cd2`](https://stellar.expert/explorer/testnet/tx/c15230cc53d8be462362e6c53211401fe4af973bfcd0c31b7fe6a98a63622cd2) (Ledger 6249860)
- **XLM SAC Escrow Deposit (`fund_pool`, 50 XLM):** [`d4dbea77...6bb512`](https://stellar.expert/explorer/testnet/tx/d4dbea77dc657f4cab2fbe05c0b030a921b37053d0cd0480f5b2358abd6bb512) (Ledger 6249861)
- **Confidential ZK Claim (`claim`, +25 XLM to fresh address):** [`3595ef38...48861c`](https://stellar.expert/explorer/testnet/tx/3595ef38f69471cf6a97304d7469ae40181625e4cd477900eff44f4e6a48861c) (Ledger 6249862)
- **Double-Spend Attempt (Fresh proof, same nullifier):** Rejected on-chain with `HostError: Error(Contract, #8)` (`NullifierAlreadyUsed`)

---

## Why NeonZK?

DAOs, security bug-bounty programs, whistleblower funds, and protocol grant committees face a fundamental contradiction on public ledgers:

1. **Public Transparency Breaks Contributor Privacy:** Paying a security researcher or grant recipient directly links their public GitHub/DAO identity to their personal Stellar wallet and net worth forever.
2. **Pure Mixers Break Institutional Compliance:** Regulated foundations and DAOs often require an auditable compliance path (e.g., tax reporting or dispute resolution) without doxxing recipients to the public blockchain.

**NeonZK** solves both problems simultaneously on Stellar Soroban without a trusted setup ceremony:
- Contributors claim XLM bounties to **brand-new, unlinkable Stellar addresses** using a **1-of-N Linkable Chaum-Pedersen CDS OR-Proof** verified natively on-chain via **Soroban Protocol 30 BLS12-381 host functions**.
- Each pool derives an independent generator via **RFC 9380 `hash_to_g1`**, producing deterministic per-pool **nullifier key images** that prevent double-spending while remaining **completely unlinkable across pools**.
- Pools can optionally attach a compliance **Auditor Public Key** (`auditor_pk`). The ZK proof simultaneously proves that an on-chain **ElGamal ciphertext** `(C1, C2)` genuinely encrypts the claiming commitment — **IND-CPA hidden from the public ledger**, yet **verifiably decryptable** by the designated compliance auditor if required.

---

## Cryptographic Design

NeonZK operates over the prime-order subgroup $\mathbb{G}_1$ of **BLS12-381** (order $r = \text{0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001}$) using native Soroban host calls (`g1_msm`, `g1_add`, `g1_is_on_curve`, `g1_is_in_subgroup`, `hash_to_g1`, `fr_add`, `fr_sub`).

### 1. Pool Setup & Independent Nullifier Generator
- Each eligible contributor $i \in \{0, \dots, N-1\}$ ($2 \le N \le 16$) generates a secret scalar $x_i \in \mathbb{F}_r$ and publishes commitment $P_i = x_i \cdot G \in \mathbb{G}_1$.
- The contract enforces subgroup membership, non-infinity, and pairwise distinctness of all $P_i$, then commits to $\text{ring\_root} = \text{SHA256}(P_0 \parallel \dots \parallel P_{N-1})$.
- For each pool, the contract derives a unique domain-separated generator with unknown discrete log relative to $G$ via RFC 9380 `BLS12381G1_XMD:SHA-256_SSWU_RO_`:
  $$H_{\text{pool}} = \text{hash\_to\_g1}\big(\text{"NEONZK\_POOL\_GEN\_V1:"} \parallel \text{contract\_id} \parallel \text{pool\_id}\big)$$

### 2. Zero-Knowledge 1-of-N Linkable CDS OR-Proof + Verifiable ElGamal Audit
To claim anonymously to a fresh Stellar address $\text{recipient}$, member $k$ (who knows $x_k$ such that $P_k = x_k \cdot G$) computes:
- **Deterministic Per-Pool Nullifier (Key Image):** $I = x_k \cdot H_{\text{pool}}$
- **Optional Verifiable ElGamal Selective Disclosure** (when `auditor_pk` $A = a \cdot G$ is configured):
  $$C_1 = r_e \cdot G, \qquad C_2 = P_k + r_e \cdot A$$

Using the **Cramer–Damgård–Schoenmakers (CDS)** OR-composition with Fiat-Shamir:
- For simulated branches $i \neq k$, pick random $(c_i, s_i, t_i) \in \mathbb{F}_r$ and reconstruct:
  $$A_i = s_i G - c_i P_i, \qquad B_i = s_i H_{\text{pool}} - c_i I$$
  $$E_i = t_i G - c_i C_1, \qquad F_i = t_i A - c_i (C_2 - P_i)$$
- For the real branch $k$, pick random blinding nonces $(w, u) \in \mathbb{F}_r$ and compute $A_k = wG$, $B_k = wH_{\text{pool}}$, $E_k = uG$, $F_k = uA$.
- Compute global Fiat-Shamir challenge bound to the exact contract, pool, recipient address (preventing mempool front-running!), ring root, nullifier, and audit ciphertext:
  $$c = \text{SHA256}\big(\text{"NEONZK\_CDS\_OR\_V1"} \parallel \text{contract\_id} \parallel \text{pool\_id} \parallel \text{recipient} \parallel \text{ring\_root} \parallel I \parallel \text{audit\_hdr} \parallel \{A_i, B_i, E_i, F_i\}_{i=0}^{N-1}\big) \bmod r$$
- Close the real branch:
  $$c_k = c - \sum_{i \neq k} c_i \pmod r, \qquad s_k = w + c_k x_k \pmod r, \qquad t_k = u + c_k r_e \pmod r$$

### 3. On-Chain Verification & Security Hardening
- **Canonical Scalar Enforcement:** Every scalar $(c_i, s_i, t_i)$ is checked to be strictly $< r$ to eliminate proof malleability.
- **Double-Spend Protection:** `DataKey::Nullifier(pool_id, I)` is checked before MSM execution and permanently persisted before the XLM SAC transfer (checks-effects-interactions).
- **Front-Running Immunity:** Changing `recipient` invalidates the Fiat-Shamir challenge $c$, allowing permissionless/relayer-submitted claims without revealing the claimant's wallet.
- **Selective Disclosure Decryption:** An authorized auditor holding secret view key $a$ fetches the on-chain `ClaimReceipt` and computes $P_{\text{revealed}} = C_2 - a \cdot C_1 = P_k$.

---

## Architecture Overview

```
stellar-neon-zk/
├── contracts/neon_zk/          # Rust Soroban smart contract (soroban-sdk 30.0.0)
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs              # NeonZkContract: pool escrow, BLS12-381 CDS OR verifier, nullifiers, receipts
│       └── test.rs             # 5 comprehensive cryptographic & security unit tests
├── web/                        # Node.js / TypeScript backend + Cyberpunk Neon Dashboard (port 3081)
│   ├── src/
│   │   ├── zkProver.ts         # BLS12-381 CDS OR-Proof + RFC 9380 hash_to_g1 + ElGamal prover/auditor (@noble/curves)
│   │   ├── simulation.ts       # Live 7-step Stellar Testnet NDJSON simulation orchestrator
│   │   └── server.ts           # HTTP server: GET /api/status, POST /api/simulate (with 429 guard), static UI
│   ├── public/
│   │   ├── index.html          # Neon cyberpunk dashboard
│   │   ├── styles.css          # Glowing cyan/magenta/lime UI + perspective grid + scanlines
│   │   └── app.js              # Streaming NDJSON graph updater, anonymity ring visualizer & terminal
│   └── deployment.json         # Deployed Testnet Contract ID & WASM metadata
├── deployment.json             # Root deployment manifest
└── Cargo.toml                  # Rust workspace manifest
```

---

## Building, Testing & Running Locally

### Prerequisites
- Rust `1.85+` with target `wasm32v1-none`
- Stellar CLI (`stellar 30.0.1`)
- Node.js `22+` and `npm`

### 1. Run Smart Contract Unit Tests
```bash
cargo test -- --nocapture
```
Expected output: `5 passed; 0 failed` covering:
- Anonymous 1-of-5 bounty claims + replay & fresh-nonce double-spend rejection (`Error #8`)
- Verifiable ElGamal selective disclosure + cheating-ciphertext tamper detection (`Error #11`)
- Mempool front-running recipient-swap rejection, outsider forgery rejection, and non-canonical scalar rejection (`Error #10`)
- Cross-pool nullifier unlinkability + admin `close_pool` escrow refund
- Pool validation edge cases (duplicate ring members, ring size bounds, non-positive amounts)

### 2. Compile Optimized Soroban WASM & Deploy to Testnet
```bash
stellar contract build
stellar keys generate neon_zk_deployer --network testnet --fund
stellar contract deploy \
  --wasm target/wasm32v1-none/release/neon_zk.wasm \
  --source-account neon_zk_deployer \
  --network testnet
```

### 3. Build & Start the Web Dashboard (Port 3081)
```bash
cd web
npm install
npm run build
PORT=3081 npm start
```
Open `http://localhost:3081/` and click **LAUNCH LIVE TESTNET ZK SIMULATION** to stream all 7 live Stellar Testnet steps (ephemeral Friendbot accounts → `create_pool` → `fund_pool` 50 XLM → 1-of-5 BLS12-381 ZK proof synthesis → on-chain `claim` +25 XLM → double-spend rejection → compliance auditor selective disclosure).

### API Endpoints
- `GET /api/status` — Returns contract deployment details, live Testnet ledger sequence, protocol version, total pools, and simulation state.
- `POST /api/simulate` — Streams NDJSON events for a complete live 7-step Stellar Testnet simulation (returns HTTP `429` if a run is already active).
- `GET /api/health` — Lightweight liveness check.

---

## License

MIT
