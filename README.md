# zkBlockAuction

A privacy-preserving and verifiable periodic protocol for double auctions that combines encrypted order commitments and zero-knowledge proofs.

## Overview

`zkBlockAuction` is designed around a sequence of operator-managed trading phases:

- Registration phase: applicants submit a credential identifier and a balance commitment, and the operator approves or rejects membership.
- Trading phase: eligible clients prove membership against a Merkle root and submit a collateral-backed order commitment [C = P(E(O(direction, price, volume))), where P is the Poseidon hash, E is a Poseidon Stream Cipher Encryption, and O is the order].
- Reveal phase: clients reveal their encrypted order alongside a zero-knowledge proof that it decrypts correctly, is bound to their membership nullifier, and is affordable given their hidden balance.
- Calculation phase: the operator computes and publishes the least competitive buy/sell price and volume for the day.
- Results phase: the operator proves and applies balance updates for matched orders (updating each party's balance commitment without revealing the underlying balances), and for orders which were not matched, the operator proves that they were non-competitive; execution is then only confirmed when proofs are provided for all orders.

The protocol tries to balance privacy and fairness:

- users prove they are valid members without revealing their underlying identity,
- orders are committed before reveal,
- order details are encrypted and then selectively opened, with a proof that the reveal is honest and affordable,
- a zk proof can establish that an order was not competitive enough to execute,
- matched orders' balance updates are proven in zero-knowledge, so cash/stock balances are never revealed on-chain.

## Key components

### Smart contract

The main on-chain logic lives in `contracts/zkBlockAuction.sol`.

It includes:

- Merkle-tree membership tracking for registered addresses/credentials,
- nullifier handling to prevent replay of KYC proofs,
- per-day trading state and phase transitions,
- client balance commitments, collateral-backed order commitments, and per-order partial-fill tracking,
- encrypted order reveal flow, gated by an in-circuit balance-sufficiency check,
- operator-driven, zero-knowledge balance updates for matched orders,
- verification of Groth16 proofs for KYC, order reveal, order non-competitiveness, and balance updates.

### Zero-knowledge circuits

The circuit set is in `circuits/`:

- `circuits/membership.circom`: proves a user knows a valid secret, which is in the Merkle tree, and derives a nullifier bound to an ephemeral address and the current trading day.
- `circuits/order_reveal.circom`: proves an encrypted order decrypts correctly, is bound to the user's membership nullifier and userId, and matches a balance commitment with sufficient funds to cover the order; invalid or underfunded orders cannot be revealed.
- `circuits/order_proof.circom`: proves an encrypted order was constructed correctly and is competitively worse than the current order book threshold (used for unmatched orders in the results phase).
- `circuits/balance_update.circom`: proves that a matched buyer/seller pair of orders decrypt correctly, are each at least as competitive as the published least-competitive values, computes the clearing price and trade volume, and derives each party's updated balance commitment — without revealing either party's balances.

The compiled artifacts and generated proving keys live under `circuits/build/` and `circuits/keys/`.

### Verifiers

Solidity verifier contracts are generated into `contracts/verifiers/` and used by the main auction contract to validate Groth16 proofs.

### Tests

`test/test.ts` exercises the end-to-end flow, including:

- deploying the contract and all four verifiers,
- creating KYC membership proofs,
- registering users for daily trading,
- committing and revealing encrypted orders with order_reveal proofs,
- calculating matches and generating balance_update proofs for matched orders,
- generating order_proof proofs for unmatched orders,
- verifying proof validation against the contract.

## Repository structure

```text
.
├── circuits/
│   ├── README.md
│   ├── membership.circom
│   ├── order_reveal.circom
│   ├── order_proof.circom
│   ├── balance_update.circom
│   ├── build/
│   ├── keys/
│   └── PoT/
├── contracts/
│   ├── poseidon-solidity/
|   |   └── PoseidonT3.sol
│   ├── verifiers/
|   |   ├── membership_groth16_verifier.sol
|   |   ├── order_reveal_groth16_verifier.sol
|   |   ├── order_proof_groth16_verifier.sol
|   │   └── balance_update_groth16_verifier.sol
│   └── zkBlockAuction.sol
├── scripts/
│   ├── lib/
│   │   ├── crypto.ts
│   │   ├── deployment.ts
│   │   └── events.ts
│   ├── state/
│   ├── client.ts
│   ├── clients.ts
│   ├── operator.ts
│   └── proof-worker.ts
├── test/
│   └── test.ts
├── gas-stats.json
├── hardhat.config.ts
├── package.json
├── tsconfig.json
├── .gitignore
└── README.md
```

## Prerequisites

- Node.js 20+
- npm
- Circom 2.1.x installed and available in `PATH`
- A compatible local environment for Hardhat and SnarkJS

## Installation

```bash
npm install
```

## Circuits

`circuits/README.md` instructions for compiling the circuits, generating proving keys, and Solidity verifier contracts.

## Compile contracts

```bash
npx hardhat compile
```

## Run tests

```bash
npx hardhat test
npx hardhat test --coverage
npx hardhat test --gas-stats
```

The suite exercises the protocol’s key logic and proof verification flow.

### Measure proof-generation time

Set `BENCHMARK_PROOFS=true` to print one timing in milliseconds for each
successfully generated proof, labeled by circuit:

```bash
BENCHMARK_PROOFS=true npx hardhat test test/test.ts
```

Each timing is wall-clock time spent in SnarkJS `groth16.fullProve`, including witness generation, proving, and any artifact loading performed by that call. It excludes preparing inputs, starting the worker, exporting Solidity calldata, and verification. The flag also works with the standalone operator and client scripts; set it separately for each process you want to measure. It is off by default.

## Running standalone operator and client scripts

The protocol actions can be run as standalone, event-driven scripts against a local Hardhat node. Each script waits on contract events (`NewApplication`, `MemberRegistered`, `PhaseChanged`, etc.) to progress through the protocol phases rather than assuming fixed timing.

### 1. Start a local Hardhat node

In a dedicated terminal, run:

```bash
npx hardhat node
```

### 2. Start the Operator script

The operator deploys the contract and all four verifiers (membership, order_reveal, order_proof, and balance_update), saves deployment metadata to `scripts/state/deployment.json`, and drives the trading-day lifecycle: member registration, phase changes, order matching, zero-knowledge balance updates for matched orders, and non-competitive order proofs for unmatched orders.

Because the balance_update proof for a matched order must be generated by the operator (it is an `onlyOperator` contract call), the operator needs to know each client's balance and balance secret. In this prototype there is no real deposit/custody mechanism, so both `client.ts`/`clients.ts` and `operator.ts` share a fixed `DEMO_BALANCES` catalogue, and each client derives its balance secret deterministically from the ECDH shared secret it already establishes with the operator (see `generateDeterministicBalanceSecretAndBalanceCommitment` in `scripts/lib/crypto.ts`). This lets the operator independently recompute the same secret — and therefore resolve each client's balance commitment back to its catalogue entry — without any extra communication from the client.

```bash
# Set EXPECTED_APPLICANTS to match the number of clients joining the auction (e.g. 5)
EXPECTED_APPLICANTS=5 npx hardhat run scripts/operator.ts --network localhost
```

Available operator configuration environment variables:
- `EXPECTED_APPLICANTS`: Number of client applications to wait for before advancing from registration to trading (default: `5`).
- `STAKE_ETHER`: Required order collateral in ETH (default: `1`).
- `TRADING_PHASE_BLOCKS`: Expiration window in blocks for the trading phase (default: `1000`).
- `REVEAL_PHASE_BLOCKS`: Expiration window in blocks for the reveal phase (default: `1000`).
- `RESULTS_PHASE_BLOCKS`: Expiration window in blocks for the results phase (default: `1000`).

---

### Option A: Run multiple clients concurrently with `clients.ts` (Recommended)

In a separate terminal, launch the multi-client runner to spawn all clients in parallel within a single process:

```bash
CLIENT_COUNT=5 npx hardhat run scripts/clients.ts --network localhost
```

- `CLIENT_COUNT`: Number of parallel clients to spawn (default: `5`). Each client automatically binds to wallet accounts index `1..N` (index `0` is reserved for the operator).

---

### Option B: Run individual client instances with `client.ts`

To simulate clients running from independent processes or terminals, run `scripts/client.ts` with different `USER_INDEX` values:

```bash
# Terminal 1 — Client 0 (Buyer: 10 @ 100)
USER_INDEX=0 npx hardhat run scripts/client.ts --network localhost

# Terminal 2 — Client 1 (Buyer: 10 @ 105)
USER_INDEX=1 npx hardhat run scripts/client.ts --network localhost

# Terminal 3 — Client 2 (Seller: 15 @ 100)
USER_INDEX=2 npx hardhat run scripts/client.ts --network localhost

# Terminal 4 — Client 3 (Seller: 20 @ 200, unmatched)
USER_INDEX=3 npx hardhat run scripts/client.ts --network localhost

# Terminal 5 — Client 4 (Buyer: 50 @ 100, insufficient balance — reveal will fail in-circuit)
USER_INDEX=4 npx hardhat run scripts/client.ts --network localhost
```

`USER_INDEX` selects which wallet client account (`USER_INDEX + 1`) the instance uses and selects an order/balance profile from the demo catalogues. Each client derives an ECDH shared secret with the operator, uses it to derive a deterministic balance secret and balance commitment, and reveals its order with an `order_reveal` proof; the collateral stake is returned automatically inside `revealOrder()` once the proof verifies, so there is no separate deposit-claim step.

## Typical protocol flow

1. Operator deploys `zkBlockAuction` with the membership, order_reveal, order_proof, and balance_update verifiers.
2. Users submit applications for credential membership, along with a balance commitment.
3. Operator registers valid members into the Merkle tree and copies each balance commitment into the trading-day state.
4. Members prove KYC during the trading phase using a membership proof and a nullifier.
5. Registered clients commit their order and stake collateral.
6. During reveal, clients submit an order_reveal proof showing their ciphertext decrypts correctly, is bound to their nullifier, and is affordable given their balance commitment; the collateral stake is returned automatically once the proof verifies.
7. The operator computes and publishes the least competitive buy/sell price and volume for the day.
8. For each match, the operator submits a balance_update proof that verifies both orders, computes the clearing price/volume, and updates each party's balance commitment.
9. Clients with unmatched orders submit an order_proof proving their order was non-competitive, and execution is confirmed for the trading day.

## Notes

This repository is a research/prototype implementation rather than a production-ready exchange system.

## License

This project is released under the GPL-3.0 license