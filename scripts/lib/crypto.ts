// Cryptographic and protocol helper functions shared by the operator and
// client scripts. Same as in test/test.ts so that both standalone
// scripts and the test suite stay in sync with the same primitives.

import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { basename } from "node:path";
import { encodeAbiParameters, parseAbiParameters, keccak256, toHex } from "viem";
import type { buildEddsa, buildPoseidon } from "circomlibjs";

export type PoseidonHasher = Awaited<ReturnType<typeof buildPoseidon>>;
export type Eddsa = Awaited<ReturnType<typeof buildEddsa>>;

export const VERBOSE = process.env.VERBOSE === "true";
export const BN254_PRIME = BigInt(
    "21888242871839275222246405745257275088548364400416034343698204186575808495617",
);

function stringifyBigInts(value: unknown): string {
    return JSON.stringify(value, (_key, item) =>
        typeof item === "bigint" ? `${item}n` : item,
    );
}

// Spawns the proof-worker child process and returns Groth16 Solidity calldata
// for the requested circuit inputs.
export async function generateProofCalldata(
    circuitInputs: Record<string, unknown>,
    wasmPath: string,
    zkeyPath: string,
): Promise<string> {
    const workerPath = new URL("../proof-worker.ts", import.meta.url);
    const input = stringifyBigInts({ circuitInputs, wasmPath, zkeyPath });

    try {
        const { stdout, stderr } = await new Promise<{ stdout: string; stderr: string }>((resolve, reject) => {
            const worker = spawn(
                process.execPath,
                ["--import", "tsx/esm", workerPath.pathname],
                { cwd: process.cwd(), stdio: ["pipe", "pipe", "pipe"] },
            );
            let stdout = "";
            let stderr = "";
            const timeout = setTimeout(() => {
                worker.kill();
                reject(new Error("Proof worker timed out after 300 seconds"));
            }, 300_000);

            worker.stdout.setEncoding("utf8");
            worker.stderr.setEncoding("utf8");
            worker.stdout.on("data", (chunk: string) => { stdout += chunk; });
            worker.stderr.on("data", (chunk: string) => { stderr += chunk; });
            worker.on("error", reject);
            worker.on("close", (code) => {
                clearTimeout(timeout);
                if (code === 0) {
                    resolve({ stdout, stderr });
                } else {
                    reject(new Error(stderr || `Proof worker exited with code ${code}`));
                }
            });
            worker.stdin.end(input);
        });

        if (stderr.trim()) {
            throw new Error(`Proof worker failed: ${stderr.trim()}`);
        }

        const result = JSON.parse(stdout) as { calldata?: string; generationMs?: number; error?: string };
        if (result.error || !result.calldata) {
            throw new Error(result.error ?? "Proof worker returned no calldata");
        }
        if (process.env.BENCHMARK_PROOFS === "true") {
            if (typeof result.generationMs !== "number" || !Number.isFinite(result.generationMs) || result.generationMs < 0) {
                throw new Error("Proof worker returned an invalid generation time");
            }
            console.log(`[proof-generation] ${basename(wasmPath, ".wasm")}: ${result.generationMs.toFixed(3)} ms`);
        }
        return result.calldata;
    } catch (error) {
        throw new Error(
            `Unable to generate proof calldata: ${error instanceof Error ? error.message : String(error)}`,
            { cause: error },
        );
    }
}

export async function generateRandomKeyPair(eddsa: Eddsa) {
    // 1. Generate a random 32-byte private key seed
    const privateKeySeed = randomBytes(32);
    // 2. Prune the buffer to match BabyJubJub scalar field constraints
    const circomlibPrivateKey = eddsa.pruneBuffer(Buffer.from(privateKeySeed));
    // 3. Convert little-endian privateKey to BigInt scalar
    const reversedKey = Buffer.from(Uint8Array.from(circomlibPrivateKey)).reverse();
    const privateKey = BigInt("0x" + reversedKey.toString("hex"));
    // 4. Derive the public key directly using the base point (Base8) and the scalar
    const pubKey = eddsa.babyJub.mulPointEscalar(eddsa.babyJub.Base8, privateKey);
    // 5. Compress the [Ax, Ay] point into a single 32-byte buffer
    const compressedKey = eddsa.babyJub.packPoint(pubKey);

    return { privateKey, pubKey, compressedKey };
}

export async function generateRandomUserSecretsAndIds(poseidon: PoseidonHasher) {
    // 1. Generate a random 32-byte secret for each user
    const secretBytes = randomBytes(32);
    // 2. Convert bytes to BigInt and apply modulo to fit inside the BN254 field
    const secretHexString = Buffer.from(secretBytes).toString("hex");
    const secretBigInt = BigInt("0x" + secretHexString) % BN254_PRIME;
    // 3. Generate a userId by hashing the secret using Poseidon hash function
    const userIdBytes = poseidon([secretBigInt]);
    const userId = poseidon.F.toObject(userIdBytes);

    return { secretBigInt, userId };
}

export async function generateKYCInputs(
    poseidon: PoseidonHasher,
    secret: bigint,
    tradingDay: bigint,
    address: bigint,
    merkleRoot: bigint,
    pathElements: bigint[],
    pathIndices: number[],
) {
    // 1. Calculate the nullifier: Poseidon(secret, tradingDay)
    // This ensures the proof is scoped to a specific day and cannot be replayed.
    const nullifierBytes = poseidon([secret, tradingDay]);
    const nullifier = poseidon.F.toObject(nullifierBytes);

    const circuitInputs = {
        // Private inputs
        secret: secret,
        pathElements: pathElements,
        pathIndices: pathIndices,
        // Public inputs
        merkleRoot: merkleRoot,
        nullifier: nullifier,
        tradingDay: tradingDay,
        address: address,
    };

    const calldata = await generateProofCalldata(
        circuitInputs,
        "./circuits/build/membership_js/membership.wasm",
        "./circuits/keys/membership_groth16.zkey",
    );
    const argv = calldata.replace(/["[\]\s]/g, "").split(",").map((x) => BigInt(x));
    const _pA: readonly [bigint, bigint] = [argv[0], argv[1]];
    const _pB: readonly [readonly [bigint, bigint], readonly [bigint, bigint]] = [
        [argv[2], argv[3]],
        [argv[4], argv[5]],
    ];
    const _pC: readonly [bigint, bigint] = [argv[6], argv[7]];

    return { _pA, _pB, _pC, merkleRootSignal: argv[8], nullifierSignal: argv[9] };
}

// Domain-separation tag used only to keep the balance-secret derivation
// below from ever colliding with the order-encryption keystream, which is
// also derived from the same ECDH shared secret (see keystreamState(), which
// hashes [0, key, nonce]). The exact value doesn't matter cryptographically,
// it just needs to be a fixed constant that both parties agree on.
const BALANCE_SECRET_DOMAIN_TAG = 424242n;

// Generates a purely random balance secret/commitment for a user. Only the
// user knows this secret, so it must be communicated to the operator
// out-of-band (e.g. off-chain) before the operator can produce
// balance_update proofs. Prefer generateDeterministicBalanceSecretAndCommitment()
// below instead, which lets the operator derive the same secret independently.
export async function generateRandomBalanceSecretAndBalanceCommitment(
    poseidon: PoseidonHasher,
    balance: bigint[],
) {
    const secretBytes = randomBytes(32);
    const secretHexString = Buffer.from(secretBytes).toString("hex");
    const secretBigInt = BigInt("0x" + secretHexString) % BN254_PRIME;
    const balanceCommitmentBytes = poseidon([secretBigInt, ...balance]);
    const balanceCommitment = poseidon.F.toObject(balanceCommitmentBytes);

    return { secretBigInt, balanceCommitment };
}

// Derives a balance secret deterministically from the ECDH shared secret
// already established between a client and the operator (the same
// sharedSecret used for order encryption). Because both the client and the
// operator can independently compute this ECDH shared secret, the operator
// also knows the resulting balance secret without the client ever having to
// transmit it - unlike generateRandomBalanceSecretAndBalanceCommitment()
// above, which produces a secret that only the client knows.
export async function generateDeterministicBalanceSecretAndBalanceCommitment(
    poseidon: PoseidonHasher,
    sharedSecret: bigint,
    balance: bigint[],
) {
    const secretBytes = poseidon([sharedSecret, BALANCE_SECRET_DOMAIN_TAG]);
    const secretBigInt = poseidon.F.toObject(secretBytes);
    const balanceCommitmentBytes = poseidon([secretBigInt, ...balance]);
    const balanceCommitment = poseidon.F.toObject(balanceCommitmentBytes);

    return { secretBigInt, balanceCommitment };
}

// Recomputes a balance commitment from a candidate secret/balance and
// compares it against the on-chain commitment.
export async function validateBalanceCommitment(
    poseidon: PoseidonHasher,
    balanceSecret: bigint,
    balanceCommitment: bigint,
    balance: bigint[],
): Promise<boolean> {
    const recomputedCommitmentBytes = poseidon([balanceSecret, ...balance]);
    const recomputedCommitment = poseidon.F.toObject(recomputedCommitmentBytes);
    return recomputedCommitment === balanceCommitment;
}

// Builds the order_reveal circuit inputs/proof used by revealOrder(). Proves
// that `ciphertext` decrypts to `plaintext` under `key`/`nonce`, that the
// caller knows the userSecret/balanceSecret behind `nullifier`/
// `balanceCommitment`, and that the plaintext order is affordable given the
// user's real (private) cash/stock balances.
export async function generateOrderRevealProofInputs(
    poseidon: PoseidonHasher,
    plaintext: bigint[],
    ciphertext: bigint[],
    key: bigint,
    nonce: bigint,
    userSecret: bigint,
    userId: bigint,
    balanceSecret: bigint,
    balanceCommitment: bigint,
    balance: bigint[],
    tradingDay: bigint,
) {
    // Calculate the nullifier: Poseidon(userSecret, tradingDay).
    // This ensures the proof is scoped to a specific day and cannot be replayed.
    const nullifierBytes = poseidon([userSecret, tradingDay]);
    const nullifier = poseidon.F.toObject(nullifierBytes);

    const circuitInputs = {
        // Public inputs
        ciphertext: ciphertext,
        nonce: nonce,
        userId: userId,
        balanceCommitment: balanceCommitment,
        nullifier: nullifier,
        tradingDay: tradingDay,

        // Private inputs
        key: key,
        plaintext: plaintext,
        userSecret: userSecret,
        balanceSecret: balanceSecret,
        cashBalance: balance[0],
        stockBalance: balance[1],
    };

    const calldata = await generateProofCalldata(
        circuitInputs,
        "./circuits/build/order_reveal_js/order_reveal.wasm",
        "./circuits/keys/order_reveal_groth16.zkey",
    );
    const argv = calldata.replace(/["[\]\s]/g, "").split(",").map((x) => BigInt(x));
    const _pA: readonly [bigint, bigint] = [argv[0], argv[1]];
    const _pB: readonly [readonly [bigint, bigint], readonly [bigint, bigint]] = [
        [argv[2], argv[3]],
        [argv[4], argv[5]],
    ];
    const _pC: readonly [bigint, bigint] = [argv[6], argv[7]];

    return { _pA, _pB, _pC };
}

export async function ECDHKeyExchange(
    eddsa: Eddsa,
    privateKey: bigint,
    otherPublicKeyCompressed: Uint8Array,
): Promise<bigint> {
    // BUGFIX: circomlibjs mutates the buffer by reference when stripping the sign bit
    // MUST create a hard copy of the Uint8Array to prevent cross-contamination
    const pubKeyCopy = Buffer.from(Uint8Array.from(otherPublicKeyCompressed));

    // 1. Uncompress the other party's public key
    const otherPublicKeyPoint = eddsa.babyJub.unpackPoint(pubKeyCopy);
    // 2. Perform scalar multiplication with the correct private scalar
    const sharedSecretPoint = eddsa.babyJub.mulPointEscalar(otherPublicKeyPoint, privateKey);
    // 3. Extract the x-coordinate and run it through Poseidon to derive a final shared secret
    const sharedX = eddsa.poseidon.F.toObject(sharedSecretPoint[0]);
    const symmetricKey = eddsa.poseidon([sharedX]);

    return eddsa.poseidon.F.toObject(symmetricKey);
}

// Runs the single Poseidon permutation shared by encryption and decryption,
// returning the 4-element keystream state [state0, state1, state2, state3].
export async function keystreamState(
    poseidon: PoseidonHasher,
    key: bigint,
    nonce: bigint,
) {
    const state = poseidon([0n, key, nonce], 0n, 4); // 0n is spare "setup" slot, can be anything
    return state.map((x) => poseidon.F.toObject(x));
}

// Encrypts a 3-element order [direction, price, volume] with a single scalar key.
export async function encryptOrder(
    poseidon: PoseidonHasher,
    plaintext: readonly [bigint, bigint, bigint],
    key: bigint,
    nonce: bigint,
): Promise<[bigint, bigint, bigint]> {
    const state = await keystreamState(poseidon, key, nonce);
    return [
        (plaintext[0] + BigInt(state[1])) % BN254_PRIME,
        (plaintext[1] + BigInt(state[2])) % BN254_PRIME,
        (plaintext[2] + BigInt(state[3])) % BN254_PRIME,
    ];
}

// Decrypts a ciphertext produced by encryptOrder(), given the same key/nonce.
export async function decryptOrder(
    poseidon: PoseidonHasher,
    ciphertext: bigint[],
    key: bigint,
    nonce: bigint,
): Promise<bigint[]> {
    const state = await keystreamState(poseidon, key, nonce);
    return ciphertext.map((c, i) => (c - BigInt(state[i + 1]) + BN254_PRIME) % BN254_PRIME);
}

export async function produceOrderCommitment(cipherOrder: bigint[]): Promise<`0x${string}`> {
    const [cipherDirection, cipherPrice, cipherAmount] = cipherOrder;

    // The order commitment is a hash of the order tuple
    const encodedData = encodeAbiParameters(
        parseAbiParameters("uint256 direction, uint256 price, uint256 amount"),
        [cipherDirection, cipherPrice, cipherAmount],
    );
    return keccak256(encodedData);
}

// Runs a periodic auction matching algorithm on the provided bids and asks, returning matched orders.
export async function orderMatching(
    bids: { address: `0x${string}`; secret: bigint; price: bigint; volume: bigint }[],
    asks: { address: `0x${string}`; secret: bigint; price: bigint; volume: bigint }[],
) {
    // Bids: Highest price first. If prices are equal, highest volume first.
    const sortedBids = bids.map((b) => ({ ...b, originalVolume: b.volume })).sort((a, b) => {
        if (b.price !== a.price) {
            return Number(b.price - a.price);
        }
        return Number(b.volume - a.volume);
    });

    // Asks: Lowest price first. If prices are equal, highest volume first.
    const sortedAsks = asks.map((a) => ({ ...a, originalVolume: a.volume })).sort((a, b) => {
        if (a.price !== b.price) {
            return Number(a.price - b.price);
        }
        return Number(b.volume - a.volume);
    });

    let leastCompetitiveBuyPrice = BigInt(2 ** 252 - 1);
    let leastCompetitiveBuyVolume = 0n;
    let leastCompetitiveSellPrice = 0n;
    let leastCompetitiveSellVolume = 0n;

    let bidIdx = 0;
    let askIdx = 0;
    const matches = [];

    // Iterate while we have both bids and asks available
    while (bidIdx < sortedBids.length && askIdx < sortedAsks.length) {
        const bid = sortedBids[bidIdx];
        const ask = sortedAsks[askIdx];

        // If the highest willing buyer won't pay the lowest willing seller's price, the auction clears
        if (bid.price < ask.price) {
            break;
        }

        // Match the maximum possible volume between the two orders
        const tradeVolume = bid.volume < ask.volume ? bid.volume : ask.volume;

        // Calculate clearing price (midpoint of the crossing orders is standard for periodic batches)
        const clearingPrice = (bid.price + ask.price) / 2n; // Price is rounded down to the nearest integer

        matches.push({
            volume: tradeVolume,
            price: clearingPrice,
            buyer: bid.address,
            buyerKey: bid.secret,
            bidPrice: bid.price,
            bidVolume: bid.originalVolume,
            seller: ask.address,
            sellerKey: ask.secret,
            askPrice: ask.price,
            askVolume: ask.originalVolume,
        });

        if (bid.price < leastCompetitiveBuyPrice) {
            leastCompetitiveBuyPrice = bid.price;
            leastCompetitiveBuyVolume = bid.originalVolume;
        } else if (bid.price === leastCompetitiveBuyPrice) {
            if (bid.originalVolume < leastCompetitiveBuyVolume) {
                leastCompetitiveBuyVolume = bid.originalVolume;
            }
        }

        if (ask.price > leastCompetitiveSellPrice) {
            leastCompetitiveSellPrice = ask.price;
            leastCompetitiveSellVolume = ask.originalVolume;
        } else if (ask.price === leastCompetitiveSellPrice) {
            if (ask.originalVolume < leastCompetitiveSellVolume) {
                leastCompetitiveSellVolume = ask.originalVolume;
            }
        }

        // Deduct the filled volume from both sides
        bid.volume -= tradeVolume;
        ask.volume -= tradeVolume;

        // Move to the next order in the book if the current one is fully exhausted
        if (bid.volume === 0n) bidIdx++;
        if (ask.volume === 0n) askIdx++;
    }

    // Any order with unfilled volume still needs a non-competitive proof.
    const unmatchedBids = sortedBids.filter((b) => b.volume > 0n);
    const unmatchedAsks = sortedAsks.filter((a) => a.volume > 0n);

    let mostCompetitiveBuyPrice = 0n;
    let mostCompetitiveBuyVolume = 0n;
    if (unmatchedBids.length > 0) {
        mostCompetitiveBuyPrice = unmatchedBids[0].price;
        mostCompetitiveBuyVolume = unmatchedBids[0].originalVolume;
    }

    let mostCompetitiveSellPrice = BigInt(2 ** 252 - 1);
    let mostCompetitiveSellVolume = 0n;
    if (unmatchedAsks.length > 0) {
        mostCompetitiveSellPrice = unmatchedAsks[0].price;
        mostCompetitiveSellVolume = unmatchedAsks[0].originalVolume;
    }

    return {
        matches,
        unmatchedBids,
        unmatchedAsks,
        leastCompetitiveBuyPrice,
        leastCompetitiveBuyVolume,
        leastCompetitiveSellPrice,
        leastCompetitiveSellVolume,
        mostCompetitiveBuyPrice,
        mostCompetitiveBuyVolume,
        mostCompetitiveSellPrice,
        mostCompetitiveSellVolume,
    };
}

// Builds the balance_update circuit inputs/proof used by revealMatch(). Proves
// that both the buyer's and seller's ciphertexts decrypt to non-competitive-
// crossing orders, and computes the buyer's/seller's updated balance
// commitments after the trade (volume @ price) is applied.
export async function generateBalanceUpdateProofInputs(
    volume: bigint,
    price: bigint,
    buyerPartialFill: bigint,
    sellerPartialFill: bigint,
    ciphertextBuyer: [bigint, bigint, bigint],
    ciphertextSeller: [bigint, bigint, bigint],
    nonceBuyer: bigint,
    nonceSeller: bigint,
    balanceCommitmentBuyer: bigint,
    balanceCommitmentSeller: bigint,
    leastCompetitiveBidPrice: bigint,
    leastCompetitiveBidVolume: bigint,
    leastCompetitiveAskPrice: bigint,
    leastCompetitiveAskVolume: bigint,
    keyBuyer: bigint,
    keySeller: bigint,
    plaintextBuyer: bigint[],
    plaintextSeller: bigint[],
    balanceSecretBuyer: bigint,
    balanceSecretSeller: bigint,
    cashBalanceBuyer: bigint,
    cashBalanceSeller: bigint,
    stockBalanceBuyer: bigint,
    stockBalanceSeller: bigint,
) {
    const circuitInputs = {
        // Public inputs
        volume: volume,
        price: price,
        buyer_partialFill: buyerPartialFill,
        seller_partialFill: sellerPartialFill,
        ciphertext_buyer: ciphertextBuyer,
        ciphertext_seller: ciphertextSeller,
        nonce_buyer: nonceBuyer,
        nonce_seller: nonceSeller,
        balanceCommitment_buyer: balanceCommitmentBuyer,
        balanceCommitment_seller: balanceCommitmentSeller,
        leastCompetitiveBidPrice: leastCompetitiveBidPrice,
        leastCompetitiveBidVolume: leastCompetitiveBidVolume,
        leastCompetitiveAskPrice: leastCompetitiveAskPrice,
        leastCompetitiveAskVolume: leastCompetitiveAskVolume,

        // Private inputs
        key_buyer: keyBuyer,
        key_seller: keySeller,
        plaintext_buyer: plaintextBuyer,
        plaintext_seller: plaintextSeller,
        balanceSecret_buyer: balanceSecretBuyer,
        balanceSecret_seller: balanceSecretSeller,
        cashBalance_buyer: cashBalanceBuyer,
        cashBalance_seller: cashBalanceSeller,
        stockBalance_buyer: stockBalanceBuyer,
        stockBalance_seller: stockBalanceSeller,
    };

    const calldata = await generateProofCalldata(
        circuitInputs,
        "./circuits/build/balance_update_js/balance_update.wasm",
        "./circuits/keys/balance_update_groth16.zkey",
    );
    const argv = calldata.replace(/["[\]\s]/g, "").split(",").map((x) => BigInt(x));

    const _pA: readonly [bigint, bigint] = [argv[0], argv[1]];
    const _pB: readonly [readonly [bigint, bigint], readonly [bigint, bigint]] = [
        [argv[2], argv[3]],
        [argv[4], argv[5]],
    ];
    const _pC: readonly [bigint, bigint] = [argv[6], argv[7]];

    const updatedBalanceCommitmentBuyer = argv[8];
    const updatedBalanceCommitmentSeller = argv[9];
    const buyerFullyFilled = argv[10];
    const sellerFullyFilled = argv[11];

    return {
        _pA,
        _pB,
        _pC,
        updatedBalanceCommitmentBuyer,
        updatedBalanceCommitmentSeller,
        buyerFullyFilled,
        sellerFullyFilled,
    };
}

export async function generateOrderProofInputs(
    plaintextOrder: bigint[],
    cipherOrder: bigint[],
    key: bigint,
    nonce: bigint,
    mostCompetitiveBuyPrice: bigint,
    mostCompetitiveBuyVolume: bigint,
    mostCompetitiveSellPrice: bigint,
    mostCompetitiveSellVolume: bigint,
) {
    const circuitInputs = {
        // Public inputs
        ciphertext: cipherOrder,
        nonce: nonce,
        mostCompetitiveBuyPrice: mostCompetitiveBuyPrice,
        mostCompetitiveBuyVolume: mostCompetitiveBuyVolume,
        mostCompetitiveSellPrice: mostCompetitiveSellPrice,
        mostCompetitiveSellVolume: mostCompetitiveSellVolume,

        // Private inputs
        key: key,
        plaintext: plaintextOrder,
    };

    const calldata = await generateProofCalldata(
        circuitInputs,
        "./circuits/build/order_proof_js/order_proof.wasm",
        "./circuits/keys/order_proof_groth16.zkey",
    );
    const argv = calldata.replace(/["[\]\s]/g, "").split(",").map((x) => BigInt(x));
    const _pA: readonly [bigint, bigint] = [argv[0], argv[1]];
    const _pB: readonly [readonly [bigint, bigint], readonly [bigint, bigint]] = [
        [argv[2], argv[3]],
        [argv[4], argv[5]],
    ];
    const _pC: readonly [bigint, bigint] = [argv[6], argv[7]];

    return { _pA, _pB, _pC };
}
