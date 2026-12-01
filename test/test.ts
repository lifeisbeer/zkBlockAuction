import { network } from "hardhat";
import assert from "node:assert/strict";
import { describe, it, before, after } from "node:test";
import { 
    parseEther, encodeAbiParameters, parseAbiParameters, keccak256, 
    toHex, hexToBytes, getAddress, zeroHash, parseEventLogs
} from "viem";
import type { Abi } from "viem";
import { buildEddsa, buildPoseidon } from "circomlibjs";
import { randomBytes } from "node:crypto";
import { generateProofCalldata } from "../scripts/lib/crypto.js";

type NetworkConnection = Awaited<ReturnType<typeof network.create>>;
type HardhatViemType = NetworkConnection["viem"];
type PoseidonHasher = Awaited<ReturnType<typeof buildPoseidon>>;
type Eddsa = Awaited<ReturnType<typeof buildEddsa>>;

const VERBOSE = false; // Set to true to enable verbose logging
const TEST_VERBOSE = true;
const GAS_VERBOSE = true; // Set to true to enable gas usage logging
const BN254_PRIME = BigInt("21888242871839275222246405745257275088548364400416034343698204186575808495617");

async function generateRandomKeyPair(eddsa: Eddsa) {
    // 1. Generate a random 32-byte private key seed
    const privateKeySeed = randomBytes(32);
    // 2. Prune the buffer to match BabyJubJub scalar field constraints
    const circomlibPrivateKey = eddsa.pruneBuffer(Buffer.from(privateKeySeed));
    // 3. Convert little-endian privateKey to BigInt scalar
    const reversedKey = Buffer.from(Uint8Array.from(circomlibPrivateKey)).reverse();
    const privateKey = BigInt("0x" + reversedKey.toString("hex"));
    // 4. Derive the public key directly using the base point (Base8) and the scalar
    // This bypasses the internal Blake512 hash in prv2pub
    const pubKey = eddsa.babyJub.mulPointEscalar(eddsa.babyJub.Base8, privateKey);
    
    // 5. Compress the [Ax, Ay] point into a single 32-byte buffer
    const compressedKey = eddsa.babyJub.packPoint(pubKey);

    if (VERBOSE) {
        console.log("Private Key Seed:", toHex(privateKeySeed));
        console.log("Private Key:", privateKey.toString(16));
        console.log("Public Key Ax:", pubKey[0].toString());
        console.log("Public Key Ay:", pubKey[1].toString());
        console.log("Public Key (compressed):", toHex(compressedKey));
        console.log("--------------------------------------------------------------------------------------------------------------------");
    }

    return { privateKey, pubKey, compressedKey };
}

async function deployFixture({ viem }: { viem: HardhatViemType }) {
    const [operator, user1, user2, user3, user4, user5] = await viem.getWalletClients();
    const publicClient = await viem.getPublicClient();
    const eddsa = await buildEddsa();

    if (VERBOSE) {
        console.log("Operator Address:", operator.account.address);
        console.log("User 1 Address:", user1.account.address);
        console.log("User 2 Address:", user2.account.address);
        console.log("User 3 Address:", user3.account.address);
        console.log("User 4 Address:", user4.account.address);
        console.log("User 5 Address:", user5.account.address);
        console.log("--------------------------------------------------------------------------------------------------------------------");
    }

    // Deploy Poseidon library
    const poseidonT3 = await viem.deployContract("PoseidonT3");
    // Deploy membership verifier contract
    const membershipVerifier = await viem.deployContract("contracts/verifiers/membership_groth16_verifier.sol:Groth16Verifier");
    // Deploy nullifier verifier contract
    const revealVerifier = await viem.deployContract("contracts/verifiers/order_reveal_groth16_verifier.sol:Groth16Verifier");
    // Deploy balance update verifier contract
    const balanceUpdateVerifier = await viem.deployContract("contracts/verifiers/balance_update_groth16_verifier.sol:Groth16Verifier");
    // Deploy order_proof verifier contract
    const orderProofVerifier = await viem.deployContract("contracts/verifiers/order_proof_groth16_verifier.sol:Groth16Verifier");

    // Create an operator public key
    const { privateKey, pubKey, compressedKey } = await generateRandomKeyPair(eddsa);

    // Deploy zkBlockAuction contract
    const zkBlockAuction = await viem.deployContract(
        "zkBlockAuction", [
            membershipVerifier.address, 
            revealVerifier.address,
            balanceUpdateVerifier.address,
            orderProofVerifier.address, 
            20, 
            toHex(compressedKey, { size: 32 }),
            parseEther("1")
        ], {
            libraries: {
                PoseidonT3: poseidonT3.address
            },
        },
    );

    if (VERBOSE) {
        console.log("Operator Address:", operator.account.address);
        console.log("Private Key Scalar:", toHex(privateKey));
        console.log("Public Key Ax:", pubKey[0].toString());
        console.log("Public Key Ay:", pubKey[1].toString());
        console.log("Compressed Public Key:", toHex(compressedKey));
        console.log("zkBlockAuction Address:", zkBlockAuction.address);
        console.log("--------------------------------------------------------------------------------------------------------------------");
    }

    return { 
        operator, 
        user1, 
        user2, 
        user3, 
        user4, 
        user5, 
        publicClient,
        eddsa,
        privateKey,
        pubKey,
        compressedKey,
        zkBlockAuction
    };
}

async function generateRandomUserSecretsAndIds(poseidon: PoseidonHasher) {
    // 1. Generate a random 32-byte secret for each user
    const secretBytes = randomBytes(32);
    // 2. Convert bytes to BigInt and apply modulo to fit inside the BN254 field
    const secretHexString = Buffer.from(secretBytes).toString("hex");
    const secretBigInt = BigInt("0x" + secretHexString) % BN254_PRIME;
    // 3. Generate a userId by hashing the secret using Poseidon hash function
    const userIdBytes = poseidon([secretBigInt]);
    const userId = poseidon.F.toObject(userIdBytes);

    if (VERBOSE) {
        console.log("User Secret Bytes:", toHex(secretBytes));
        console.log("User Secret BigInt:", secretBigInt.toString());
        console.log("User ID (Poseidon Hash):", userId.toString());
        console.log("--------------------------------------------------------------------------------------------------------------------");
    }

    return { secretBigInt, userId };
}

async function generateRandomBalanceSecretAndBalanceCommitment(poseidon: PoseidonHasher, balance: bigint[]) {
    // 1. Generate a random 32-byte secret for each user
    const secretBytes = randomBytes(32);
    // 2. Convert bytes to BigInt and apply modulo to fit inside the BN254 field
    const secretHexString = Buffer.from(secretBytes).toString("hex");
    const secretBigInt = BigInt("0x" + secretHexString) % BN254_PRIME;
    // 3. Generate a balance commitment by hashing the secret and the balance using Poseidon hash function
    const balanceCommitmentBytes = poseidon([secretBigInt, ...balance]);
    const balanceCommitment = poseidon.F.toObject(balanceCommitmentBytes);

    if (VERBOSE) {
        console.log("User Balance Secret Bytes:", toHex(secretBytes));
        console.log("User Balance Secret BigInt:", secretBigInt.toString());
        console.log("User Balance Commitment (Poseidon Hash):", balanceCommitment.toString());
        console.log("--------------------------------------------------------------------------------------------------------------------");
    }

    return { secretBigInt, balanceCommitment };
}

async function validateBalanceCommitment(poseidon: PoseidonHasher, balanceSecret: bigint, balanceCommitment: bigint, balance: bigint[]) {
    // Recompute the balance commitment using the provided secret and balance
    const recomputedCommitmentBytes = poseidon([balanceSecret, ...balance]);
    const recomputedCommitment = poseidon.F.toObject(recomputedCommitmentBytes);

    // Compare the recomputed commitment with the provided commitment
    if (recomputedCommitment === balanceCommitment) {
        if (VERBOSE) {
            console.log("Balance commitment is valid.");
        }
        return true;
    } else {
        if (VERBOSE) {
            console.log("Balance commitment is invalid.");
        }
        return false;
    }
}

async function generateKYCInputs(
    poseidon: PoseidonHasher,
    secret: bigint,
    tradingDay: bigint,
    address: bigint,
    merkleRoot: bigint,   
    pathElements: bigint[], 
    pathIndices: number[]
) {
    // 1. Calculate the nullifier: Poseidon(secret, tradingDay)
    // This ensures the proof is scoped to a specific day and cannot be replayed.
    const nullifierBytes = poseidon([secret, tradingDay]);
    // poseidon(...) returns a Uint8Array raw byte array, Convert Uint8Array to BigInt first using poseidon.F
    const nullifier = poseidon.F.toObject(nullifierBytes)

    const circuitInputs = {
        // Private inputs
        secret: secret,
        pathElements: pathElements,
        pathIndices: pathIndices,
        // Public inputs
        merkleRoot: merkleRoot,
        nullifier: nullifier,
        tradingDay: tradingDay,
        address: address
    };

    const calldata = await generateProofCalldata(
        circuitInputs,
        "./circuits/build/membership_js/membership.wasm", 
        "./circuits/keys/membership_groth16.zkey"
    );
    // Parse strings into BigInts
    const argv = calldata.replace(/["[\]\s]/g, "").split(",").map((x) => BigInt(x));
    // Format into Viem-compatible tuple types
    const _pA: readonly [bigint, bigint] = [argv[0], argv[1]];
    const _pB: readonly [readonly [bigint, bigint], readonly [bigint, bigint]] = [
        [argv[2], argv[3]],
        [argv[4], argv[5]]
    ];
    const _pC: readonly [bigint, bigint] = [argv[6], argv[7]];

    if (VERBOSE) {
        console.log("Circuit Inputs:", circuitInputs);
        console.log("Calldata:", calldata);
        // console.log("argv:", argv);
        // console.log("_pA:", _pA);
        // console.log("_pB:", _pB);
        // console.log("_pC:", _pC);
        console.log("Merkle Root Signal:", argv[8]);
        console.log("Nullifier Signal:", argv[9]);
        console.log("--------------------------------------------------------------------------------------------------------------------");
    }

    return { _pA, _pB, _pC, merkleRootSignal: argv[8], nullifierSignal: argv[9] };
}

async function ECDHKeyExchange(
    eddsa: Eddsa, 
    privateKey: bigint, 
    otherPublicKeyCompressed: Uint8Array
) : Promise<bigint> {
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

    if (VERBOSE) {
        console.log("Private Key Scalar:", privateKey.toString(16));
        console.log("Other Public Key Compressed:", toHex(otherPublicKeyCompressed));
        console.log("Derived Symmetric Key:", eddsa.poseidon.F.toObject(symmetricKey).toString());
        console.log("--------------------------------------------------------------------------------------------------------------------");
    }

    return eddsa.poseidon.F.toObject(symmetricKey);
}

// Runs the single Poseidon permutation shared by encryption and decryption,
// returning the 4-element keystream state [state0, state1, state2, state3].
async function keystreamState(
    poseidon: PoseidonHasher, 
    key: bigint, 
    nonce: bigint
) {
    const state = poseidon([0n, key, nonce], 0n, 4); // 0n is spare "setup" slot, can be anything
    return state.map((x) => poseidon.F.toObject(x));
}
    
// Encrypts a 3-element order [direction, price, volume] with a single scalar key.
async function encryptOrder(
    poseidon: PoseidonHasher, 
    plaintext: bigint[], 
    key: bigint, 
    nonce: bigint
): Promise<bigint[]> {
    const state = await keystreamState(poseidon, key, nonce);
    const ciphertext = plaintext.map((p, i) => (p + BigInt(state[i + 1])) % BN254_PRIME);
    return ciphertext;
}

// Decrypts a ciphertext produced by encryptOrder(), given the same key/nonce.
async function decryptOrder(
    poseidon: PoseidonHasher, 
    ciphertext: bigint[], 
    key: bigint, 
    nonce: bigint
): Promise<bigint[]> {
    const state = await keystreamState(poseidon, key, nonce);
    const plaintext = ciphertext.map((c, i) => (c - BigInt(state[i + 1]) + BN254_PRIME) % BN254_PRIME);
    return plaintext;
}

async function produceOrderCommitment(cipherOrder: bigint[]): Promise<`0x${string}`> {
    const [cipherDirection, cipherPrice, cipherAmount] = cipherOrder;

    // The order commitment is a hash of the order tuple
    // 1. ABI-encode the parameters (matching your Solidity data types)
    const encodedData = encodeAbiParameters(
        parseAbiParameters("uint256 direction, uint256 price, uint256 amount"),
        [cipherDirection, cipherPrice, cipherAmount]
    );
    // 2. Hash the encoded data to create the order commitment
    const commitment = keccak256(encodedData);

    if (VERBOSE) {
        console.log(`Cipher Order:`, [cipherDirection, cipherPrice, cipherAmount]);
        console.log(`Commitment:`, commitment);
        console.log("--------------------------------------------------------------------------------------------------------------------");
    }

    return commitment;
}

async function generateOrderRevealProofInputs(
    poseidon: PoseidonHasher,
    plaintext: bigint[],
    ciphertext: bigint[],
    key: bigint,
    nonce: bigint,

    userSecret: bigint,
    userId: bigint,

    balanceSecret: bigint,
    balanceCommitment: bigint,
    balances: bigint[],

    tradingDay: bigint
) {
    // 1. Calculate the nullifier: Poseidon(secret, tradingDay)
    // This ensures the proof is scoped to a specific day and cannot be replayed.
    const nullifierBytes = poseidon([userSecret, tradingDay]);
    // poseidon(...) returns a Uint8Array raw byte array, Convert Uint8Array to BigInt first using poseidon.F
    const nullifier = poseidon.F.toObject(nullifierBytes)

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
        cashBalance: balances[0],
        stockBalance: balances[1]
    };

    const calldata = await generateProofCalldata(
        circuitInputs,
        "./circuits/build/order_reveal_js/order_reveal.wasm", 
        "./circuits/keys/order_reveal_groth16.zkey"
    );
    // Parse strings into BigInts
    const argv = calldata.replace(/["[\]\s]/g, "").split(",").map((x) => BigInt(x));
    // Format into Viem-compatible tuple types
    const _pA: readonly [bigint, bigint] = [argv[0], argv[1]];
    const _pB: readonly [readonly [bigint, bigint], readonly [bigint, bigint]] = [
        [argv[2], argv[3]],
        [argv[4], argv[5]]
    ];
    const _pC: readonly [bigint, bigint] = [argv[6], argv[7]];

    if (VERBOSE) {
        console.log("Circuit Inputs:", circuitInputs);
        console.log("Calldata:", calldata);
        // console.log("argv:", argv);
        // console.log("_pA:", _pA);
        // console.log("_pB:", _pB);
        // console.log("_pC:", _pC);
        console.log("--------------------------------------------------------------------------------------------------------------------");
    }

    return { _pA, _pB, _pC };
}

// Verification function for order structure validation -- NOT IN USE
async function verifyOrder(
    client: bigint, 
    order: bigint[],
    balances: bigint[]
): Promise<boolean> {
    const [mock_balance, mock_amount] = [...balances];
    const [direction, price, amount] = order;

    if (VERBOSE) {
        console.log(`Verifying order for client with ID ${client}: direction=${direction}, price=${price}, amount=${amount}`);
    }

    if (price <= 0n || amount <= 0n) {
        console.error(`Invalid order: price=${price}, amount=${amount}`);
        return false;
    }

    if (direction === 0n) {
        // Buy order: check if the client has enough balance to cover the price
        if (mock_balance >= price * amount) {
            // Enough balance to cover the buy order
            if (VERBOSE) {
                console.log(`Sufficient balance for buy order: balance=${mock_balance}, required=${price * amount}`);
            }
            return true;
        } else {
            // Not enough balance to cover the buy order
            if (VERBOSE) {
                console.error(`Insufficient balance for buy order: balance=${mock_balance}, required=${price * amount}`);
            }
            return false;
        }
    } else if (direction === 1n) {
        // Sell order: check if the client has enough amount to cover the sell
        if (mock_amount >= amount) {
            // Enough amount to cover the sell order
            if (VERBOSE) {
                console.log(`Sufficient amount for sell order: amount=${mock_amount}, required=${amount}`);
            }
            return true;
        } else {
            // Not enough amount to cover the sell order
            if (VERBOSE) {
                console.error(`Insufficient amount for sell order: amount=${mock_amount}, required=${amount}`);
            }
            return false;
        }
    } else {
        if (VERBOSE) {
            console.log("Invalid direction: must be 0 (sell) or 1 (buy)");
        }
        return false;
    }
};

// Runs a periodic auction matching algorithm on the provided bids and asks, returning matched orders.
async function orderMatching(
    bids: { address: `0x${string}`, secret: bigint, price: bigint, volume: bigint }[],
    asks: { address: `0x${string}`, secret: bigint, price: bigint, volume: bigint }[]
) {
    // Bids: Highest price first. If prices are equal, highest volume first.
    const sortedBids = bids.map(b => ({ ...b, originalVolume: b.volume })).sort((a, b) => {
        if (b.price !== a.price) {
            return Number(b.price - a.price);
        }
        return Number(b.volume - a.volume);
    });

    // Asks: Lowest price first. If prices are equal, highest volume first.
    const sortedAsks = asks.map(a => ({ ...a, originalVolume: a.volume })).sort((a, b) => {
        if (a.price !== b.price) {
            return Number(a.price - b.price);
        }
        return Number(b.volume - a.volume);
    });

    let leastCompetitiveBuyPrice = BigInt(2**252 - 1);
    let leastCompetitiveBuyVolume = 0n;
    let leastCompetitiveSellPrice = 0n;
    let leastCompetitiveSellVolume = 0n;

    let bidIdx = 0;
    let askIdx = 0;
    const matches = [];

    // 2. Iterate while we have both bids and asks available
    while (bidIdx < sortedBids.length && askIdx < sortedAsks.length) {
        const bid = sortedBids[bidIdx];
        const ask = sortedAsks[askIdx];

        // 3. If the highest willing buyer won't pay the lowest willing seller's price, the auction clears
        if (bid.price < ask.price) {
            break; 
        }

        // 4. Match the maximum possible volume between the two orders
        const tradeVolume = bid.volume < ask.volume ? bid.volume : ask.volume;
        
        // 5. Calculate clearing price (midpoint of the crossing orders is standard for periodic batches)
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
            askVolume: ask.originalVolume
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

        // 6. Deduct the filled volume from both sides
        bid.volume -= tradeVolume;
        ask.volume -= tradeVolume;

        // 7. Move to the next order in the book if the current one is fully exhausted
        if (bid.volume === 0n) bidIdx++;
        if (ask.volume === 0n) askIdx++;
    }

    // 8. Collect any bids or asks that still have remaining volume
    const unmatchedBids = sortedBids.filter(b => b.volume > 0n);
    const unmatchedAsks = sortedAsks.filter(a => a.volume > 0n);

    // // 8. Collect completely untouched orders (volume equals originalVolume)
    // const unmatchedBids = sortedBids.filter(b => b.volume === b.originalVolume);
    // const unmatchedAsks = sortedAsks.filter(a => a.volume === a.originalVolume);

    // 9. Compute most competitive unmatched bid/ask (M_bid, M_ask).
    // unmatchedBids is already sorted highest-price-first, so [0] is the most competitive.
    // unmatchedAsks is already sorted lowest-price-first, so [0] is the most competitive.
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

async function generateOrderProofInputs(
    plaintextOrder: bigint[],
    cipherOrder: bigint[],
    key: bigint,
    nonce: bigint,
    mostCompetitiveBuyPrice: bigint,
    mostCompetitiveBuyVolume: bigint,
    mostCompetitiveSellPrice: bigint,
    mostCompetitiveSellVolume: bigint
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
        plaintext: plaintextOrder
    };

    const calldata = await generateProofCalldata(
        circuitInputs,
        "./circuits/build/order_proof_js/order_proof.wasm", 
        "./circuits/keys/order_proof_groth16.zkey"
    );
    // Parse strings into BigInts
    const argv = calldata.replace(/["[\]\s]/g, "").split(",").map((x) => BigInt(x));
    // Format into Viem-compatible tuple types
    const _pA: readonly [bigint, bigint] = [argv[0], argv[1]];
    const _pB: readonly [readonly [bigint, bigint], readonly [bigint, bigint]] = [
        [argv[2], argv[3]],
        [argv[4], argv[5]]
    ];
    const _pC: readonly [bigint, bigint] = [argv[6], argv[7]];

    if (VERBOSE) {
        console.log("Circuit Inputs:", circuitInputs);
        console.log("Calldata:", calldata);
        // console.log("argv:", argv);
        // console.log("_pA:", _pA);
        // console.log("_pB:", _pB);
        // console.log("_pC:", _pC);
        console.log("--------------------------------------------------------------------------------------------------------------------");
    }

    return { _pA, _pB, _pC };
}

async function generateBalanceUpdateProofInputs(
    volume: bigint,
    price: bigint,
    buyer_partialFill: bigint,
    seller_partialFill: bigint,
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
        buyer_partialFill: buyer_partialFill,
        seller_partialFill: seller_partialFill,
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
        [argv[4], argv[5]]
    ];
    const _pC: readonly [bigint, bigint] = [argv[6], argv[7]];

    const updatedBalanceCommitmentBuyer = argv[8];
    const updatedBalanceCommitmentSeller = argv[9];
    const buyerFullyFilled = argv[10];
    const sellerFullyFilled = argv[11];


    if (VERBOSE) {
        console.log("Circuit Inputs:", circuitInputs);
        console.log("Calldata:", calldata);
        console.log("Updated Buyer Balance Commitment:", updatedBalanceCommitmentBuyer.toString());
        console.log("Updated Seller Balance Commitment:", updatedBalanceCommitmentSeller.toString());
        console.log("--------------------------------------------------------------------------------------------------------------------");
    }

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

function assertEventEmitted(
    receipt: { logs: readonly unknown[] },
    abi: Abi,
    eventName: string,
) : Record<string, unknown> {
    const events = parseEventLogs({
        abi,
        logs: [...receipt.logs] as never[],
        eventName,
    });
    assert.ok(events.length > 0, `Expected ${eventName} event to be emitted`);
    return (events[0] as { args: Record<string, unknown> }).args;
}

async function fullRun({
    viem,
    stopAfter,
}: {
    viem: HardhatViemType;
    stopAfter?: number;
}) {

    const USER_COUNT = 5; // Number of users to simulate
    const poseidon = await buildPoseidon();

    let userGas = 0n;
    let operatorGas = 0n;

    // SEQUENCE: 0

    const { operator, 
        user1, 
        user2, 
        user3, 
        user4, 
        user5, 
        publicClient,
        eddsa,
        privateKey, 
        pubKey, 
        compressedKey,
        zkBlockAuction } = await deployFixture({ viem });

    // From user address to user index mapping, used for testing purposes
    const userAddressToIndex = {
        [user1.account.address.toLowerCase()]: 0,
        [user2.account.address.toLowerCase()]: 1,
        [user3.account.address.toLowerCase()]: 2,
        [user4.account.address.toLowerCase()]: 3,
        [user5.account.address.toLowerCase()]: 4,
    };
    
    const operatorZKBlockAuction = await viem.getContractAt(
        "zkBlockAuction", 
        zkBlockAuction.address, 
        { client: { wallet: operator } }
    );
    const auctionAbi = zkBlockAuction.abi;

    if (stopAfter === 0) {
        return {
            phase: await zkBlockAuction.read.phase(),
            tradingDay: await zkBlockAuction.read.tradingDay(),
        };
    }

    // SEQUENCE: 1
    // Generate user secrets, private and public keys for each user (user1 to user5)
    const userSecretsIds = [];
    const userIds = [];
    const userPrivateKeys = [];
    const userPublicKeys = [];
    for (let i = 0; i < USER_COUNT; i++) {
        // Generate key pair
        const { privateKey, compressedKey } = await generateRandomKeyPair(eddsa);
        userPrivateKeys.push(privateKey);
        userPublicKeys.push(compressedKey);

        // Generate secret and userId
        const { secretBigInt, userId } = await generateRandomUserSecretsAndIds(poseidon);
        userSecretsIds.push(secretBigInt);
        userIds.push(userId);      
    }

    // clients submit applications with their userIds
    const balances = [
        [1234n, 123n],
        [1234n, 123n],
        [1234n, 123n],
        [1234n, 123n],
        [1234n, 123n]
    ]; // Mock balances for testing purposes;
    const balanceSecrets = [];
    for (let i = 0; i < USER_COUNT; i++) {
        const userAccount = [user1, user2, user3, user4, user5][i];
        const { secretBigInt, balanceCommitment } = await generateRandomBalanceSecretAndBalanceCommitment(poseidon, balances[i]);
        balanceSecrets.push(secretBigInt);

        const tx_hash = await zkBlockAuction.write.submitApplication([userIds[i], balanceCommitment], {account: userAccount.account});
        const receipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash });
        userGas += receipt.gasUsed;
        const event = assertEventEmitted(receipt, auctionAbi, "NewApplication");
        assert.equal(String(event.applicant).toLowerCase(), userAccount.account.address.toLowerCase());
    }

    // Get next leaf index
    let nextLeafIndex = await operatorZKBlockAuction.read.nextLeafIndex();
    if (VERBOSE) {
        console.log("Next Leaf Index:", nextLeafIndex.toString());
    }

    // Operator registers the users
    for (let i = 0; i < USER_COUNT; i++) {
        const userAccount = [user1, user2, user3, user4, user5][i];
        const userId = userIds[i];
        const balanceSecret = balanceSecrets[i];
        const balanceCommitment = await operatorZKBlockAuction.read.balanceCommitments([userId]);
        validateBalanceCommitment(poseidon, balanceSecret, balanceCommitment, balances[i]);

        const tx_hash = await operatorZKBlockAuction.write.registerMember([userAccount.account.address]);
        const receipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash });
        operatorGas += receipt.gasUsed;
        const event = assertEventEmitted(receipt, auctionAbi, "MemberRegistered");
        assert.equal(String(event.applicant).toLowerCase(), userAccount.account.address.toLowerCase());
    }

    // Operator revokes the users
    for (let i = 0; i < USER_COUNT; i++) {
        const tx_hash = await operatorZKBlockAuction.write.revokeMember([nextLeafIndex + BigInt(i)]);
        const receipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash });
        operatorGas += receipt.gasUsed;
        const event = assertEventEmitted(receipt, auctionAbi, "MemberRevoked");
        assert.equal(event.leafIndex, nextLeafIndex + BigInt(i));
    }

    // clients submit applications again with their userIds
    for (let i = 0; i < USER_COUNT; i++) {
        const userAccount = [user1, user2, user3, user4, user5][i];
        const userId = userIds[i];
        const balanceSecret = balanceSecrets[i];
        const balanceCommitment = await operatorZKBlockAuction.read.balanceCommitments([userId]);
        validateBalanceCommitment(poseidon, balanceSecret, balanceCommitment, balances[i]);

        const tx_hash = await zkBlockAuction.write.submitApplication([userId, balanceCommitment], {account: userAccount.account});
        const receipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash });
        userGas += receipt.gasUsed;
        const event = assertEventEmitted(receipt, auctionAbi, "NewApplication");
        assert.equal(String(event.applicant).toLowerCase(), userAccount.account.address.toLowerCase());
    }

    // Get next leaf index
    nextLeafIndex = await operatorZKBlockAuction.read.nextLeafIndex();
    if (VERBOSE) {
        console.log("Next Leaf Index:", nextLeafIndex.toString());
        console.log("--------------------------------------------------------------------------------------------------------------------");
    }

    // Operator registers the users again
    for (let i = 0; i < USER_COUNT; i++) {
        const userAccount = [user1, user2, user3, user4, user5][i];
        const tx_hash = await operatorZKBlockAuction.write.registerMember([userAccount.account.address]);
        const receipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash });
        operatorGas += receipt.gasUsed;
        const event = assertEventEmitted(receipt, auctionAbi, "MemberRegistered");
        assert.equal(String(event.applicant).toLowerCase(), userAccount.account.address.toLowerCase());
    }

    assert.equal(await zkBlockAuction.read.numberOfLeaves(), BigInt(USER_COUNT * 2));

    if (stopAfter === 1) {
        return {
            phase: await zkBlockAuction.read.phase(),
            numberOfLeaves: await zkBlockAuction.read.numberOfLeaves(),
            nextLeafIndex: await zkBlockAuction.read.nextLeafIndex(),
        };
    }

    // SEQUENCE: 2
    // Move to the trading phase - time: 1, stake: 1 Eth
    const tx_hash1 = await zkBlockAuction.write.tradingPhase([1n], {account: operator.account});
    const tradingReceipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash1 });
    operatorGas += tradingReceipt.gasUsed;
    const tradingEvent = assertEventEmitted(tradingReceipt, auctionAbi, "PhaseChanged");
    assert.equal(tradingEvent.previousPhase, 0);
    assert.equal(tradingEvent.newPhase, 1);
    assert.equal(tradingEvent.tradingDay, 1n);
    assert.equal(await zkBlockAuction.read.phase(), 1);
    assert.equal(await zkBlockAuction.read.stake(), parseEther("1"));
    
    // Users prove membership (normally using different addresses, but for testing we use the same addresses)
    for (let i = 0; i < USER_COUNT; i++) {
        const userAccount = [user1, user2, user3, user4, user5][i];
        const tradingDay = await zkBlockAuction.read.tradingDay();
        const merkleRoot = await zkBlockAuction.read.treeRoot();

        // Read the proof from the contract
        const [
            rawPathElements, 
            rawPathIndices
        ] = await zkBlockAuction.read.getMerkleProof([nextLeafIndex + BigInt(i)]);

        // Convert readonly arrays to standard mutable arrays
        const pathElements: bigint[] = [...rawPathElements];
        const pathIndices: number[] = [...rawPathIndices];
        
        const {
            _pA, 
            _pB, 
            _pC, 
            merkleRootSignal, 
            nullifierSignal
        } = await generateKYCInputs(
            poseidon, 
            userSecretsIds[i], 
            tradingDay, 
            BigInt(userAccount.account.address),
            merkleRoot, 
            pathElements, 
            pathIndices
        );

        const userPublicKeyHex = toHex(userPublicKeys[i], { size: 32 });
        const tx_hash = await zkBlockAuction.write.proveKYC( [
                _pA, 
                _pB, 
                _pC, 
                userPublicKeyHex, 
                merkleRootSignal, 
                nullifierSignal
            ], { 
                account: userAccount.account 
            });
        const receipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash });
        userGas += receipt.gasUsed;
        assert.equal((await zkBlockAuction.read.clientNumber()), BigInt(i + 1));
    }

    // Users perform ECDH key exchange to derive shared secrets for order encryption
    // Get the operator's public key
    const operatorPublicKey = await zkBlockAuction.read.opPublicKey();
    const operatorPublicKeyBytes = hexToBytes(operatorPublicKey);

    if (VERBOSE) {
        console.log("Operator Public Key (hex):", operatorPublicKey);
        console.log("Operator Public Key (compressed):", operatorPublicKeyBytes);
        console.log("--------------------------------------------------------------------------------------------------------------------");
    }

    const sharedSecrets = [];
    for (let i = 0; i < USER_COUNT; i++) {
        const sharedSecret = await ECDHKeyExchange(eddsa, userPrivateKeys[i], operatorPublicKeyBytes);
        sharedSecrets.push(sharedSecret);

        if (VERBOSE) {
            console.log(`User ${i + 1} Shared Secret:`, toHex(sharedSecret));
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }
    }

    // Users encrypt their orders using the shared secrets and submit order commitments to the contract
    const userNonce = [1n, 1n, 1n, 1n, 1n]; // Initialize nonce for each user
    let userPlainOrders = [];
    let userCipherOrders = [];
    let userCommitments = [];
    for (let i = 0; i < USER_COUNT; i++) {
        const userAccount = [user1, user2, user3, user4, user5][i];

        // 1. SUBMIT ORDER COMMITMENT:
        // A plaintext order is represented as a tuple of bigints (direction, price, amount)
        const initialPlainOrder = [i % 2 === 0 ? 0n : 1n, 300n - BigInt(i), 30n + BigInt(i)];
        // Encrypt the order using the shared secret
        const initialCipherOrder = await encryptOrder(poseidon, initialPlainOrder, sharedSecrets[i], userNonce[i]); 
        const commitment = await produceOrderCommitment(initialCipherOrder);

        // Submit the order commitment to the contract with a value of 1 ether
        const tx_hash1 = await zkBlockAuction.write.commitOrder([commitment], {account: userAccount.account, value: parseEther("1")});
        await publicClient.waitForTransactionReceipt({ hash: tx_hash1 });
        assert.equal((await zkBlockAuction.read.getClientOrderDetails([1n, userAccount.account.address])).commitment, commitment);

        if (VERBOSE) {
            console.log(`User ${i + 1} submitted order commitment:`, commitment, `with nonce:`, userNonce[i].toString());
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }

        // 2. CHANGE ORDER COMMITMENT:
        // Increment the nonce for the user to ensure a new commitment
        userNonce[i] += 1n;
        const changedPlainOrder = [i % 2 === 0 ? 1n : 0n, 200n - BigInt(i), 20n + BigInt(i)];
        const changedCipherOrder = await encryptOrder(poseidon, changedPlainOrder, sharedSecrets[i], userNonce[i]); 
        const changedCommitment = await produceOrderCommitment(changedCipherOrder);

        // Submit the new order commitment to the contract with a value of 1 ether
        const tx_hash2 = await zkBlockAuction.write.changeOrder([changedCommitment], {account: userAccount.account});
        await publicClient.waitForTransactionReceipt({ hash: tx_hash2 });
        assert.equal((await zkBlockAuction.read.getClientOrderDetails([1n, userAccount.account.address])).commitment, changedCommitment);

        if (VERBOSE) {
            console.log(`User ${i + 1} changed their order commitment:`, changedCommitment, `with nonce:`, userNonce[i].toString());
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }

        // 3. CANCEL ORDER COMMITMENT:
        const tx_hash3 = await zkBlockAuction.write.cancelOrder({account: userAccount.account});
        await publicClient.waitForTransactionReceipt({ hash: tx_hash3 });
        assert.equal((await zkBlockAuction.read.getClientOrderDetails([1n, userAccount.account.address])).commitment, zeroHash);

        if (VERBOSE) {
            console.log(`User ${i + 1} cancelled their order commitment with nonce:`, userNonce[i].toString());
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }

        // 4. SUBMIT NEW ORDER COMMITMENT:
        userNonce[i] += 1n;
        const plainOrders = [
            // [direction, price, amount]
            [0n, 100n, 10n], // buy,  10@100 => executed partially in one trade
            [0n, 105n, 10n], // buy,  10@105 => executed fully in one trade
            [1n, 100n, 15n], // sell, 15@100 => executed fully in two trades
            [1n, 200n, 20n], // sell, 20@200 => not executed at all
            [0n, 10n, 50n]   // buy,  50@10  => not executed at all
        ];
        const newPlainOrder = plainOrders[i];
        const newCipherOrder = await encryptOrder(poseidon, newPlainOrder, sharedSecrets[i], userNonce[i]);
        const newCommitment = await produceOrderCommitment(newCipherOrder);
        userPlainOrders[i] = newPlainOrder;
        userCipherOrders[i] = newCipherOrder;
        userCommitments[i] = newCommitment;
        const tx_hash4 = await zkBlockAuction.write.commitOrder([newCommitment], {account: userAccount.account, value: parseEther("1")});
        const receipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash4 });
        userGas += receipt.gasUsed;
        assert.equal((await zkBlockAuction.read.getClientOrderDetails([1n, userAccount.account.address])).commitment, newCommitment);

        if (VERBOSE) {
            console.log(`User ${i + 1} plaintext order:`, newPlainOrder);
            console.log(`User ${i + 1} shared secret:`, toHex(sharedSecrets[i]));
            console.log(`User ${i + 1} nonce:`, userNonce[i].toString());
            console.log(`User ${i + 1} cipher order:`, newCipherOrder);
            console.log(`User ${i + 1} submitted order commitment:`, newCommitment);
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }
    }

    if (stopAfter === 2) {
        return {
            phase: await zkBlockAuction.read.phase(),
            clientNumber: await zkBlockAuction.read.clientNumber()
        };
    }

    // SEQUENCE: 3
    // Move to the reveal phase
    const tx_hash2 = await operatorZKBlockAuction.write.revealPhase([1n]);
    const revealPhaseReceipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash2 });
    const revealPhaseEvent = assertEventEmitted(revealPhaseReceipt, auctionAbi, "PhaseChanged");
    operatorGas += revealPhaseReceipt.gasUsed;

    assert.equal(revealPhaseEvent.previousPhase, 1);
    assert.equal(revealPhaseEvent.newPhase, 2);
    assert.equal(await zkBlockAuction.read.phase(), 2);

    // Users reveal their orders
    for (let i = 0; i < USER_COUNT; i++) {
        const userAccount = [user1, user2, user3, user4, user5][i];
        const plainOrder = userPlainOrders[i];
        const [cipherDirection, cipherPrice, cipherAmount] = userCipherOrders[i];
        const key = sharedSecrets[i];
        const nonce = userNonce[i];
        const userSecret = userSecretsIds[i];
        const userId = userIds[i];
        const balanceSecret = balanceSecrets[i];
        const balanceCommitment = await operatorZKBlockAuction.read.balanceCommitments([userId]);
        const balance = balances;
        const tradingDay = await zkBlockAuction.read.tradingDay();
        
        const { _pA, _pB, _pC } = await generateOrderRevealProofInputs(
            poseidon, 
            plainOrder, 
            [cipherDirection, cipherPrice, cipherAmount], 
            key,
            nonce,
            userSecret,
            userId,
            balanceSecret,
            balanceCommitment,
            balance[i],
            tradingDay
        );

        const tx_hash = await zkBlockAuction.write.revealOrder([
            _pA,
            _pB,
            _pC,
            [cipherDirection, cipherPrice, cipherAmount],
            userId,
        ], {
            account: userAccount.account
        });
        const receipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash });
        userGas += receipt.gasUsed;
        assert.equal(receipt.status, "success");
        assert.deepEqual(
            (await zkBlockAuction.read.getClientOrderDetails([1n, userAccount.account.address])).ciphertext,
            userCipherOrders[i],
        );

        if (VERBOSE) {
            console.log(`User ${i + 1} revealed their cipherOrder:`, userCipherOrders[i]);
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }
    }

    assert.equal(await zkBlockAuction.read.phase(), 2);
    assert.equal(await zkBlockAuction.read.orderNum(), 5n);

    if (stopAfter === 3) {
        return {
            phase: await zkBlockAuction.read.phase(),
            orderNum: await zkBlockAuction.read.orderNum(),
        };
    }

    // SEQUENCE: 4
    // Move to the calculation phase
    const tx_hash3 = await operatorZKBlockAuction.write.calcPhase();
    const calcReceipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash3 });
    const calcEvent = assertEventEmitted(calcReceipt, auctionAbi, "PhaseChanged");
    operatorGas += calcReceipt.gasUsed;
    assert.equal(calcEvent.previousPhase, 2);
    assert.equal(calcEvent.newPhase, 3);
    assert.equal(await zkBlockAuction.read.phase(), 3);

    // Get number of registered users and the current trading day from the contract
    const clientNumber = await operatorZKBlockAuction.read.clientNumber();
    const tradingDay = await operatorZKBlockAuction.read.tradingDay();
    if (VERBOSE) {
        console.log("Trading Day:", tradingDay.toString());
        console.log("Number of registered clients:", clientNumber.toString());
        console.log("---------------------------------------------------------------------------------------------------------------------");
    }

    let registeredClients = [];
    // Bids and asks contain: { address: clientAddress, secret: sharedSecret, price: price, volume: volume }
    let bids = []; 
    let asks = [];
    for (let i = 0; i < clientNumber; i++) {
        // Read each registered client address from the contract
        const clientAddress = await operatorZKBlockAuction.read.registeredClients([BigInt(i)]);
        registeredClients.push(clientAddress);
        // Get the Order Details dictionary for each registered client
        const clientOrderDetails = await operatorZKBlockAuction.read.getClientOrderDetails([tradingDay, clientAddress]);
        if (VERBOSE) {
            console.log(`Client ${i} Order Details:`, clientOrderDetails);
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }

        // For order details with non-zero commitments
        if (clientOrderDetails.commitment !== zeroHash) {
            const ciphertext = [...clientOrderDetails.ciphertext];
            const userPublicKey = clientOrderDetails.publicKey;

            // Derive the shared secret using ECDH key exchange
            const sharedSecret = await ECDHKeyExchange(eddsa, privateKey, hexToBytes(userPublicKey));
            
            // Decrypt the order using the derived shared secret and the nonce from the order details
            const decryptedOrder = await decryptOrder(poseidon, ciphertext, sharedSecret, clientOrderDetails.nonce);
            if (VERBOSE) {
                // console.log(`Client ${i+1n} Address:`, clientAddress);
                console.log(`User ${i} shared secret:`, toHex(sharedSecrets[i]));
                console.log(`Client ${i} Shared Secret:`, toHex(sharedSecret));
                console.log(`Client ${i} Decrypted Order:`, decryptedOrder);
                console.log("---------------------------------------------------------------------------------------------------------------------");
            }

            // Store address and decrypted order
            if (decryptedOrder[0] === 0n) {
                bids.push({ 
                    address: clientAddress, 
                    secret: sharedSecret, 
                    price: decryptedOrder[1], 
                    volume: decryptedOrder[2] 
                });
            } else {
                asks.push({ 
                    address: clientAddress, 
                    secret: sharedSecret, 
                    price: decryptedOrder[1], 
                    volume: decryptedOrder[2] 
                });
            }
            
            if (VERBOSE) {
                console.log(`Client ${i} Address:`, clientAddress);
                console.log(`Client ${i} Decrypted Order:`, decryptedOrder);
                console.log("Valid order accepted.");
                console.log("--------------------------------------------------------------------------------------------------------------------");
            }
        }
    }

    // Run the order matching algorithm
    const { 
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
    } = await orderMatching(bids, asks);

    if (VERBOSE) {
        console.log("Matched Orders:", matches);
        console.log("Unmatched Bids:", unmatchedBids);
        console.log("Unmatched Asks:", unmatchedAsks);
        console.log("Least Competitive Buy Price:", leastCompetitiveBuyPrice.toString());
        console.log("Least Competitive Buy Volume:", leastCompetitiveBuyVolume.toString());
        console.log("Least Competitive Sell Price:", leastCompetitiveSellPrice.toString());
        console.log("Least Competitive Sell Volume:", leastCompetitiveSellVolume.toString());
        console.log("--------------------------------------------------------------------------------------------------------------------");
    }

    // Operator submits the least competitive prices and volumes to the contract
    const tx_hash_least_competitive = await operatorZKBlockAuction.write.revealLeastCompetitiveValues([
        leastCompetitiveBuyPrice,
        leastCompetitiveBuyVolume,
        leastCompetitiveSellPrice,
        leastCompetitiveSellVolume,
        mostCompetitiveBuyPrice,
        mostCompetitiveBuyVolume,
        mostCompetitiveSellPrice,
        mostCompetitiveSellVolume,
    ]);
    const leastCompetitiveReceipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash_least_competitive });
    operatorGas += leastCompetitiveReceipt.gasUsed;
    const leastCompetitiveEvent = assertEventEmitted(leastCompetitiveReceipt, auctionAbi, "LeastCompetitiveRevealed");
    assert.equal(leastCompetitiveEvent.tradingDay, 1n);
    assert.equal(leastCompetitiveEvent.buyPrice, leastCompetitiveBuyPrice);
    assert.equal(leastCompetitiveEvent.buyAmount, leastCompetitiveBuyVolume);
    assert.equal(leastCompetitiveEvent.sellPrice, leastCompetitiveSellPrice);
    assert.equal(leastCompetitiveEvent.sellAmount, leastCompetitiveSellVolume);
    assert.equal(leastCompetitiveEvent.mostCompetitiveBuyPrice, mostCompetitiveBuyPrice);
    assert.equal(leastCompetitiveEvent.mostCompetitiveBuyAmount, mostCompetitiveBuyVolume);
    assert.equal(leastCompetitiveEvent.mostCompetitiveSellPrice, mostCompetitiveSellPrice);
    assert.equal(leastCompetitiveEvent.mostCompetitiveSellAmount, mostCompetitiveSellVolume);

    // Track the most recent proven balance commitment for each user (keyed by userId string)
    const finalBalanceCommitments: Record<string, bigint> = {};

    // Operator submits the matched orders to the contract
    for (const match of matches) {
        const buyerIndex = userAddressToIndex[match.buyer.toLowerCase()];
        const sellerIndex = userAddressToIndex[match.seller.toLowerCase()];

        const {
            _pA,
            _pB,
            _pC,
            updatedBalanceCommitmentBuyer,
            updatedBalanceCommitmentSeller,
            buyerFullyFilled,
            sellerFullyFilled
        } = await generateBalanceUpdateProofInputs (
            match.volume,
            match.price,
            (await operatorZKBlockAuction.read.getClientOrderDetails([tradingDay, match.buyer])).partialFill,
            (await operatorZKBlockAuction.read.getClientOrderDetails([tradingDay, match.seller])).partialFill,
            [...(await operatorZKBlockAuction.read.getClientOrderDetails([tradingDay, match.buyer])).ciphertext],
            [...(await operatorZKBlockAuction.read.getClientOrderDetails([tradingDay, match.seller])).ciphertext],
            (await operatorZKBlockAuction.read.getClientOrderDetails([tradingDay, match.buyer])).nonce,
            (await operatorZKBlockAuction.read.getClientOrderDetails([tradingDay, match.seller])).nonce,
            await operatorZKBlockAuction.read.balanceCommitments([userIds[registeredClients.indexOf(match.buyer)]]),
            await operatorZKBlockAuction.read.balanceCommitments([userIds[registeredClients.indexOf(match.seller)]]),
            await operatorZKBlockAuction.read.leastCompetitiveBuyPrice(),
            await operatorZKBlockAuction.read.leastCompetitiveBuyAmount(),
            await operatorZKBlockAuction.read.leastCompetitiveSellPrice(),
            await operatorZKBlockAuction.read.leastCompetitiveSellAmount(),
            match.buyerKey,
            match.sellerKey,
            [0n, match.bidPrice, match.bidVolume],
            [1n, match.askPrice, match.askVolume],
            balanceSecrets[registeredClients.indexOf(match.buyer)],
            balanceSecrets[registeredClients.indexOf(match.seller)],
            balances[buyerIndex][0],
            balances[sellerIndex][0],
            balances[buyerIndex][1],
            balances[sellerIndex][1]
        );
            
        const tx_hash = await operatorZKBlockAuction.write.revealMatch([
            updatedBalanceCommitmentBuyer,
            updatedBalanceCommitmentSeller,
            buyerFullyFilled,
            sellerFullyFilled,
            match.volume,
            match.price,
            match.buyer,
            match.seller,
            _pA,
            _pB,
            _pC
        ]);
        const receipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash });
        operatorGas += receipt.gasUsed;

        // Update the balances array to reflect the new balances after the match
        balances[sellerIndex][0] += match.volume * match.price;
        balances[buyerIndex][0] -= match.volume * match.price;
        balances[buyerIndex][1] += match.volume;
        balances[sellerIndex][1] -= match.volume;

        // Track the latest balance commitment for each user as matches are processed
        finalBalanceCommitments[userIds[buyerIndex].toString()] = updatedBalanceCommitmentBuyer;
        finalBalanceCommitments[userIds[sellerIndex].toString()] = updatedBalanceCommitmentSeller;

        // Verify that the on-chain commitment now reflects the proof's updated commitment
        assert.equal(
            await operatorZKBlockAuction.read.balanceCommitments([userIds[buyerIndex]]),
            updatedBalanceCommitmentBuyer,
        );
        assert.equal(
            await operatorZKBlockAuction.read.balanceCommitments([userIds[sellerIndex]]),
            updatedBalanceCommitmentSeller,
        );

        // Verify that the updated commitment is consistent with the locally tracked balances
        assert.ok(
            await validateBalanceCommitment(
                poseidon,
                balanceSecrets[buyerIndex],
                updatedBalanceCommitmentBuyer,
                balances[buyerIndex],
            ),
            `Updated buyer balance commitment mismatch for ${match.buyer}`,
        );
        assert.ok(
            await validateBalanceCommitment(
                poseidon,
                balanceSecrets[sellerIndex],
                updatedBalanceCommitmentSeller,
                balances[sellerIndex],
            ),
            `Updated seller balance commitment mismatch for ${match.seller}`,
        );

        const event = assertEventEmitted(receipt, auctionAbi, "MatchRevealed");
        assert.equal(String(event.buyer).toLowerCase(), match.buyer.toLowerCase());
        assert.equal(String(event.seller).toLowerCase(), match.seller.toLowerCase());
        assert.equal(event.amount, match.volume);
        assert.equal(event.price, match.price);
        
        if (VERBOSE) {
            console.log(`Match revealed: Buyer=${match.buyer}, Seller=${match.seller}, Price=${match.price}, Volume=${match.volume}`);
        }
    }

    assert.ok(matches.length > 0, "Expected at least one matched order");

    if (stopAfter === 4) {
        return {
            phase: await zkBlockAuction.read.phase(),
            matchCount: matches.length,
            proofNum: await zkBlockAuction.read.proofNum(),
            finalBalanceCommitments,
            balances,
        };
    }
    
    // SEQUENCE: 5
    // Move to the results phase
    const tx_hash4 = await operatorZKBlockAuction.write.resPhase([1n]);
    const resultsReceipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash4 });
    const resultsEvent = assertEventEmitted(resultsReceipt, auctionAbi, "PhaseChanged");
    operatorGas += resultsReceipt.gasUsed;
    assert.equal(resultsEvent.previousPhase, 3);
    assert.equal(resultsEvent.newPhase, 4);
    assert.equal(await zkBlockAuction.read.phase(), 4);
    
    if (VERBOSE) {
        console.log("Least Competitive Buy Price:", leastCompetitiveBuyPrice.toString());
        console.log("Least Competitive Buy Amount:", leastCompetitiveBuyVolume.toString());
        console.log("Least Competitive Sell Price:", leastCompetitiveSellPrice.toString());
        console.log("Least Competitive Sell Amount:", leastCompetitiveSellVolume.toString());
        console.log("--------------------------------------------------------------------------------------------------------------------");
    }

    // For all unmatched bids, the operator proves non-competitiveness
    for (const unmatchedBid of unmatchedBids) {
        // Get the order details for the unmatched bid
        const orderDetails = (await operatorZKBlockAuction.read.getClientOrderDetails([tradingDay, unmatchedBid.address]));
        const cipherOrder = [...orderDetails.ciphertext];
        const nonce = orderDetails.nonce;

        // Create a proof that the unmatched order is non-competitive
        const {
            _pA, 
            _pB, 
            _pC 
        } = await generateOrderProofInputs(
            [0n, unmatchedBid.price, unmatchedBid.originalVolume], // plaintext order
            [...cipherOrder],
            unmatchedBid.secret,
            nonce,
            mostCompetitiveBuyPrice, 
            mostCompetitiveBuyVolume, 
            mostCompetitiveSellPrice, 
            mostCompetitiveSellVolume
        );

        // Prove on chain that the unmatched order is non-competitive
        const tx_hash = await operatorZKBlockAuction.write.proveOrder([
            unmatchedBid.address, 
            _pA, 
            _pB, 
            _pC
        ]);
        const receipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash });
        operatorGas += receipt.gasUsed;
        const event = assertEventEmitted(receipt, auctionAbi, "OrderProven");
        assert.equal(String(event.client).toLowerCase(), unmatchedBid.address.toLowerCase());

        if (VERBOSE) {
            console.log(`Unmatched Order Proved Non-Competitive: Address=${unmatchedBid.address}`);
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }
    }

    // For all unmatched asks, the operator proves non-competitiveness
    for (const unmatchedAsk of unmatchedAsks) {
        // Get the order details for the unmatched ask
        const orderDetails = (await operatorZKBlockAuction.read.getClientOrderDetails([tradingDay, unmatchedAsk.address]));
        const cipherOrder = [...orderDetails.ciphertext];
        const nonce = orderDetails.nonce;

        // Create a proof that the unmatched order is non-competitive
        const {
            _pA, 
            _pB, 
            _pC 
        } = await generateOrderProofInputs(
            [1n, unmatchedAsk.price, unmatchedAsk.originalVolume], 
            cipherOrder,
            unmatchedAsk.secret,
            nonce,
            mostCompetitiveBuyPrice, 
            mostCompetitiveBuyVolume, 
            mostCompetitiveSellPrice, 
            mostCompetitiveSellVolume
        );

        // Prove on chain that the unmatched order is non-competitive
        const tx_hash = await operatorZKBlockAuction.write.proveOrder([
            unmatchedAsk.address, 
            _pA, 
            _pB, 
            _pC
        ]);
        const receipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash });
        operatorGas += receipt.gasUsed;
        const event = assertEventEmitted(receipt, auctionAbi, "OrderProven");
        assert.equal(String(event.client).toLowerCase(), unmatchedAsk.address.toLowerCase());

        if (VERBOSE) {
            console.log(`Unmatched Order Proved Non-Competitive: Address=${unmatchedAsk.address}`);
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }
    }

    assert.equal(await zkBlockAuction.read.phase(), 4);

    if (stopAfter === 5) {
        return {
            phase: await zkBlockAuction.read.phase(),
            proofNum: await zkBlockAuction.read.proofNum(),
            leastCompetitiveBuyPrice,
            leastCompetitiveSellPrice,
        };
    }

    const tx_hash5 = await operatorZKBlockAuction.write.proveExecution();
    const executionReceipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash5 });
    operatorGas += executionReceipt.gasUsed;
    const executionEvent = assertEventEmitted(executionReceipt, auctionAbi, "ExecutionProven");
    assert.equal(executionEvent.tradingDay, 1n);

    // SEQUENCE: 6
    // Move to the registration phase for the next trading day
    const tx_hash10 = await operatorZKBlockAuction.write.regPhase();
    const registrationReceipt = await publicClient.waitForTransactionReceipt({ hash: tx_hash10 });
    operatorGas += registrationReceipt.gasUsed;
    const registrationEvent = assertEventEmitted(registrationReceipt, auctionAbi, "PhaseChanged");
    assert.equal(registrationEvent.previousPhase, 4);
    assert.equal(registrationEvent.newPhase, 0);
    assert.equal(await zkBlockAuction.read.phase(), 0);
    assert.equal(await zkBlockAuction.read.tradingDay(), 2n);

    if (GAS_VERBOSE) {
        console.log("Total Gas Used by Users:", userGas.toString());
        console.log("Total Gas Per User:", (userGas / BigInt(USER_COUNT)).toString());
        console.log("Total Gas Used by Operator:", operatorGas.toString());
        console.log("Total Gas for Operator Per User:", (operatorGas / BigInt(USER_COUNT)).toString());
    }

    return {
        phase: await zkBlockAuction.read.phase(),
        tradingDay: await zkBlockAuction.read.tradingDay(),
        proofNum: await zkBlockAuction.read.proofNum(),
    };
}

describe("zkBlockAuction Test Suite", async function () {
    let viem: any;
    let loadFixture: any;
    let context: NetworkConnection;

    // Initialize the network context before running tests
    before(async () => {
        context = await network.create();
        viem = context.viem;
        loadFixture = context.networkHelpers.loadFixture;
    });

    after(async () => {
        await context.close();
    });

    it("should deploy and initialise the contract correctly", async function () {
        const { zkBlockAuction, operator, compressedKey } = await loadFixture(deployFixture);
        const MAX_UINT_252 = 2n ** 252n - 1n;

        if (VERBOSE) {
            console.log("zkBlockAuction Address:", zkBlockAuction.address);
            console.log("Operator Address:", await zkBlockAuction.read.operator());
            console.log("Operator Public Key:", await zkBlockAuction.read.opPublicKey());
            console.log("Tree Depth:", await zkBlockAuction.read.treeDepth());
            console.log("Tree Root:", await zkBlockAuction.read.treeRoot());
            console.log("Number of Leaves:", await zkBlockAuction.read.numberOfLeaves());
            console.log("Phase:", await zkBlockAuction.read.phase());
            console.log("Stake:", await zkBlockAuction.read.stake());
            console.log("Expiration:", await zkBlockAuction.read.expiration());
            console.log("Trading Day:", await zkBlockAuction.read.tradingDay());
            console.log("Least Competitive Sell Price:", await zkBlockAuction.read.leastCompetitiveSellPrice());
            console.log("Least Competitive Sell Amount:", await zkBlockAuction.read.leastCompetitiveSellAmount());
            console.log("Least Competitive Buy Price:", await zkBlockAuction.read.leastCompetitiveBuyPrice());
            console.log("Least Competitive Buy Amount:", await zkBlockAuction.read.leastCompetitiveBuyAmount());
            console.log("Client Number:", await zkBlockAuction.read.clientNumber());
            console.log("Order Number:", await zkBlockAuction.read.orderNum());
            console.log("Proof Number:", await zkBlockAuction.read.proofNum());
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }
        // Verify the contract's initial state
        try {
            assert.ok(zkBlockAuction.address, "Contract address should be defined");
            assert(getAddress(await zkBlockAuction.read.operator()) === getAddress(operator.account.address), "Operator address mismatch");
            assert(await zkBlockAuction.read.opPublicKey() === toHex(compressedKey, { size: 32 }), "Public key mismatch");
            assert(await zkBlockAuction.read.treeDepth() === 20, "Tree depth mismatch");
            assert(await zkBlockAuction.read.treeRoot() === 0n, "Tree root should be zero initially");
            assert(await zkBlockAuction.read.numberOfLeaves() === 0n, "Number of leaves should be zero initially");
            assert(await zkBlockAuction.read.phase() === 0, "Phase should be zero initially");
            assert(await zkBlockAuction.read.stake() === parseEther("1"), "Stake is set correctly to 1 ether");
            assert(await zkBlockAuction.read.expiration() === 0n, "Expiration should be zero initially");
            assert(await zkBlockAuction.read.tradingDay() === 1n, "Trading day should be one initially");
            assert(await zkBlockAuction.read.leastCompetitiveSellPrice() === 0n, "Least competitive sell price should be zero initially");
            assert(await zkBlockAuction.read.leastCompetitiveSellAmount() === 0n, "Least competitive sell amount should be zero initially");
            assert(await zkBlockAuction.read.leastCompetitiveBuyPrice() === MAX_UINT_252, "Least competitive buy price should be max initially");
            assert(await zkBlockAuction.read.leastCompetitiveBuyAmount() === 0n, "Least competitive buy amount should be zero initially");
            assert(await zkBlockAuction.read.clientNumber() === 0n, "Client number should be zero initially");
            assert(await zkBlockAuction.read.orderNum() === 0n, "Order number should be zero initially");
            assert(await zkBlockAuction.read.proofNum() === 0n, "Proof number should be zero initially");
        } catch (error) {
            console.error("Assertion error during contract initialization:", error);
            throw error; // Re-throw to ensure the test fails
        }
    });

    it("should deploy the auction contracts", async function () {
        const result = await fullRun({ viem, stopAfter: 0 });
        assert.equal(result.phase, 0);
        assert.equal(result.tradingDay, 1n);
        if (VERBOSE) {
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }
    });

    it("should register and revoke members", async function () {
        const result = await fullRun({ viem, stopAfter: 1 });
        assert.equal(result.phase, 0);
        assert.equal(result.numberOfLeaves, 10n);
        assert.equal(result.nextLeafIndex, 1048585n);
        if (VERBOSE) {
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }
    });

    it("should complete KYC and order commitment", async function () {
        const result = await fullRun({ viem, stopAfter: 2 });
        assert.equal(result.phase, 1);
        assert.equal(result.clientNumber, 5n);
        if (VERBOSE) {
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }
    });

    it("should reveal committed orders", async function () {
        const result = await fullRun({ viem, stopAfter: 3 });
        assert.equal(result.phase, 2);
        assert.equal(result.orderNum, 5n);
        if (VERBOSE) {
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }
    });

    it("should calculate and reveal order matches", async function () {
        const result = await fullRun({ viem, stopAfter: 4 });
        assert.equal(result.phase, 3);
        assert.ok(result.matchCount !== undefined && result.matchCount > 0);
        assert.ok(result.finalBalanceCommitments !== undefined);
        assert.ok(result.balances !== undefined);
        assert.ok(
            Object.keys(result.finalBalanceCommitments).length > 0,
            "Expected at least one updated balance commitment",
        );
        for (const commitment of Object.values(result.finalBalanceCommitments)) {
            assert.ok(commitment !== 0n, "Updated balance commitment should not be zero");
        }
        if (VERBOSE) {
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }
    });

    it("should publish auction results", async function () {
        const result = await fullRun({ viem, stopAfter: 5 });
        assert.equal(result.phase, 4);
        assert.equal(result.proofNum, 5n);
        if (VERBOSE) {
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }
    });

    it("should prove execution and allow deposits to be claimed", async function () {
        const result = await fullRun({ viem });
        assert.equal(result.phase, 0);
        assert.equal(result.tradingDay, 2n);
        if (VERBOSE) {
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
            console.log("--------------------------------------------------------------------------------------------------------------------");
        }
    });
});