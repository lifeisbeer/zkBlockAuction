// Standalone client/user script for the zkBlockAuction protocol.
//
// Run with (against a running `npx hardhat node`, and after
// scripts/operator.ts has deployed the contract):
//   USER_INDEX=0 npx hardhat run scripts/client.ts --network localhost
//
// USER_INDEX selects which of Hardhat's default wallet-client accounts
// (index 1..N, since index 0 is reserved for the operator) this process
// acts as. Run multiple copies of this script concurrently, each with a
// different USER_INDEX, to simulate several clients.
//
// The script walks through one full client lifecycle: derive an ECDH shared
// secret with the operator, submit an application (with a balance
// commitment derived from that shared secret so the operator can
// independently recompute it), wait to be registered, prove KYC once
// trading opens, commit an order, and reveal it (with an order_reveal proof)
// once the reveal phase starts. Every phase
// transition is detected by waiting on the `PhaseChanged` event (or other 
// contract events) instead of assuming fixed timing, so this script works
// correctly regardless of how many other clients are running or how long the
// operator's proof generation takes.

import { network } from "hardhat";
import {
    parseEther, toHex, hexToBytes,
} from "viem";
import { buildEddsa, buildPoseidon } from "circomlibjs";
import {
    generateRandomKeyPair,
    generateRandomUserSecretsAndIds,
    generateKYCInputs,
    generateOrderRevealProofInputs,
    generateDeterministicBalanceSecretAndBalanceCommitment,
    ECDHKeyExchange,
    encryptOrder,
    produceOrderCommitment,
    VERBOSE,
} from "./lib/crypto.js";
import { waitForEvent, waitForPhase } from "./lib/events.js";
import { waitForDeploymentInfo } from "./lib/deployment.js";

const USER_INDEX = Number(process.env.USER_INDEX ?? 0);
const STAKE_ETHER = process.env.STAKE_ETHER ?? "1";

// A fixed catalogue of demo orders, matching test/test.ts, indexed by
// USER_INDEX so multiple client processes produce a realistic order book.
// [direction, price, amount] — direction 0 = buy, 1 = sell.
const DEMO_ORDERS: [bigint, bigint, bigint][] = [
    [0n, 100n, 10n], // buy,  10@100 => executed partially in one trade
    [0n, 105n, 10n], // buy,  10@105 => executed fully in one trade
    [1n, 100n, 15n], // sell, 15@100 => executed fully in two trades
    [1n, 200n, 20n], // sell, 20@200 => not executed at all
    [0n, 10n, 50n],  // buy,  50@10  => not executed at all
];

// A fixed catalogue of demo balances, matching scripts/operator.ts, indexed
// by USER_INDEX. [cashBalance, stockBalance]. In a production deployment
// these would be real user-held funds; here they stand in for whatever
// off-chain custody/deposit mechanism assigns a client its balances before
// trading. The operator.ts script uses the same catalogue so it can build
// balance_update proofs without any extra communication from clients.
const DEMO_BALANCES: [bigint, bigint][] = [
    [1234n, 123n],
    [1234n, 123n],
    [1234n, 123n],
    [1234n, 123n],
    [1234n, 123n],
];

async function main() {
    const { viem } = await network.create();
    const walletClients = await viem.getWalletClients();
    const publicClient = await viem.getPublicClient();

    // Wallet client index 0 is reserved for the operator; clients start at 1.
    const walletIndex = USER_INDEX + 1;
    const userAccount = walletClients[walletIndex];
    if (!userAccount) {
        throw new Error(
            `USER_INDEX=${USER_INDEX} needs wallet client index ${walletIndex}, ` +
            `but only ${walletClients.length} wallet clients are available.`,
        );
    }
    console.log(`Client (USER_INDEX=${USER_INDEX}) address: ${userAccount.account.address}`);

    const deployment = await waitForDeploymentInfo();
    console.log(`Using zkBlockAuction at: ${deployment.zkBlockAuctionAddress}`);

    const zkBlockAuction = await viem.getContractAt(
        "zkBlockAuction",
        deployment.zkBlockAuctionAddress,
        { client: { wallet: userAccount } },
    );
    const auctionAbi = zkBlockAuction.abi;

    const eddsa = await buildEddsa();
    const poseidon = await buildPoseidon();

    // *** SEQUENCE 1: Registration ***
    const { secretBigInt, userId } = await generateRandomUserSecretsAndIds(poseidon);
    const { privateKey, compressedKey } = await generateRandomKeyPair(eddsa);

    // Derive the ECDH shared secret with the operator up front (the
    // operator's public key is readable from deployment onward). This same
    // shared secret is reused below to encrypt orders and to derive a
    // balance secret that the operator can independently recompute.
    const operatorPublicKey = await zkBlockAuction.read.opPublicKey();
    const sharedSecret = await ECDHKeyExchange(eddsa, privateKey, hexToBytes(operatorPublicKey));

    const balance = DEMO_BALANCES[USER_INDEX % DEMO_BALANCES.length];
    const { secretBigInt: balanceSecret, balanceCommitment } =
        await generateDeterministicBalanceSecretAndBalanceCommitment(poseidon, sharedSecret, [...balance]);

    console.log("Submitting application...");
    const fromBlock = await publicClient.getBlockNumber();
    const tx1 = await zkBlockAuction.write.submitApplication(
        [userId, balanceCommitment],
        { account: userAccount.account },
    );
    await publicClient.waitForTransactionReceipt({ hash: tx1 });

    console.log("Waiting to be registered as a member...");
    await waitForEvent<{ applicant: `0x${string}`; leafIndex: bigint }>(
        publicClient,
        deployment.zkBlockAuctionAddress,
        auctionAbi,
        "MemberRegistered",
        (args) => args.applicant.toLowerCase() === userAccount.account.address.toLowerCase(),
        { fromBlock },
    );
    console.log("Registered.");

    // *** SEQUENCE 2: Wait for trading phase, then prove KYC ***
    console.log("Waiting for trading phase...");
    await waitForPhase(publicClient, zkBlockAuction, 1, "Trading");

    const tradingDay = await zkBlockAuction.read.tradingDay();
    const merkleRoot = await zkBlockAuction.read.treeRoot();

    // Find our own registered leaf index by scanning past MemberRegistered logs.
    const leafIndex = await findOwnLeafIndex(publicClient, zkBlockAuction, auctionAbi, userAccount.account.address, fromBlock);

    const [rawPathElements, rawPathIndices] = await zkBlockAuction.read.getMerkleProof([leafIndex]);
    const pathElements: bigint[] = [...rawPathElements];
    const pathIndices: number[] = [...rawPathIndices];

    console.log("Generating KYC proof (this can take a while)...");
    const { _pA, _pB, _pC, merkleRootSignal, nullifierSignal } = await generateKYCInputs(
        poseidon,
        secretBigInt,
        tradingDay,
        BigInt(userAccount.account.address),
        merkleRoot,
        pathElements,
        pathIndices,
    );

    const userPublicKeyHex = toHex(compressedKey, { size: 32 });
    console.log("Submitting KYC proof...");
    const tx2 = await zkBlockAuction.write.proveKYC(
        [_pA, _pB, _pC, userPublicKeyHex, merkleRootSignal, nullifierSignal],
        { account: userAccount.account },
    );
    await publicClient.waitForTransactionReceipt({ hash: tx2 });
    console.log("KYC proven; now an active trading-day client.");

    // *** SEQUENCE 3: Encrypt and commit an order ***
    let nonce = 1n;
    const finalOrder = DEMO_ORDERS[USER_INDEX % DEMO_ORDERS.length];
    const finalCipherOrder = await encryptOrder(poseidon, finalOrder, sharedSecret, nonce);
    const finalCommitment = await produceOrderCommitment(finalCipherOrder);

    console.log(`Committing order: direction=${finalOrder[0]}, price=${finalOrder[1]}, amount=${finalOrder[2]}`);
    const tx6 = await zkBlockAuction.write.commitOrder(
        [finalCommitment],
        { account: userAccount.account, value: parseEther(STAKE_ETHER) },
    );
    await publicClient.waitForTransactionReceipt({ hash: tx6 });

    // *** SEQUENCE 4: Wait for reveal phase, then reveal the order ***
    console.log("Waiting for reveal phase...");
    await waitForPhase(publicClient, zkBlockAuction, 2, "Reveal");

    console.log("Generating order_reveal proof (this can take a while)...");
    const currentBalanceCommitment = await zkBlockAuction.read.balanceCommitments([userId]);
    const { _pA: revealPA, _pB: revealPB, _pC: revealPC } = await generateOrderRevealProofInputs(
        poseidon,
        finalOrder,
        finalCipherOrder,
        sharedSecret,
        nonce,
        secretBigInt,
        userId,
        balanceSecret,
        currentBalanceCommitment,
        [...balance],
        tradingDay,
    );

    console.log("Revealing order...");
    const tx7 = await zkBlockAuction.write.revealOrder(
        [revealPA, revealPB, revealPC, finalCipherOrder, userId],
        { account: userAccount.account },
    );
    await publicClient.waitForTransactionReceipt({ hash: tx7 });
    // The collateral stake is returned to the caller automatically inside
    // revealOrder() - there is no separate claimDeposit() step to wait for.
    console.log("Order revealed; collateral returned.");

    console.log("Client run complete.");
}

// Scans past MemberRegistered logs for our own leaf index.
async function findOwnLeafIndex(
    publicClient: Awaited<ReturnType<Awaited<ReturnType<typeof network.create>>["viem"]["getPublicClient"]>>,
    zkBlockAuction: Awaited<ReturnType<Awaited<ReturnType<typeof network.create>>["viem"]["getContractAt"]>>,
    auctionAbi: typeof zkBlockAuction.abi,
    address: `0x${string}`,
    fromBlock: bigint,
): Promise<bigint> {
    for (;;) {
        const logs = await publicClient.getContractEvents({
            address: zkBlockAuction.address,
            abi: auctionAbi,
            eventName: "MemberRegistered",
            fromBlock,
            toBlock: "latest",
        });
        for (const log of logs) {
            const args = (log as unknown as {
                args: { applicant: `0x${string}`; leafIndex: bigint };
            }).args;
            if (args.applicant.toLowerCase() === address.toLowerCase()) {
                return args.leafIndex;
            }
        }
        await new Promise((resolve) => setTimeout(resolve, 1_000));
    }
}

main()
    .then(() => process.exit(0))
    .catch((error) => {
        console.error(error);
        process.exit(1);
    });
