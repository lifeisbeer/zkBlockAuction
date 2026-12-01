// Standalone multi-client runner for the zkBlockAuction protocol.
//
// Run with (against a running `npx hardhat node`, and after
// scripts/operator.ts has deployed the contract):
//   CLIENT_COUNT=5 npx hardhat run scripts/clients.ts --network localhost
//
// CLIENT_COUNT controls how many clients to spawn concurrently (default 5).
// Each client runs its full lifecycle: derive an ECDH shared secret with the
// operator, submit an application (with a balance commitment derived from
// that shared secret), wait for registration, prove KYC, commit an order,
// and reveal it once the reveal phase starts. The collateral stake is
// returned automatically inside revealOrder(), so there is no separate
// deposit-claim step.
//
// Compatible with Hardhat 3 and uses event-driven phase transitions.

import { network } from "hardhat";
import {
    parseEther, toHex, hexToBytes, type WalletClient, type PublicClient,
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
    type PoseidonHasher,
    type Eddsa,
} from "./lib/crypto.js";
import { waitForEvent, waitForPhase } from "./lib/events.js";
import { waitForDeploymentInfo, type DeploymentInfo } from "./lib/deployment.js";

const CLIENT_COUNT = Number(process.env.CLIENT_COUNT ?? 5);
const STAKE_ETHER = process.env.STAKE_ETHER ?? "1";

// Demo orders catalogue matching test/test.ts:
// [direction, price, amount] — direction 0 = buy, 1 = sell.
const DEMO_ORDERS: [bigint, bigint, bigint][] = [
    [0n, 100n, 10n], // buy,  10@100 => executed partially in one trade
    [0n, 105n, 10n], // buy,  10@105 => executed fully in one trade
    [1n, 100n, 15n], // sell, 15@100 => executed fully in two trades
    [1n, 200n, 20n], // sell, 20@200 => not executed at all
    [0n, 10n, 50n],  // buy,  50@10  => not executed at all
];

// Demo balances catalogue matching scripts/operator.ts, indexed by
// userIndex. [cashBalance, stockBalance]. See scripts/client.ts for why this
// stand-in is needed: the operator has to know each client's real balance
// to build balance_update proofs, so both sides share this fixed catalogue.
const DEMO_BALANCES: [bigint, bigint][] = [
    [1234n, 123n],
    [1234n, 123n],
    [1234n, 123n],
    [1234n, 123n],
    [1234n, 123n],
];

interface ClientContext {
    userIndex: number;
    walletClient: WalletClient;
    contract: any;
    publicClient: PublicClient;
    deployment: DeploymentInfo;
    eddsa: Eddsa;
    poseidon: PoseidonHasher;
    fromBlock: bigint;
}

async function runClient(ctx: ClientContext): Promise<void> {
    const {
        userIndex,
        walletClient,
        contract,
        publicClient,
        deployment,
        eddsa,
        poseidon,
        fromBlock,
    } = ctx;
    const account = walletClient.account!;
    const logPrefix = `[Client ${userIndex}]`;

    console.log(`${logPrefix} Started with address: ${account.address}`);

    // *** SEQUENCE 1: Application and Registration ***
    const { secretBigInt, userId } = await generateRandomUserSecretsAndIds(poseidon);
    const { privateKey, compressedKey } = await generateRandomKeyPair(eddsa);

    // Derive the ECDH shared secret with the operator up front so it can be
    // reused both for order encryption and to deterministically derive a
    // balance secret the operator can independently recompute.
    const operatorPublicKey = await contract.read.opPublicKey();
    const sharedSecret = await ECDHKeyExchange(eddsa, privateKey, hexToBytes(operatorPublicKey));

    const balance = DEMO_BALANCES[userIndex % DEMO_BALANCES.length];
    const { secretBigInt: balanceSecret, balanceCommitment } =
        await generateDeterministicBalanceSecretAndBalanceCommitment(poseidon, sharedSecret, [...balance]);

    console.log(`${logPrefix} Submitting application...`);
    const tx1 = await contract.write.submitApplication([userId, balanceCommitment], { account });
    await publicClient.waitForTransactionReceipt({ hash: tx1 });

    console.log(`${logPrefix} Waiting to be registered...`);
    await waitForEvent<{ applicant: `0x${string}`; leafIndex: bigint }>(
        publicClient as any,
        deployment.zkBlockAuctionAddress,
        contract.abi,
        "MemberRegistered",
        (args) => args.applicant.toLowerCase() === account.address.toLowerCase(),
        { fromBlock },
    );
    console.log(`${logPrefix} Registered as member.`);

    // *** SEQUENCE 2: Wait for Trading Phase & Prove KYC ***
    await waitForPhase(publicClient as any, contract, 1, `Trading (${logPrefix})`);

    const tradingDay = await contract.read.tradingDay();
    const merkleRoot = await contract.read.treeRoot();

    // Find registered leaf index
    const leafIndex = await findOwnLeafIndex(
        publicClient as any,
        contract,
        contract.abi,
        account.address,
        fromBlock,
    );

    const [rawPathElements, rawPathIndices] = await contract.read.getMerkleProof([leafIndex]);
    const pathElements: bigint[] = [...rawPathElements];
    const pathIndices: number[] = [...rawPathIndices];

    console.log(`${logPrefix} Generating KYC proof...`);
    const { _pA, _pB, _pC, merkleRootSignal, nullifierSignal } = await generateKYCInputs(
        poseidon,
        secretBigInt,
        tradingDay,
        BigInt(account.address),
        merkleRoot,
        pathElements,
        pathIndices,
    );

    const userPublicKeyHex = toHex(compressedKey, { size: 32 });
    console.log(`${logPrefix} Submitting KYC proof...`);
    const tx2 = await contract.write.proveKYC(
        [_pA, _pB, _pC, userPublicKeyHex, merkleRootSignal, nullifierSignal],
        { account },
    );
    await publicClient.waitForTransactionReceipt({ hash: tx2 });
    console.log(`${logPrefix} KYC proven.`);

    // *** SEQUENCE 3: Order Commitment ***
    const nonce = 1n;
    const finalOrder = DEMO_ORDERS[userIndex % DEMO_ORDERS.length];
    const finalCipherOrder = await encryptOrder(poseidon, finalOrder, sharedSecret, nonce);
    const finalCommitment = await produceOrderCommitment(finalCipherOrder);

    console.log(
        `${logPrefix} Committing order: direction=${finalOrder[0]}, price=${finalOrder[1]}, amount=${finalOrder[2]}`,
    );
    const tx3 = await contract.write.commitOrder(
        [finalCommitment],
        { account, value: parseEther(STAKE_ETHER) },
    );
    await publicClient.waitForTransactionReceipt({ hash: tx3 });

    // *** SEQUENCE 4: Wait for Reveal Phase & Reveal Order ***
    await waitForPhase(publicClient as any, contract, 2, `Reveal (${logPrefix})`);

    console.log(`${logPrefix} Generating order_reveal proof...`);
    const currentBalanceCommitment = await contract.read.balanceCommitments([userId]);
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

    console.log(`${logPrefix} Revealing order...`);
    const tx4 = await contract.write.revealOrder(
        [revealPA, revealPB, revealPC, finalCipherOrder, userId],
        { account },
    );
    await publicClient.waitForTransactionReceipt({ hash: tx4 });
    // The collateral stake is returned automatically inside revealOrder(),
    // so there is no separate deposit-claim step for the client to wait for.
    console.log(`${logPrefix} Order revealed; collateral returned.`);

    console.log(`${logPrefix} Done.`);
}


async function findOwnLeafIndex(
    publicClient: any,
    contract: any,
    auctionAbi: any,
    address: `0x${string}`,
    fromBlock: bigint,
): Promise<bigint> {
    for (;;) {
        const logs = await publicClient.getContractEvents({
            address: contract.address,
            abi: auctionAbi,
            eventName: "MemberRegistered",
            fromBlock,
            toBlock: "latest",
        });
        for (const log of logs) {
            const args = log.args as { applicant: `0x${string}`; leafIndex: bigint };
            if (args.applicant.toLowerCase() === address.toLowerCase()) {
                return args.leafIndex;
            }
        }
        await new Promise((resolve) => setTimeout(resolve, 1_000));
    }
}

async function main() {
    const { viem } = await network.create();
    const walletClients = await viem.getWalletClients();
    const publicClient = await viem.getPublicClient();

    const deployment = await waitForDeploymentInfo();
    console.log(`Using zkBlockAuction at: ${deployment.zkBlockAuctionAddress}`);
    console.log(`Spawning ${CLIENT_COUNT} client(s)...`);

    if (walletClients.length - 1 < CLIENT_COUNT) {
        throw new Error(
            `Requested ${CLIENT_COUNT} clients, but only ${walletClients.length - 1} user wallet client(s) are available.`,
        );
    }

    const eddsa = await buildEddsa();
    const poseidon = await buildPoseidon();
    const fromBlock = await publicClient.getBlockNumber();

    const clientPromises: Promise<void>[] = [];

    for (let i = 0; i < CLIENT_COUNT; i++) {
        // Wallet client index 0 is operator; user wallets are index 1..N
        const walletClient = walletClients[i + 1];
        const contract = await viem.getContractAt(
            "zkBlockAuction",
            deployment.zkBlockAuctionAddress,
            { client: { wallet: walletClient } },
        );

        const ctx: ClientContext = {
            userIndex: i,
            walletClient,
            contract,
            publicClient: publicClient as any,
            deployment,
            eddsa,
            poseidon,
            fromBlock,
        };

        clientPromises.push(runClient(ctx));
    }

    await Promise.all(clientPromises);
    console.log("All clients have completed their runs.");
}

main()
    .then(() => process.exit(0))
    .catch((error) => {
        console.error(error);
        process.exit(1);
    });
