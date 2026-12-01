// Standalone operator script for the zkBlockAuction protocol.
//
// Run with (against a running `npx hardhat node`):
//   npx hardhat run scripts/operator.ts --network localhost
//
// The operator deploys the contract (writing its address to
// scripts/state/deployment.json for the client scripts to pick up), then
// drives the trading-day state machine end-to-end: registration, trading,
// reveal, calculation, and results. At each step the script waits on-chain
// events emitted by clients (applications, order commitments, ciphertext
// reveals) rather than sleeping for a fixed duration, so it works regardless
// of how many client scripts are connected or how long they take.
//
// Hardhat 3 note: this uses `network.connect()`/`network.create()` from the
// `hardhat` package and relies on the `hardhat-toolbox-viem` plugin's `viem` 
// connection helpers.

import { network } from "hardhat";
import {
    parseEther, toHex, hexToBytes, zeroHash, type Abi,
} from "viem";
import { buildEddsa, buildPoseidon } from "circomlibjs";
import {
    generateRandomKeyPair,
    ECDHKeyExchange,
    decryptOrder,
    orderMatching,
    generateOrderProofInputs,
    generateDeterministicBalanceSecretAndBalanceCommitment,
    generateBalanceUpdateProofInputs,
    type PoseidonHasher,
    VERBOSE,
} from "./lib/crypto.js";
import { waitForEvent, waitForPhase } from "./lib/events.js";
import { writeDeploymentInfo } from "./lib/deployment.js";

// *** Configuration (override via environment variables) ***
const TREE_DEPTH = Number(process.env.TREE_DEPTH ?? 20);
const STAKE_ETHER = process.env.STAKE_ETHER ?? "1";
const EXPECTED_APPLICANTS = Number(process.env.EXPECTED_APPLICANTS ?? 2);
const TRADING_PHASE_BLOCKS = BigInt(process.env.TRADING_PHASE_BLOCKS ?? 10);
const REVEAL_PHASE_BLOCKS = BigInt(process.env.REVEAL_PHASE_BLOCKS ?? 10);
const RESULTS_PHASE_BLOCKS = BigInt(process.env.RESULTS_PHASE_BLOCKS ?? 10);

// Demo balances catalogue matching scripts/client.ts/clients.ts, indexed by
// userIndex. [cashBalance, stockBalance]. The operator can't just read a
// client's plaintext balance off-chain (only the Poseidon commitment is
// on-chain), so this fixed demo catalogue stands in for whatever real
// custody/deposit ledger the operator would maintain in production. Given a
// client's ECDH shared secret, resolveClientBalance() below tries each
// catalogue entry until it finds the one matching the client's on-chain
// balance commitment.
const DEMO_BALANCES: [bigint, bigint][] = [
    [1234n, 123n],
    [1234n, 123n],
    [1234n, 123n],
    [1234n, 123n],
    [1234n, 123n],
];

type NetworkConnection = Awaited<ReturnType<typeof network.create>>;
type HardhatViemType = NetworkConnection["viem"];
type PublicClientType = Awaited<ReturnType<HardhatViemType["getPublicClient"]>>;
type ZkBlockAuctionContract = Awaited<ReturnType<HardhatViemType["deployContract"]>>;

// Finds which DEMO_BALANCES entry produces the client's known on-chain
// balance commitment, given the client's ECDH shared secret with the
// operator (the same secret used to derive its balance secret - see
// generateDeterministicBalanceSecretAndBalanceCommitment()).
async function resolveClientBalance(
    poseidon: PoseidonHasher,
    sharedSecret: bigint,
    onChainCommitment: bigint,
): Promise<{ balanceSecret: bigint; balance: [bigint, bigint] }> {
    for (const balance of DEMO_BALANCES) {
        const { secretBigInt, balanceCommitment } =
            await generateDeterministicBalanceSecretAndBalanceCommitment(poseidon, sharedSecret, [...balance]);
        if (balanceCommitment === onChainCommitment) {
            return { balanceSecret: secretBigInt, balance: [...balance] };
        }
    }
    throw new Error("Unable to resolve client's balance from the known demo balances catalogue");
}

async function main() {
    const { viem } = await network.create();
    const [operator] = await viem.getWalletClients();
    const publicClient = await viem.getPublicClient();

    console.log(`Operator address: ${operator.account.address}`);

    // --- Deploy contracts ---
    const eddsa = await buildEddsa();
    const poseidon = await buildPoseidon();

    const poseidonT3 = await viem.deployContract("PoseidonT3");
    const membershipVerifier = await viem.deployContract(
        "contracts/verifiers/membership_groth16_verifier.sol:Groth16Verifier",
    );
    const revealVerifier = await viem.deployContract(
        "contracts/verifiers/order_reveal_groth16_verifier.sol:Groth16Verifier",
    );
    const balanceUpdateVerifier = await viem.deployContract(
        "contracts/verifiers/balance_update_groth16_verifier.sol:Groth16Verifier",
    );
    const orderProofVerifier = await viem.deployContract(
        "contracts/verifiers/order_proof_groth16_verifier.sol:Groth16Verifier",
    );

    const { privateKey, compressedKey } = await generateRandomKeyPair(eddsa);

    const zkBlockAuction = await viem.deployContract(
        "zkBlockAuction",
        [
            membershipVerifier.address,
            revealVerifier.address,
            balanceUpdateVerifier.address,
            orderProofVerifier.address,
            TREE_DEPTH,
            toHex(compressedKey, { size: 32 }),
            parseEther(STAKE_ETHER),
        ],
        { libraries: { PoseidonT3: poseidonT3.address } },
    );

    console.log(`zkBlockAuction deployed at: ${zkBlockAuction.address}`);

    await writeDeploymentInfo({
        zkBlockAuctionAddress: zkBlockAuction.address,
        operatorAddress: operator.account.address,
        operatorPublicKey: toHex(compressedKey, { size: 32 }),
        treeDepth: TREE_DEPTH,
    });

    const auctionAbi = zkBlockAuction.abi as Abi;


    // *** SEQUENCE 1: Registration phase ***
    // Wait for client applications, then register each applicant.
    console.log(`Waiting for ${EXPECTED_APPLICANTS} application(s)...`);
    const seenApplicants = new Set<string>();
    const fromBlock = await publicClient.getBlockNumber();
    while (seenApplicants.size < EXPECTED_APPLICANTS) {
        const args = await waitForEvent<{ applicant: `0x${string}` }>(
            publicClient,
            zkBlockAuction.address,
            auctionAbi,
            "NewApplication",
            (a) => !seenApplicants.has(a.applicant.toLowerCase()),
            { fromBlock },
        );
        const applicant = args.applicant.toLowerCase();
        if (seenApplicants.has(applicant)) continue;
        seenApplicants.add(applicant);

        console.log(`Registering applicant: ${args.applicant}`);
        const txHash = await zkBlockAuction.write.registerMember([args.applicant], {
            account: operator.account,
        });
        await publicClient.waitForTransactionReceipt({ hash: txHash });
    }
    console.log(`All ${EXPECTED_APPLICANTS} applicant(s) registered.`);

    // *** SEQUENCE 2: Move to trading phase ***
    console.log("Moving to trading phase...");
    const tx1 = await zkBlockAuction.write.tradingPhase([TRADING_PHASE_BLOCKS], {
        account: operator.account,
    });
    await publicClient.waitForTransactionReceipt({ hash: tx1 });
    console.log(`Trading phase started (expires in ${TRADING_PHASE_BLOCKS} blocks).`);

    // Clients now prove KYC and commit orders on their own. The operator
    // just waits for the configured trading window to expire before
    // advancing (the contract enforces `expirationCheck` on revealPhase()).
    const tradingExpiration = await zkBlockAuction.read.expiration();
    console.log(`Waiting for trading phase expiration at block ${tradingExpiration}...`);
    await waitUntilExpired(publicClient, zkBlockAuction.address, auctionAbi, tradingExpiration as bigint);

    // *** SEQUENCE 3: Move to reveal phase ***
    console.log("Moving to reveal phase...");
    const tx2 = await zkBlockAuction.write.revealPhase([REVEAL_PHASE_BLOCKS], {
        account: operator.account,
    });
    await publicClient.waitForTransactionReceipt({ hash: tx2 });
    console.log(`Reveal phase started (expires in ${REVEAL_PHASE_BLOCKS} blocks).`);

    // Wait for clients to reveal their ciphertexts (or until expiration).
    const clientNumber = await zkBlockAuction.read.clientNumber();
    console.log(`Waiting for up to ${clientNumber} order reveal(s)...`);
    const revealExpiration = await zkBlockAuction.read.expiration();
    await waitForOrdersRevealedOrExpiry(
        zkBlockAuction,
        publicClient,
        Number(clientNumber),
        revealExpiration as bigint,
    );

    // *** SEQUENCE 4: Move to calculation phase ***
    console.log("Moving to calculation phase...");
    const tx3 = await zkBlockAuction.write.calcPhase({ account: operator.account });
    await publicClient.waitForTransactionReceipt({ hash: tx3 });
    console.log("Calculation phase started.");

    const tradingDay = await zkBlockAuction.read.tradingDay();
    const registeredClientCount = await zkBlockAuction.read.clientNumber();

    const bids: { address: `0x${string}`; secret: bigint; price: bigint; volume: bigint }[] = [];
    const asks: { address: `0x${string}`; secret: bigint; price: bigint; volume: bigint }[] = [];

    // Local ledger of each client's real (plaintext) cash/stock balance and
    // balance secret, resolved from the fixed DEMO_BALANCES catalogue. The
    // operator needs these to build balance_update proofs in revealMatch()
    // below - the on-chain balanceCommitments mapping only stores a Poseidon
    // commitment, never the plaintext balance or secret.
    const clientBalances = new Map<string, [bigint, bigint]>();
    const clientBalanceSecrets = new Map<string, bigint>();
    const clientUserIds = new Map<string, bigint>();

    for (let i = 0; i < registeredClientCount; i++) {
        const clientAddress = await zkBlockAuction.read.registeredClients([BigInt(i)]);
        const orderDetails = await zkBlockAuction.read.getClientOrderDetails([tradingDay, clientAddress]);

        // Orders that were committed but never revealed still have an
        // all-zero ciphertext; skip those (their collateral stays forfeit).
        if (orderDetails.ciphertext[0] === 0n) continue;

        const ciphertext = [...orderDetails.ciphertext];
        const userPublicKey = orderDetails.publicKey;
        const sharedSecret = await ECDHKeyExchange(eddsa, privateKey, hexToBytes(userPublicKey));
        const decryptedOrder = await decryptOrder(poseidon, ciphertext, sharedSecret, orderDetails.nonce);

        if (VERBOSE) {
            console.log(`Client ${clientAddress} decrypted order:`, decryptedOrder);
        }

        // Every successfully revealed order already passed the order_reveal
        // circuit's balance-sufficiency check on-chain, so no further
        // validity check (or "bad order" handling) is needed here.
        const balanceCommitment = await zkBlockAuction.read.balanceCommitments([orderDetails.userId]);
        const { balanceSecret, balance } = await resolveClientBalance(poseidon, sharedSecret, balanceCommitment);
        const addressKey = clientAddress.toLowerCase();
        clientBalances.set(addressKey, balance);
        clientBalanceSecrets.set(addressKey, balanceSecret);
        clientUserIds.set(addressKey, orderDetails.userId);

        if (decryptedOrder[0] === 0n) {
            bids.push({ address: clientAddress, secret: sharedSecret, price: decryptedOrder[1], volume: decryptedOrder[2] });
        } else {
            asks.push({ address: clientAddress, secret: sharedSecret, price: decryptedOrder[1], volume: decryptedOrder[2] });
        }
    }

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
    console.log(`Order matching complete: ${matches.length} match(es), ${unmatchedBids.length} unmatched bid(s), ${unmatchedAsks.length} unmatched ask(s).`);

    // Publish the least competitive bid/ask price+volume and most competitive unmatched bid/ask price+volume;
    // revealMatch() and proveOrder() both verify against these on-chain values.
    const leastCompetitiveTxHash = await zkBlockAuction.write.revealLeastCompetitiveValues([
        leastCompetitiveBuyPrice,
        leastCompetitiveBuyVolume,
        leastCompetitiveSellPrice,
        leastCompetitiveSellVolume,
        mostCompetitiveBuyPrice,
        mostCompetitiveBuyVolume,
        mostCompetitiveSellPrice,
        mostCompetitiveSellVolume,
    ], { account: operator.account });
    await publicClient.waitForTransactionReceipt({ hash: leastCompetitiveTxHash });
    console.log(
        `Least & Most competitive values published: L_buy=${leastCompetitiveBuyVolume}@${leastCompetitiveBuyPrice}, ` +
        `L_sell=${leastCompetitiveSellVolume}@${leastCompetitiveSellPrice}, ` +
        `M_buy=${mostCompetitiveBuyVolume}@${mostCompetitiveBuyPrice}, ` +
        `M_sell=${mostCompetitiveSellVolume}@${mostCompetitiveSellPrice}`,
    );

    for (const match of matches) {
        const buyerKey = match.buyer.toLowerCase();
        const sellerKey = match.seller.toLowerCase();
        const buyerBalance = clientBalances.get(buyerKey)!;
        const sellerBalance = clientBalances.get(sellerKey)!;
        const buyerUserId = clientUserIds.get(buyerKey)!;
        const sellerUserId = clientUserIds.get(sellerKey)!;

        const buyerOrderDetails = await zkBlockAuction.read.getClientOrderDetails([tradingDay, match.buyer]);
        const sellerOrderDetails = await zkBlockAuction.read.getClientOrderDetails([tradingDay, match.seller]);

        const {
            _pA,
            _pB,
            _pC,
            updatedBalanceCommitmentBuyer,
            updatedBalanceCommitmentSeller,
            buyerFullyFilled,
            sellerFullyFilled,
        } = await generateBalanceUpdateProofInputs(
            match.volume,
            match.price,
            buyerOrderDetails.partialFill,
            sellerOrderDetails.partialFill,
            [...buyerOrderDetails.ciphertext],
            [...sellerOrderDetails.ciphertext],
            buyerOrderDetails.nonce,
            sellerOrderDetails.nonce,
            await zkBlockAuction.read.balanceCommitments([buyerUserId]),
            await zkBlockAuction.read.balanceCommitments([sellerUserId]),
            await zkBlockAuction.read.leastCompetitiveBuyPrice(),
            await zkBlockAuction.read.leastCompetitiveBuyAmount(),
            await zkBlockAuction.read.leastCompetitiveSellPrice(),
            await zkBlockAuction.read.leastCompetitiveSellAmount(),
            match.buyerKey,
            match.sellerKey,
            [0n, match.bidPrice, match.bidVolume],
            [1n, match.askPrice, match.askVolume],
            clientBalanceSecrets.get(buyerKey)!,
            clientBalanceSecrets.get(sellerKey)!,
            buyerBalance[0],
            sellerBalance[0],
            buyerBalance[1],
            sellerBalance[1],
        );

        const txHash = await zkBlockAuction.write.revealMatch([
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
            _pC,
        ], { account: operator.account });
        await publicClient.waitForTransactionReceipt({ hash: txHash });

        // Keep the local ledger in sync with the balance update just proven,
        // so proofs for subsequent matches involving the same clients (e.g.
        // an order filled across multiple trades) use up-to-date balances.
        clientBalances.set(buyerKey, [buyerBalance[0] - match.volume * match.price, buyerBalance[1] + match.volume]);
        clientBalances.set(sellerKey, [sellerBalance[0] + match.volume * match.price, sellerBalance[1] - match.volume]);

        console.log(`Match revealed: buyer=${match.buyer}, seller=${match.seller}, price=${match.price}, volume=${match.volume}`);
    }

    // *** SEQUENCE 5: Move to results phase ***
    console.log("Moving to results phase...");
    const tx4 = await zkBlockAuction.write.resPhase([RESULTS_PHASE_BLOCKS], { account: operator.account });
    await publicClient.waitForTransactionReceipt({ hash: tx4 });
    console.log(`Results phase started (expires in ${RESULTS_PHASE_BLOCKS} blocks).`);

    const publishedMostCompetitiveBuyPrice = await zkBlockAuction.read.mostCompetitiveBuyPrice();
    const publishedMostCompetitiveBuyAmount = await zkBlockAuction.read.mostCompetitiveBuyAmount();
    const publishedMostCompetitiveSellPrice = await zkBlockAuction.read.mostCompetitiveSellPrice();
    const publishedMostCompetitiveSellAmount = await zkBlockAuction.read.mostCompetitiveSellAmount();

    for (const unmatchedBid of unmatchedBids) {
        const orderDetails = await zkBlockAuction.read.getClientOrderDetails([tradingDay, unmatchedBid.address]);
        const { _pA, _pB, _pC } = await generateOrderProofInputs(
            [0n, unmatchedBid.price, unmatchedBid.originalVolume],
            [...orderDetails.ciphertext],
            unmatchedBid.secret,
            orderDetails.nonce,
            publishedMostCompetitiveBuyPrice,
            publishedMostCompetitiveBuyAmount,
            publishedMostCompetitiveSellPrice,
            publishedMostCompetitiveSellAmount,
        );
        const txHash = await zkBlockAuction.write.proveOrder([unmatchedBid.address, _pA, _pB, _pC], {
            account: operator.account,
        });
        await publicClient.waitForTransactionReceipt({ hash: txHash });
        console.log(`Proved unmatched bid non-competitive: ${unmatchedBid.address}`);
    }

    for (const unmatchedAsk of unmatchedAsks) {
        const orderDetails = await zkBlockAuction.read.getClientOrderDetails([tradingDay, unmatchedAsk.address]);
        const { _pA, _pB, _pC } = await generateOrderProofInputs(
            [1n, unmatchedAsk.price, unmatchedAsk.originalVolume],
            [...orderDetails.ciphertext],
            unmatchedAsk.secret,
            orderDetails.nonce,
            publishedMostCompetitiveBuyPrice,
            publishedMostCompetitiveBuyAmount,
            publishedMostCompetitiveSellPrice,
            publishedMostCompetitiveSellAmount,
        );
        const txHash = await zkBlockAuction.write.proveOrder([unmatchedAsk.address, _pA, _pB, _pC], {
            account: operator.account,
        });
        await publicClient.waitForTransactionReceipt({ hash: txHash });
        console.log(`Proved unmatched ask non-competitive: ${unmatchedAsk.address}`);
    }

    const orderNum = await zkBlockAuction.read.orderNum();
    const proofNum = await zkBlockAuction.read.proofNum();
    console.log(`orderNum=${orderNum}, proofNum=${proofNum}`);

    const tx5 = await zkBlockAuction.write.proveExecution({ account: operator.account });
    await publicClient.waitForTransactionReceipt({ hash: tx5 });
    console.log("Execution proven for the trading day.");

    // *** SEQUENCE 6: Back to registration phase ***
    const resultsExpiration = await zkBlockAuction.read.expiration();
    console.log(`Waiting for results phase expiration at block ${resultsExpiration}...`);
    await waitUntilExpired(publicClient, zkBlockAuction.address, auctionAbi, resultsExpiration as bigint);

    console.log("Moving back to registration phase for the next trading day...");
    const tx6 = await zkBlockAuction.write.regPhase({ account: operator.account });
    await publicClient.waitForTransactionReceipt({ hash: tx6 });
    console.log(`New trading day: ${await zkBlockAuction.read.tradingDay()}`);

    console.log("Operator run complete.");
}

// Blocks (via polling) until the current block number is >= `expiration`.
async function waitUntilExpired(
    publicClient: PublicClientType,
    _address: `0x${string}`,
    _abi: Abi,
    expiration: bigint,
): Promise<void> {
    let blockNumber = await publicClient.getBlockNumber();
    while (blockNumber < expiration) {
        await new Promise((resolve) => setTimeout(resolve, 1_000));
        blockNumber = await publicClient.getBlockNumber();
    }
}

// `calcPhase()` is gated by `expirationCheck`, so the operator can only call
// it once the reveal-phase expiration block is reached, regardless of
// whether every client has already revealed. This logs progress on reveals
// so operators can see how many clients participated, then blocks until the
// expiration block is actually reached.
async function waitForOrdersRevealedOrExpiry(
    zkBlockAuction: ZkBlockAuctionContract,
    publicClient: PublicClientType,
    clientCount: number,
    expiration: bigint,
): Promise<void> {
    const tradingDay = await zkBlockAuction.read.tradingDay();
    let loggedFullyRevealed = false;
    for (;;) {
        let revealedCount = 0;
        for (let i = 0; i < clientCount; i++) {
            const clientAddress = await zkBlockAuction.read.registeredClients([BigInt(i)]);
            const details = await zkBlockAuction.read.getClientOrderDetails([tradingDay, clientAddress]);
            if (details.commitment === zeroHash || details.ciphertext[0] !== 0n) {
                revealedCount += 1;
            }
        }
        if (revealedCount >= clientCount && !loggedFullyRevealed) {
            console.log("All orders revealed; waiting for reveal phase expiration before calculating.");
            loggedFullyRevealed = true;
        }
        const blockNumber = await publicClient.getBlockNumber();
        if (blockNumber >= expiration) {
            if (revealedCount < clientCount) {
                console.log("Reveal phase expiration reached with some orders unrevealed; proceeding.");
            }
            return;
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
