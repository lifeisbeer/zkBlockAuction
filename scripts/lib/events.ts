// Event and block based waiting helpers shared by the operator and client
// scripts. These let each standalone process react to on-chain state
// changes instead of guessing timing, which matters because the operator
// and clients run as independent Hardhat scripts against a shared node.

import type { Abi, Address } from "viem";

type NetworkConnection = Awaited<ReturnType<typeof import("hardhat").network.create>>;
export type HardhatViemType = NetworkConnection["viem"];
export type PublicClient = Awaited<ReturnType<HardhatViemType["getPublicClient"]>>;

/**
 * Watches `abi`/`address` for `eventName` and resolves with the args of the
 * first log for which `predicate` returns true. Already-mined logs matching
 * the predicate are checked first so callers never miss an event emitted
 * just before the watch was set up.
 */
export async function waitForEvent<TArgs extends Record<string, unknown>>(
    publicClient: PublicClient,
    address: Address,
    abi: Abi,
    eventName: string,
    predicate: (args: TArgs) => boolean,
    options: { fromBlock?: bigint; pollingIntervalMs?: number } = {},
): Promise<TArgs> {
    const fromBlock = options.fromBlock ?? await publicClient.getBlockNumber();

    // Check history first in case the event was already emitted.
    const pastLogs = await publicClient.getContractEvents({
        address,
        abi,
        eventName,
        fromBlock,
    });
    for (const log of pastLogs) {
        const args = (log as unknown as { args: TArgs }).args;
        if (predicate(args)) {
            return args;
        }
    }

    return new Promise<TArgs>((resolve) => {
        const unwatch = publicClient.watchContractEvent({
            address,
            abi,
            eventName,
            pollingInterval: options.pollingIntervalMs ?? 1_000,
            onLogs: (logs) => {
                for (const log of logs) {
                    const args = (log as unknown as { args: TArgs }).args;
                    if (predicate(args)) {
                        unwatch();
                        resolve(args);
                        return;
                    }
                }
            },
        });
    });
}

/**
 * Waits until the contract's `PhaseChanged` event reports `targetPhase` as
 * the new phase. Resolves immediately if the contract already reports that
 * phase when called.
 */
export async function waitForPhase(
    publicClient: PublicClient,
    contract: {
        address: Address;
        abi: Abi;
        read: { phase: () => Promise<unknown> };
    },
    targetPhase: number,
    label = "phase",
): Promise<void> {
    const currentPhase = await (contract.read as Record<string, (...a: unknown[]) => Promise<unknown>>).phase();
    if (Number(currentPhase) === targetPhase) {
        return;
    }

    console.log(`Waiting for ${label} (Phase ${targetPhase})...`);
    await waitForEvent<{ previousPhase: number; newPhase: number; tradingDay: bigint }>(
        publicClient,
        contract.address,
        contract.abi as Abi,
        "PhaseChanged",
        (args) => Number(args.newPhase) === targetPhase,
    );
    console.log(`Reached ${label} (Phase ${targetPhase}).`);
}

/**
 * Blocks until the chain's block number reaches `targetBlock`. Hardhat only
 * mines new blocks in response to transactions (or interval mining, if
 * configured), so this polls at a modest interval rather than relying on a
 * single subscription.
 */
export async function waitForBlock(
    publicClient: PublicClient,
    targetBlock: bigint,
    pollingIntervalMs = 1_000,
): Promise<void> {
    let blockNumber = await publicClient.getBlockNumber();
    if (blockNumber >= targetBlock) {
        return;
    }

    console.log(`Waiting for block ${targetBlock} (currently at ${blockNumber})...`);
    while (blockNumber < targetBlock) {
        await new Promise((resolve) => setTimeout(resolve, pollingIntervalMs));
        blockNumber = await publicClient.getBlockNumber();
    }
}
