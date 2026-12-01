// Tiny JSON file used to hand off the deployed contract address (and the
// operator's public identifiers) from scripts/operator.ts to
// scripts/client.ts. Both scripts are separate `hardhat run` processes that
// only share state through the chain and this file, so it must be written
// before clients try to read it.

import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

export interface DeploymentInfo {
    zkBlockAuctionAddress: `0x${string}`;
    operatorAddress: `0x${string}`;
    operatorPublicKey: `0x${string}`;
    treeDepth: number;
}

const DEPLOYMENT_FILE = fileURLToPath(new URL("../state/deployment.json", import.meta.url));

export async function writeDeploymentInfo(info: DeploymentInfo): Promise<void> {
    await mkdir(dirname(DEPLOYMENT_FILE), { recursive: true });
    await writeFile(DEPLOYMENT_FILE, JSON.stringify(info, null, 2), "utf8");
}

export async function readDeploymentInfo(): Promise<DeploymentInfo> {
    try {
        const raw = await readFile(DEPLOYMENT_FILE, "utf8");
        return JSON.parse(raw) as DeploymentInfo;
    } catch (error) {
        throw new Error(
            `Could not read deployment info from ${DEPLOYMENT_FILE}. ` +
            `Make sure scripts/operator.ts has been started first. Cause: ${error instanceof Error ? error.message : String(error)}`,
        );
    }
}

// Polls for the deployment file to appear, so a client script started before
// (or racing) the operator script's deployment step doesn't just crash.
export async function waitForDeploymentInfo(pollingIntervalMs = 1_000, timeoutMs = 120_000): Promise<DeploymentInfo> {
    const start = Date.now();
    for (;;) {
        try {
            return await readDeploymentInfo();
        } catch (error) {
            if (Date.now() - start > timeoutMs) {
                throw error;
            }
            await new Promise((resolve) => setTimeout(resolve, pollingIntervalMs));
        }
    }
}
