import { groth16 } from "snarkjs";
import { performance } from "node:perf_hooks";

type ProofRequest = {
    circuitInputs: Record<string, unknown>;
    wasmPath: string;
    zkeyPath: string;
};

function parseBigInts(value: unknown): unknown {
    if (typeof value === "string" && /^\d+n$/.test(value)) {
        return BigInt(value.slice(0, -1));
    }
    if (Array.isArray(value)) {
        return value.map(parseBigInts);
    }
    if (value !== null && typeof value === "object") {
        return Object.fromEntries(
            Object.entries(value).map(([key, item]) => [key, parseBigInts(item)]),
        );
    }
    return value;
}

let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk: string) => {
    input += chunk;
});
process.stdin.on("end", async () => {
    try {
        const request = parseBigInts(JSON.parse(input)) as ProofRequest;
        const start = performance.now();
        const { proof, publicSignals } = await groth16.fullProve(
            request.circuitInputs as Parameters<typeof groth16.fullProve>[0],
            request.wasmPath,
            request.zkeyPath,
        );
        const generationMs = performance.now() - start;
        const calldata = await groth16.exportSolidityCallData(proof, publicSignals);
        process.stdout.write(JSON.stringify({ calldata, generationMs }));
        process.exit(0);
    } catch (error) {
        process.stderr.write(error instanceof Error ? error.stack ?? error.message : String(error));
        process.exit(1);
    }
});
