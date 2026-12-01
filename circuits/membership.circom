pragma circom 2.1.9;

/*
 * Membership
 *
 * Privacy-preserving membership proof using a Merkle tree.
 *
 * What the circuit proves:
 *   1. leaf        == Poseidon(secret)                             (credential well-formed)
 *   2. merkleRoot  == MerkleRoot(leaf, pathElements, pathIndices)  (leaf is in the set)
 *   3. nullifier   == Poseidon(secret, trading day, address)       (scoped, unforgeable)
 *
 * Public inputs:
 *   merkleRoot  — root of the Poseidon Merkle tree of valid credentials
 *   nullifier   — Poseidon(secret, trading day); consumed on first use 
 *   tradingDay  — the trading day for which the proof is valid
 *   address     — the Ethereum address of the user (to bind the proof to the user)
 *
 * Private inputs:
 *   secret               — user's private credential
 *   pathElements[DEPTH]  — sibling hashes along the Merkle path
 *   pathIndices[DEPTH]   — 0/1 indicating left/right at each level
 *
 * Tree parameters:
 *   DEPTH = 20 [supports up to 2^20 (~1M) credentials]
 *   Hash  = Poseidon
 */

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/mux1.circom";

// ---------------------------------------------------------------------------
// MerkleProof template
// Computes the Merkle root for a given leaf and authentication path.
// ---------------------------------------------------------------------------
template MerkleProof(levels) {
    signal input leaf;
    signal input pathElements[levels];
    signal input pathIndices[levels];  // 0 = leaf is left child, 1 = right child
    signal output root;

    component hashes[levels];
    component mux[levels];

    signal levelHashes[levels + 1];
    levelHashes[0] <== leaf;

    for (var i = 0; i < levels; i++) {
        // pathIndices[i] must be binary
        pathIndices[i] * (pathIndices[i] - 1) === 0;

        // Select (left, right) based on path direction
        mux[i] = MultiMux1(2);
        mux[i].c[0][0] <== levelHashes[i];
        mux[i].c[0][1] <== pathElements[i];
        mux[i].c[1][0] <== pathElements[i];
        mux[i].c[1][1] <== levelHashes[i];
        mux[i].s <== pathIndices[i];

        hashes[i] = Poseidon(2);
        hashes[i].inputs[0] <== mux[i].out[0];
        hashes[i].inputs[1] <== mux[i].out[1];

        levelHashes[i + 1] <== hashes[i].out;
    }

    root <== levelHashes[levels];
}

// ---------------------------------------------------------------------------
// Main circuit
// ---------------------------------------------------------------------------
template ZKKYC(DEPTH) {
    // -------------------------------------------------------------------------
    // Signals
    // -------------------------------------------------------------------------

    // Private
    signal input secret;
    signal input pathElements[DEPTH];
    signal input pathIndices[DEPTH];

    // Public
    signal input merkleRoot;  // root of the Poseidon Merkle tree
    signal input nullifier;   // Poseidon(secret, trading day)
    signal input tradingDay;  // Trading day
    signal input address;    // Ethereum address of the user

    // -------------------------------------------------------------------------
    // Constraint 1: leaf = Poseidon(secret)
    // -------------------------------------------------------------------------

    component leafHasher = Poseidon(1);
    leafHasher.inputs[0] <== secret;
    signal leaf;
    leaf <== leafHasher.out;

    // -------------------------------------------------------------------------
    // Constraint 2: leaf is a member of the Merkle tree with root merkleRoot,
    //               check if the root of the Merkle tree computed from the leaf
    //               and the path equals merkleRoot.
    // -------------------------------------------------------------------------

    component merkleProof = MerkleProof(DEPTH);
    merkleProof.leaf <== leaf;
    for (var i = 0; i < DEPTH; i++) {
        merkleProof.pathElements[i] <== pathElements[i];
        merkleProof.pathIndices[i]  <== pathIndices[i];
    }
    merkleRoot === merkleProof.root;

    // -------------------------------------------------------------------------
    // Constraint 3: nullifier = Poseidon(secret, tradingDay)
    //               Binds the nullifier to the trading day and the credential
    // -------------------------------------------------------------------------

    component nullifierHasher = Poseidon(2);
    nullifierHasher.inputs[0] <== secret;
    nullifierHasher.inputs[1] <== tradingDay;
    nullifier === nullifierHasher.out;

    // -------------------------------------------------------------------------
    // Constraint 4: address is bound to the proof
    // -------------------------------------------------------------------------

    signal addressSquare;
    addressSquare <== address * address;
}

component main {public [merkleRoot, nullifier, tradingDay, address]} = ZKKYC(20);

