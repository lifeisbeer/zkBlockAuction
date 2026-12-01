pragma circom 2.1.9;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/comparators.circom";
include "../node_modules/circomlib/circuits/gates.circom";
include "../node_modules/circomlib/circuits/mux1.circom";

/*
 * RevealProof
 *
 * 1) Verifies that `ciphertext` is the Poseidon encryption of the 3-element order `(direction, price, volume)` 
 * 2) Verifies that the user knows the secret corresponding to the nullifier and then verifies the userId
 * 3) Verifies that the provided balance matches the balance commitment
 * 4) Checks that the order is valid based on the balance of the user
 *
 * Encryption scheme:
 *   state         = PoseidonEx([0, key, nonce], initialState = 0)  // 1 permutation
 *   ciphertext[i] = plaintext[i] + state.out[i + 1]                // i in [0, 3)
 *
 * Signals:
 *  Public Inputs:
 *   ciphertext[3]     — the encrypted order: [direction, price, volume]
 *   nonce             - unique per-encryption nonce
 *   userId            - Poseidon(userSecret)
 *   balanceCommitment - the commitment to the user's balance (Poseidon(balanceSecret, cashBalance, stockBalance))
 *   nullifier         - Poseidon(userSecret, trading day)
 *   tradingDay        - the trading day for which the proof is valid
 *  Private Inputs:
 *   key               — ECDH shared secret key (the symmetric key - a single field element)
 *   plaintext[3]      — the order in the clear: [direction, price, volume]
 *   userSecret        — the user's secret for the userId
 *   balanceSecret     — the user's secret for the balance commitment
 *   cashBalance       — the user's cash balance
 *   stockBalance      — the user's stock balance
 */
template RevealProof() {

    // ── Public inputs ────────────────────────────────────────────────────────
    signal input ciphertext[3];
    signal input nonce;
    signal input userId;
    signal input balanceCommitment;
    signal input nullifier; 
    signal input tradingDay;


    // ── Private inputs ───────────────────────────────────────────────────────
    signal input key;
    signal input plaintext[3];
    signal input userSecret;
    signal input balanceSecret; 
    signal input cashBalance; 
    signal input stockBalance;

    // ── Constraints ──────────────────────────────────────────────────────────

    // 1) Verify that `ciphertext` is the Poseidon encryption of the 3-element order `(direction, price, volume)`

    // One Poseidon permutation over state = [0, key, nonce], requesting all
    // 4 output elements so out[1..3] can mask the 3 plaintext elements.
    component sponge = PoseidonEx(3, 4);
    sponge.initialState <== 0;
    sponge.inputs[0] <== 0; // spare "setup" slot, fixed to 0 but can be anything
    sponge.inputs[1] <== key;
    sponge.inputs[2] <== nonce;

    for (var i = 0; i < 3; i++) {
        // Enforce: ciphertext[i] == plaintext[i] + keystream[i]
        ciphertext[i] === plaintext[i] + sponge.out[i + 1];
    }

    // 2) Verify that the user knows the secret corresponding to the nullifier and then verify the userId
    component nullifierHasher = Poseidon(2);
    nullifierHasher.inputs[0] <== userSecret;
    nullifierHasher.inputs[1] <== tradingDay;
    // Enforce: nullifier == Poseidon(userSecret, tradingDay)
    nullifier === nullifierHasher.out;

    component userIdHasher = Poseidon(1);
    userIdHasher.inputs[0] <== userSecret;
    // Enforce: userId == Poseidon(userSecret)
    userId === userIdHasher.out;

    // 3) Verify that the provided balance matches the balance commitment
    component balanceCommitmentHasher = Poseidon(3);
    balanceCommitmentHasher.inputs[0] <== balanceSecret;
    balanceCommitmentHasher.inputs[1] <== cashBalance;
    balanceCommitmentHasher.inputs[2] <== stockBalance;
    // Enforce: balanceCommitment == Poseidon(balanceSecret, cashBalance, stockBalance)
    balanceCommitment === balanceCommitmentHasher.out;
    
    // 4) Check that the order is valid based on the balance of the user
    signal direction <== plaintext[0];
    signal price <== plaintext[1];
    signal volume <== plaintext[2];

    // Enforce: direction is either 0 (buy) or 1 (sell)
    direction * (direction - 1) === 0;

    // Check that the user has enough cash for a buy order
    component buyCheck = LessThan(252); // 1 if cashBalance < price * volume, 0 otherwise
    buyCheck.in[0] <== cashBalance;
    buyCheck.in[1] <== price * volume;

    // Check that the user has enough stock for a sell order
    component sellCheck = LessThan(252); // 1 if stockBalance < volume, 0 otherwise
    sellCheck.in[0] <== stockBalance;
    sellCheck.in[1] <== volume;

    // Select the appropriate least competitive order based on direction
    // if direction == 0 (buy), check that cashBalance >= price * volume
    // if direction == 1 (sell), check that stockBalance >= volume
    component balanceCheckMux = MultiMux1(1);
    balanceCheckMux.c[0][0] <== buyCheck.out;
    balanceCheckMux.c[0][1] <== sellCheck.out;
    balanceCheckMux.s <== direction;

    // ensure the balance check result is 0 (i.e. the selected check passes)
    balanceCheckMux.out[0] === 0;
}

component main {public [ciphertext, nonce, userId, balanceCommitment, nullifier, tradingDay]} = RevealProof();