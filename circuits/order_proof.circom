pragma circom 2.1.9;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/comparators.circom";
include "../node_modules/circomlib/circuits/gates.circom";
include "../node_modules/circomlib/circuits/mux1.circom";

/*
 * OrderProof
 *
 * 1) Verifies that `ciphertext` is the Poseidon encryption of the 3-element order `(direction, price, volume)` 
 * 2) Checks that the order is not competitive against the most competitive unmatched buy/sell orders in the order book.
 *
 * Encryption scheme:
 *   state         = PoseidonEx([0, key, nonce], initialState = 0)  // 1 permutation
 *   ciphertext[i] = plaintext[i] + state.out[i + 1]                // i in [0, 3)
 *
 * Signals:
 *   ciphertext[3]              — public  — the encrypted order: [direction, price, volume]
 *   nonce                      — public  — unique per-encryption nonce/IV
 *   mostCompetitiveBuyPrice    — public  - the most competitive unmatched buy price in the order book
 *   mostCompetitiveBuyVolume   — public  — the most competitive unmatched buy volume in the order book
 *   mostCompetitiveSellPrice   — public  — the most competitive unmatched sell price in the order book
 *   mostCompetitiveSellVolume  — public  — the most competitive unmatched sell volume in the order book
 *   key                        — private — the symmetric key (a single field element)
 *   plaintext[3]               — private — the order in the clear: [direction, price, volume]
 */
template OrderProof() {

    // ── Public inputs ────────────────────────────────────────────────────────
    signal input ciphertext[3];
    signal input nonce;

    signal input mostCompetitiveBuyPrice;
    signal input mostCompetitiveBuyVolume;
    signal input mostCompetitiveSellPrice;
    signal input mostCompetitiveSellVolume;

    // ── Private inputs ───────────────────────────────────────────────────────
    signal input key; // ECDH shared secret key
    signal input plaintext[3]; // [direction, price, volume]

    // ── Constraints ──────────────────────────────────────────────────────────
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

    signal direction <== plaintext[0];
    signal price <== plaintext[1];
    signal volume <== plaintext[2];

    // Enforce: direction is either 0 (buy) or 1 (sell)
    direction * (direction - 1) === 0;

    // Select the appropriate most competitive unmatched order based on direction
    // if direction == 0 (buy), select mostCompetitiveBuyPrice c[0][0] and mostCompetitiveBuyVolume c[1][0]
    // if direction == 1 (sell), select mostCompetitiveSellPrice c[0][1] and mostCompetitiveSellVolume c[1][1]
    component targetMux = MultiMux1(2);
    targetMux.c[0][0] <== mostCompetitiveBuyPrice;
    targetMux.c[0][1] <== mostCompetitiveSellPrice;
    targetMux.c[1][0] <== mostCompetitiveBuyVolume;
    targetMux.c[1][1] <== mostCompetitiveSellVolume;
    targetMux.s <== direction;

    signal M_Price <== targetMux.out[0];
    signal M_Volume <== targetMux.out[1];

    // BUY CHECK (Price < M_Price)
    component lessPrice = LessThan(252); // 1 if price < M_Price, 0 otherwise
    lessPrice.in[0] <== price;
    lessPrice.in[1] <== M_Price;

    // SELL CHECK (Price > M_Price)
    component greaterPrice = GreaterThan(252); // 1 if price > M_Price, 0 otherwise
    greaterPrice.in[0] <== price;
    greaterPrice.in[1] <== M_Price;

    // Select valid part: if Buy -> lessPrice, if Sell -> greaterPrice
    component firstCondition = MultiMux1(1);
    firstCondition.c[0][0] <== lessPrice.out;
    firstCondition.c[0][1] <== greaterPrice.out;
    firstCondition.s <== direction;

    // Check Equal Price (Shared for both directions)
    component equalPrice = IsEqual(); // 1 if price == M_Price, 0 otherwise
    equalPrice.in[0] <== price;
    equalPrice.in[1] <== M_Price;

    // Check Volume <= M_Volume (Shared for both directions)
    component greaterVolume = LessThan(252); // 1 if M_Volume < volume (i.e. volume > M_Volume), 0 otherwise
    greaterVolume.in[0] <== M_Volume;
    greaterVolume.in[1] <== volume;

    component volumeLTE = NOT(); // 1 if volume <= M_Volume, 0 otherwise
    volumeLTE.in <== greaterVolume.out;

    component secondCondition = AND(); // 1 if price == M_Price AND volume <= M_Volume, 0 otherwise
    secondCondition.a <== equalPrice.out;
    secondCondition.b <== volumeLTE.out;

    component valid = OR(); // 1 if firstCondition.out == 1 OR secondCondition.out == 1, 0 otherwise
    valid.a <== firstCondition.out[0];
    valid.b <== secondCondition.out;

    // Enforce overall condition
    valid.out === 1;
}

component main {public [ciphertext, nonce, mostCompetitiveBuyPrice, mostCompetitiveBuyVolume, mostCompetitiveSellPrice, mostCompetitiveSellVolume]} = OrderProof();
