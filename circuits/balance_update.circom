pragma circom 2.1.9;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/comparators.circom";
include "../node_modules/circomlib/circuits/gates.circom";
include "../node_modules/circomlib/circuits/mux1.circom";

/*
 * BalanceUpdate
 *
 * 1) Verifies that ciphertexts are the Poseidon encryption of the orders
 * 2) Verifies that the provided balances matches the balance commitments
 * 3) Verifies that the orders are more competitive than the least competitive orders
 * 4) Calculates the clearing price and trade volume based on the orders
 * 5) Updates the user's balance commitment
 *
 * Encryption scheme:
 *   state         = PoseidonEx([0, key, nonce], initialState = 0)  // 1 permutation
 *   ciphertext[i] = plaintext[i] + state.out[i + 1]                // i in [0, 3)
 *
 * Signals:
 *  Public Inputs:
 *   volume                          - the volume of the trade
 *   price                           - the price of the trade
 *   buyer_partialFill               - the partial fill of the buyer's order
 *   seller_partialFill              - the partial fill of the seller's order
 *   ciphertext_buyer[3]             — the encrypted order: [direction, price, volume]
 *   ciphertext_seller[3]            — the encrypted order: [direction, price, volume]
 *   nonce_buyer                     - unique per-encryption nonce
 *   nonce_seller                    - unique per-encryption nonce
 *   balanceCommitment_buyer         - the commitment to the user's balance (Poseidon(balanceSecret, cashBalance, stockBalance))
 *   balanceCommitment_seller        - the commitment to the user's balance (Poseidon(balanceSecret, cashBalance, stockBalance))
 *   leastCompetitiveBidPrice        - the least competitive bid price in the order book
 *   leastCompetitiveBidVolume       - the least competitive bid volume in the order book
 *   leastCompetitiveAskPrice        - the least competitive ask price in the order book
 *   leastCompetitiveAskVolume       - the least competitive ask volume in the order book
 *  Private Inputs:
 *   key_buyer                       — ECDH shared secret key (the symmetric key - a single field element)
 *   key_seller                      — ECDH shared secret key (the symmetric key - a single field element)
 *   plaintext_buyer[3]              — the order in the clear: [direction, price, volume]
 *   plaintext_seller[3]             — the order in the clear: [direction, price, volume]
 *   balanceSecret_buyer             — the user's secret for the balance commitment
 *   balanceSecret_seller            — the user's secret for the balance commitment
 *   cashBalance_buyer               — the user's cash balance
 *   cashBalance_seller              — the user's cash balance
 *   stockBalance_buyer              — the user's stock balance
 *   stockBalance_seller             — the user's stock balance
 *  Outputs:
 *   updatedBalanceCommitment_buyer  - the updated commitment to the user's balance (Poseidon(balanceSecret, cashBalance, stockBalance))
 *   updatedBalanceCommitment_seller - the updated commitment to the user's balance (Poseidon(balanceSecret, cashBalance, stockBalance))
 *   buyer_fullyFilled                - 1 if the buyer's order is fully filled, 0 otherwise
 *   seller_fullyFilled               - 1 if the seller's order is fully filled, 0 otherwise
 */
template BalanceUpdate() {

    // ── Public inputs ────────────────────────────────────────────────────────
    signal input volume;
    signal input price;
    signal input buyer_partialFill;
    signal input seller_partialFill;
    signal input ciphertext_buyer[3];
    signal input ciphertext_seller[3];
    signal input nonce_buyer;
    signal input nonce_seller;
    signal input balanceCommitment_buyer;
    signal input balanceCommitment_seller;
    signal input leastCompetitiveBidPrice;
    signal input leastCompetitiveBidVolume;
    signal input leastCompetitiveAskPrice;
    signal input leastCompetitiveAskVolume;

    // ── Private inputs ───────────────────────────────────────────────────────
    signal input key_buyer;
    signal input key_seller;
    signal input plaintext_buyer[3];
    signal input plaintext_seller[3];
    signal input balanceSecret_buyer;
    signal input balanceSecret_seller;
    signal input cashBalance_buyer;
    signal input cashBalance_seller;
    signal input stockBalance_buyer;
    signal input stockBalance_seller;

    // ── Outputs ────────────────────────────────────────────────────────────────
    signal output updatedBalanceCommitment_buyer;
    signal output updatedBalanceCommitment_seller;
    signal output buyer_fullyFilled;
    signal output seller_fullyFilled;

    // 1) Verify that ciphertexts are the Poseidon encryption of the orders
    
    //  1.1) Buyer order:
    // One Poseidon permutation over state = [0, key, nonce], requesting all
    // 4 output elements so out[1..3] can mask the 3 plaintext elements.
    component sponge_buyer = PoseidonEx(3, 4);
    sponge_buyer.initialState <== 0;
    sponge_buyer.inputs[0] <== 0; // spare "setup" slot, fixed to 0 but can be anything
    sponge_buyer.inputs[1] <== key_buyer;
    sponge_buyer.inputs[2] <== nonce_buyer;

    for (var i = 0; i < 3; i++) {
        // Enforce: ciphertext[i] == plaintext[i] + keystream[i]
        ciphertext_buyer[i] === plaintext_buyer[i] + sponge_buyer.out[i + 1];
    }

    //  1.2) Seller order:
    // One Poseidon permutation over state = [0, key, nonce], requesting all
    // 4 output elements so out[1..3] can mask the 3 plaintext elements.
    component sponge_seller = PoseidonEx(3, 4);
    sponge_seller.initialState <== 0;
    sponge_seller.inputs[0] <== 0; // spare "setup" slot, fixed to 0 but can be anything
    sponge_seller.inputs[1] <== key_seller;
    sponge_seller.inputs[2] <== nonce_seller;

    for (var i = 0; i < 3; i++) {
        // Enforce: ciphertext[i] == plaintext[i] + keystream[i]
        ciphertext_seller[i] === plaintext_seller[i] + sponge_seller.out[i + 1];
    }

    // 2) Verify that the provided balances matches the balance commitments

    // 2.1) Buyer balance commitment:
    component buyerBalanceCommitmentHasher = Poseidon(3);
    buyerBalanceCommitmentHasher.inputs[0] <== balanceSecret_buyer;
    buyerBalanceCommitmentHasher.inputs[1] <== cashBalance_buyer;
    buyerBalanceCommitmentHasher.inputs[2] <== stockBalance_buyer;
    // Enforce: balanceCommitment == Poseidon(balanceSecret, cashBalance, stockBalance)
    balanceCommitment_buyer === buyerBalanceCommitmentHasher.out;
    
    // 2.2) Seller balance commitment:
    // (Same as above, but for the seller)
    component sellerBalanceCommitmentHasher = Poseidon(3);
    sellerBalanceCommitmentHasher.inputs[0] <== balanceSecret_seller;
    sellerBalanceCommitmentHasher.inputs[1] <== cashBalance_seller;
    sellerBalanceCommitmentHasher.inputs[2] <== stockBalance_seller;
    // Enforce: sellerBalanceCommitment == Poseidon(balanceSecret, cashBalance, stockBalance)
    balanceCommitment_seller === sellerBalanceCommitmentHasher.out;

    // 3) Verify that the orders are more/equally competitive than the least competitive orders

    signal price_buyer <== plaintext_buyer[1];
    signal volume_buyer <== plaintext_buyer[2];
    signal price_seller <== plaintext_seller[1];
    signal volume_seller <== plaintext_seller[2];
    
    // 3.1) Buyer order competitiveness check:
    // Check if price > leastCompetitiveBidPrice OR price == leastCompetitiveAskPrice AND volume >= leastCompetitiveBidVolume
    // price > leastCompetitiveBidPrice check
    component buyerPriceCheck = GreaterThan(252); // 1 if price > leastCompetitiveBidPrice, 0 otherwise
    buyerPriceCheck.in[0] <== price_buyer; 
    buyerPriceCheck.in[1] <== leastCompetitiveBidPrice;
    // price == leastCompetitiveBidPrice check
    component buyerPriceEqualCheck = IsEqual(); // 1 if price == leastCompetitiveBidPrice, 0 otherwise
    buyerPriceEqualCheck.in[0] <== price_buyer; 
    buyerPriceEqualCheck.in[1] <== leastCompetitiveBidPrice;
    // volume < leastCompetitiveBidVolume check
    component buyerVolumeCheck = LessThan(252); // 1 if volume < leastCompetitiveBidVolume, 0 if volume >= leastCompetitiveBidVolume
    buyerVolumeCheck.in[0] <== volume_buyer;
    buyerVolumeCheck.in[1] <== leastCompetitiveBidVolume;
    component reverse = NOT(); // 1 if volume >= leastCompetitiveBidVolume, 0 if volume < leastCompetitiveBidVolume
    reverse.in <== buyerVolumeCheck.out;
    // Combine the checks: price == leastCompetitiveBidPrice AND volume >= leastCompetitiveBidVolume
    component buyerPriceAndVolumeCheck = AND(); // 1 if price == leastCompetitiveBidPrice AND volume >= leastCompetitiveBidVolume, 0 otherwise
    buyerPriceAndVolumeCheck.a <== buyerPriceEqualCheck.out;
    buyerPriceAndVolumeCheck.b <== reverse.out;
    // Combine the checks: price > leastCompetitiveBidPrice OR (price == leastCompetitiveBidPrice AND volume >= leastCompetitiveBidVolume)
    component buyerOrderCompetitivenessCheck = OR(); // 1 if price > leastCompetitiveBidPrice OR (price == leastCompetitiveBidPrice AND volume >= leastCompetitiveBidVolume), 0 otherwise
    buyerOrderCompetitivenessCheck.a <== buyerPriceCheck.out;
    buyerOrderCompetitivenessCheck.b <== buyerPriceAndVolumeCheck.out;

    // Enforce that the buyer's order is more/equally competitive than the least competitive bid
    buyerOrderCompetitivenessCheck.out === 1;

    // 3.2) Seller order competitiveness check:
    // Check if price < leastCompetitiveAskPrice OR price == leastCompetitiveAskPrice AND volume >= leastCompetitiveAskVolume
    // price < leastCompetitiveAskPrice check
    component sellerPriceCheck = LessThan(252); // 1 if price < leastCompetitiveAskPrice, 0 otherwise
    sellerPriceCheck.in[0] <== price_seller; 
    sellerPriceCheck.in[1] <== leastCompetitiveAskPrice;
    // price == leastCompetitiveAskPrice check
    component sellerPriceEqualCheck = IsEqual(); // 1 if price == leastCompetitiveAskPrice, 0 otherwise
    sellerPriceEqualCheck.in[0] <== price_seller; 
    sellerPriceEqualCheck.in[1] <== leastCompetitiveAskPrice;
    // volume < leastCompetitiveAskVolume check
    component sellerVolumeCheck = LessThan(252); // 1 if volume < leastCompetitiveAskVolume, 0 if volume >= leastCompetitiveAskVolume
    sellerVolumeCheck.in[0] <== volume_seller;
    sellerVolumeCheck.in[1] <== leastCompetitiveAskVolume;
    component reverseSeller = NOT(); // 1 if volume >= leastCompetitiveAskVolume, 0 if volume < leastCompetitiveAskVolume
    reverseSeller.in <== sellerVolumeCheck.out;
    // Combine the checks: price == leastCompetitiveAskPrice AND volume >= leastCompetitiveAskVolume
    component sellerPriceAndVolumeCheck = AND(); // 1 if price == leastCompetitiveAskPrice AND volume >= leastCompetitiveAskVolume, 0 otherwise
    sellerPriceAndVolumeCheck.a <== sellerPriceEqualCheck.out;
    sellerPriceAndVolumeCheck.b <== reverseSeller.out;
    // Combine the checks: price < leastCompetitiveAskPrice OR (price == leastCompetitiveAskPrice AND volume >= leastCompetitiveAskVolume)
    component sellerOrderCompetitivenessCheck = OR(); // 1 if price < leastCompetitiveAskPrice OR (price == leastCompetitiveAskPrice AND volume >= leastCompetitiveAskVolume), 0 otherwise
    sellerOrderCompetitivenessCheck.a <== sellerPriceCheck.out;
    sellerOrderCompetitivenessCheck.b <== sellerPriceAndVolumeCheck.out;

    // Enforce that the seller's order is more competitive than the least competitive ask
    sellerOrderCompetitivenessCheck.out === 1;
    
    // 4) Calculate the clearing price, trade volume, and check if fully filled

    component volumeCheck = LessThan(252); // 1 if volume_buyer < volume_seller, 0 otherwise
    volumeCheck.in[0] <== volume_buyer - buyer_partialFill;
    volumeCheck.in[1] <== volume_seller - seller_partialFill;
    component volumeMux = MultiMux1(1);
    volumeMux.c[0][0] <== volume_seller - seller_partialFill;
    volumeMux.c[0][1] <== volume_buyer - buyer_partialFill;
    volumeMux.s <== volumeCheck.out;

    volume === volumeMux.out[0];
    signal priceRemainder <== price_buyer + price_seller - 2 * price;
    priceRemainder * (priceRemainder - 1) === 0;
    2 * price + priceRemainder === price_buyer + price_seller;

    component buyerFullyFilledCheck = IsEqual();
    buyerFullyFilledCheck.in[0] <== volume_buyer - buyer_partialFill;
    buyerFullyFilledCheck.in[1] <== volume;
    buyer_fullyFilled <== buyerFullyFilledCheck.out;

    component sellerFullyFilledCheck = IsEqual();
    sellerFullyFilledCheck.in[0] <== volume_seller - seller_partialFill;
    sellerFullyFilledCheck.in[1] <== volume;
    seller_fullyFilled <== sellerFullyFilledCheck.out;

    // 5) Update the user's balance commitment based on the order details

    // 5.1) Buyer balance commitment update:
    component buyerBalanceCommitmentHasherUpdated = Poseidon(3);
    buyerBalanceCommitmentHasherUpdated.inputs[0] <== balanceSecret_buyer;
    buyerBalanceCommitmentHasherUpdated.inputs[1] <== cashBalance_buyer - (price * volume);
    buyerBalanceCommitmentHasherUpdated.inputs[2] <== stockBalance_buyer + volume;
    // Enforce: updatedBalanceCommitment == Poseidon(updatedBalanceSecret, updatedCashBalance, updatedStockBalance)
    updatedBalanceCommitment_buyer <== buyerBalanceCommitmentHasherUpdated.out;

    // 5.2) Seller balance commitment update:
    component sellerBalanceCommitmentHasherUpdated = Poseidon(3);
    sellerBalanceCommitmentHasherUpdated.inputs[0] <== balanceSecret_seller;
    sellerBalanceCommitmentHasherUpdated.inputs[1] <== cashBalance_seller + (price * volume);
    sellerBalanceCommitmentHasherUpdated.inputs[2] <== stockBalance_seller - volume;
    // Enforce: updatedBalanceCommitment == Poseidon(updatedBalanceSecret, updatedCashBalance, updatedStockBalance)
    updatedBalanceCommitment_seller <== sellerBalanceCommitmentHasherUpdated.out;
}

component main {public [
    volume, 
    price,
    buyer_partialFill,
    seller_partialFill,
    ciphertext_buyer, 
    ciphertext_seller, 
    nonce_buyer, 
    nonce_seller, 
    balanceCommitment_buyer, 
    balanceCommitment_seller, 
    leastCompetitiveBidPrice, 
    leastCompetitiveBidVolume, 
    leastCompetitiveAskPrice, 
    leastCompetitiveAskVolume
]} = BalanceUpdate();