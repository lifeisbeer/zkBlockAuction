# Compile Circuits:

- membership: `circom --r1cs --wasm --sym --inspect -o circuits/build/ circuits/membership.circom`
- order_reveal: `circom --r1cs --wasm --sym --inspect -o circuits/build/ circuits/order_reveal.circom`
- balance_update: `circom --r1cs --wasm --sym --inspect -o circuits/build/ circuits/balance_update.circom`
- order_proof: `circom --r1cs --wasm --sym --inspect -o circuits/build/ circuits/order_proof.circom`

# Groth16:

- membership: 
    - required key: PoT_13 (8k maxConstraints)
    - setup: `snarkjs groth16 setup circuits/build/membership.r1cs circuits/PoT/powersOfTau28_hez_final_13.ptau circuits/keys/membership_groth16_0000.zkey`
    - contribute: `snarkjs zkey contribute circuits/keys/membership_groth16_0000.zkey circuits/keys/membership_groth16.zkey --name="1st Contributor Name" -v`
    - smart contract: `snarkjs zkey export solidityverifier circuits/keys/membership_groth16.zkey contracts/verifiers/membership_groth16_verifier.sol`
- order_reveal:
    - required key: PoT_11 (2k maxConstraints)
    - setup: `snarkjs groth16 setup circuits/build/order_reveal.r1cs circuits/PoT/powersOfTau28_hez_final_11.ptau circuits/keys/order_reveal_groth16_0000.zkey`
    - contribute: `snarkjs zkey contribute circuits/keys/order_reveal_groth16_0000.zkey circuits/keys/order_reveal_groth16.zkey --name="1st Contributor Name" -v`
    - smart contract: `snarkjs zkey export solidityverifier circuits/keys/order_reveal_groth16.zkey contracts/verifiers/order_reveal_groth16_verifier.sol`
- balance_update:
    - required key: PoT_12 (4k maxConstraints)
    - setup: `snarkjs groth16 setup circuits/build/balance_update.r1cs circuits/PoT/powersOfTau28_hez_final_12.ptau circuits/keys/balance_update_groth16_0000.zkey`
    - contribute: `snarkjs zkey contribute circuits/keys/balance_update_groth16_0000.zkey circuits/keys/balance_update_groth16.zkey --name="1st Contributor Name" -v`
    - smart contract: `snarkjs zkey export solidityverifier circuits/keys/balance_update_groth16.zkey contracts/verifiers/balance_update_groth16_verifier.sol`
- order_proof: 
    - required key: PoT_11 (2k maxConstraints)
    - setup: `snarkjs groth16 setup circuits/build/order_proof.r1cs circuits/PoT/powersOfTau28_hez_final_11.ptau circuits/keys/order_proof_groth16_0000.zkey`
    - contribute: `snarkjs zkey contribute circuits/keys/order_proof_groth16_0000.zkey circuits/keys/order_proof_groth16.zkey --name="1st Contributor Name" -v`
    - smart contract: `snarkjs zkey export solidityverifier circuits/keys/order_proof_groth16.zkey contracts/verifiers/order_proof_groth16_verifier.sol`