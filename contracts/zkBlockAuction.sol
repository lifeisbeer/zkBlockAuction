// SPDX-License-Identifier: ISC
pragma solidity ^0.8.27;

// import {PoseidonT2} from "./poseidon-solidity/PoseidonT2.sol";
import {PoseidonT3} from "./poseidon-solidity/PoseidonT3.sol";
import {Groth16Verifier as MemberVerifier} from "./verifiers/membership_groth16_verifier.sol";
import {Groth16Verifier as RevealVerifier} from "./verifiers/order_reveal_groth16_verifier.sol";
import {Groth16Verifier as BalanceUpdateVerifier} from "./verifiers/balance_update_groth16_verifier.sol";
import {Groth16Verifier as OrderVerifier} from "./verifiers/order_proof_groth16_verifier.sol";

contract zkBlockAuction {

    uint8 internal constant MAX_TREE_DEPTH = 20; // Suitable for KYC use (2^20 = 1048576 credentials)
    uint256 internal constant SNARK_SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint8 internal constant ROOT_HISTORY_SIZE = 20;

    MemberVerifier private zkMemberVerifier; // zero-knowledge group membership proof verifier contract
    RevealVerifier private zkRevealVerifier; // zero-knowledge reveal proof verifier contract
    BalanceUpdateVerifier private zkBalanceUpdateVerifier; // zero-knowledge balance update proof verifier contract
    OrderVerifier private zkOrderProofVerifier; // zero-knowledge order proof verifier contract
    address public operator; // address of the protocol operator
    bytes32 public opPublicKey; // operator's public key in compressed form

    struct Application {
        uint256 userId; // hash of the user's secret
        uint256 balanceCommitment; // the user's balance commitment
    }
    mapping(address => Application) private applications; // list of applications, each is a hash of the user's secret
    mapping(uint256 => uint256) public balanceCommitments; // userId => Poseidon(balanceSecret, cash_balance, stock_balance)
    uint8 public treeDepth;
    uint256 public treeRoot;
    uint256 public numberOfLeaves;
    uint256 public nextLeafIndex;
    mapping(uint256 => uint256) public tree; // Merkle tree nodes (using uint256 indices)
    uint256[ROOT_HISTORY_SIZE] private _rootHistory;
    uint256 private rootHistoryIndex;
    mapping(uint256 => bool) public usedNullifiers;

    enum Phase { Reg, Trd, Rev, Cal, Res }
    Phase public phase;
    uint256 public stake; // amount each client needs to stake
    uint256 public expiration;
    uint256 public tradingDay; // number of trading days, starts at 1 and increments by 1 at the end of each trading day

    uint256 public leastCompetitiveSellPrice; // the least competitive sell price for the current trading day
    uint256 public leastCompetitiveSellAmount; // the least competitive sell amount for the current trading day
    uint256 public leastCompetitiveBuyPrice = 2**252 - 1; // the least competitive buy price for the current trading day
    uint256 public leastCompetitiveBuyAmount; // the least competitive buy amount for the current trading days
    uint256 public mostCompetitiveBuyPrice; // the most competitive unmatched buy price for the current trading day
    uint256 public mostCompetitiveBuyAmount; // the most competitive unmatched buy amount for the current trading day
    uint256 public mostCompetitiveSellPrice = 2**252 - 1; // the most competitive unmatched sell price for the current trading day
    uint256 public mostCompetitiveSellAmount; // the most competitive unmatched sell amount for the current trading day
    bool revealed = false; // whether the least competitive values have been revealed for the current trading day

    // Stores details about each order
    struct clientOrderDetails {
        bool registered;
        bool proven;
        uint256 nullifier;
        bytes32 publicKey;
        bytes32 commitment;
        uint256 nonce;
        uint256 userId; // only added during the reveal of the ciphertext
        uint256[3] ciphertext; // encrypted order details (direction, price, quantity)
        uint256 partialFill; // amount of the order that has been filled (used for partial fills)
    }
    mapping(uint256 => mapping(address => clientOrderDetails)) public dailyDetails; // trading day -> user address -> client/order details
    mapping(uint256 => mapping(bytes32 => bool)) public usedCommitments; // trading day -> commitment -> whether the commitment has been used
    address[] public registeredClients; // list of registered clients for the current trading day
    uint256 public clientNumber;
    uint256 public orderNum;
    uint256 public proofNum;

    // *** Events ***

    event NewApplication(address indexed applicant);
    event PhaseChanged(
        Phase indexed previousPhase, 
        Phase indexed newPhase, 
        uint256 indexed tradingDay
    );
    event MemberRegistered(
        address indexed applicant,
        uint256 indexed leaf, 
        uint256 leafIndex, 
        uint256 treeRoot
    );
    event MemberRevoked(
        uint256 indexed leafIndex, 
        uint256 treeRoot
    );
    event MatchRevealed(
        address indexed buyer,
        address indexed seller,
        uint256 indexed tradingDay,
        uint256 amount,
        uint256 price
    );
    event LeastCompetitiveRevealed(
        uint256 indexed tradingDay,
        uint256 buyPrice,
        uint256 buyAmount,
        uint256 sellPrice,
        uint256 sellAmount,
        uint256 mostCompetitiveBuyPrice,
        uint256 mostCompetitiveBuyAmount,
        uint256 mostCompetitiveSellPrice,
        uint256 mostCompetitiveSellAmount
    );
    event OrderProven(
        address indexed client, 
        uint256 indexed tradingDay
    );
    event ExecutionProven(uint256 indexed tradingDay);

    modifier onlyOperator() {
        require(msg.sender == operator, "Only the operator can call this.");
        _;
    }

    modifier phaseCheck(Phase requiredPhase) {
        require(phase == requiredPhase, "This function is not callable at this phase.");
        _;
    }

    modifier expirationCheck() {
        require(block.number >= expiration, "This function is not callable before expiration.");
        _;
    }

    modifier registeredCheck() {
        require(dailyDetails[tradingDay][msg.sender].registered, "This function is only callable by registered users.");
        _;
    }

    modifier commitmentCheck() {
        require(dailyDetails[tradingDay][msg.sender].commitment != 0, "This function is only callable by users who have committed an order.");
        _;
    }

    modifier uniqueCommitmentCheck(bytes32 commitment) {
        require(!usedCommitments[tradingDay][commitment], "This commitment has already been used.");
        _;
    }

    modifier scalarFieldCheck(uint256 value) {
        require(value < SNARK_SCALAR_FIELD, "Value must be < SNARK_SCALAR_FIELD");
        _;
    }

    // SEQUENCE: 0
    constructor(
        address memberVerifier, 
        address revealVerifier,
        address balanceUpdateVerifier,
        address orderVerifier, 
        uint8 depth,
        bytes32 publicKey,
        uint256 deposit
    ) {
        require(depth > 0 && depth <= MAX_TREE_DEPTH, "Invalid tree depth");
        
        operator = msg.sender;
        opPublicKey = publicKey;
        zkMemberVerifier = MemberVerifier(memberVerifier);
        zkRevealVerifier = RevealVerifier(revealVerifier);
        zkBalanceUpdateVerifier = BalanceUpdateVerifier(balanceUpdateVerifier);
        zkOrderProofVerifier = OrderVerifier(orderVerifier);

        treeDepth = depth;
        nextLeafIndex = 2 ** depth - 1; // Leaves start at index 2^depth - 1
        stake = deposit;
        
        tradingDay = 1;
        phase = Phase.Reg;
    }

    // *** Operator functions ***

    // SEQUENCE: 1
    function registerMember(address applicant) 
        external  
        onlyOperator 
        phaseCheck(Phase.Reg)
    {
        require(numberOfLeaves < 2 ** treeDepth, "The tree is full");
        require(applications[applicant].userId != 0, "No application found for this applicant");
        uint256 leafIndex = nextLeafIndex;
        _insertIntoTree(applications[applicant].userId);
        balanceCommitments[applications[applicant].userId] = applications[applicant].balanceCommitment;
        emit MemberRegistered(applicant, applications[applicant].userId, leafIndex, treeRoot);
        delete applications[applicant]; // remove the application after registration
    }

    // SEQUENCE: 1
    function denyApplication(address applicant) 
        external  
        onlyOperator 
        phaseCheck(Phase.Reg) 
    {
        delete applications[applicant];
    }

    // SEQUENCE: 1
    function revokeMember(uint256 leafIndex) 
        external  
        onlyOperator 
        phaseCheck(Phase.Reg) 
    {
        require(leafIndex >= 2 ** treeDepth - 1 && leafIndex < 2 ** (treeDepth + 1) - 1, "Invalid leaf index");
        require(tree[leafIndex] != 0, "The leaf is not in tree");
        _removeFromTree(leafIndex);
        emit MemberRevoked(leafIndex, treeRoot);
    }

    // SEQUENCE: 2
    function tradingPhase(
        uint256 time
    ) 
        external 
        onlyOperator 
        phaseCheck(Phase.Reg) 
        scalarFieldCheck(tradingDay) 
    {
        // change to trading phase
        phase = Phase.Trd;
        // set expiration time for trading day
        // trading time in blocks, 1 block is mined every ~12 seconds
        expiration = block.number + time;
        emit PhaseChanged(Phase.Reg, Phase.Trd, tradingDay);
    }

    // SEQUENCE: 3
    function revealPhase(uint256 time) 
        external 
        onlyOperator
        phaseCheck(Phase.Trd) 
        expirationCheck 
    {
        // change to reveal phase
        phase = Phase.Rev;
        // set expiration time
        expiration = block.number + time;
        emit PhaseChanged(Phase.Trd, Phase.Rev, tradingDay);
    }

    // SEQUENCE: 4
    function calcPhase() 
        external 
        onlyOperator 
        phaseCheck(Phase.Rev) 
        expirationCheck 
    {
        // change to calculation phase
        phase = Phase.Cal;
        emit PhaseChanged(Phase.Rev, Phase.Cal, tradingDay);
    }

    // SEQUENCE: 4
    function revealLeastCompetitiveValues(
        uint256 leastCompetitiveBuyPrice_,
        uint256 leastCompetitiveBuyAmount_,
        uint256 leastCompetitiveSellPrice_,
        uint256 leastCompetitiveSellAmount_,
        uint256 mostCompetitiveBuyPrice_,
        uint256 mostCompetitiveBuyAmount_,
        uint256 mostCompetitiveSellPrice_,
        uint256 mostCompetitiveSellAmount_
    ) 
        external 
        onlyOperator 
        phaseCheck(Phase.Cal)
    {
        // Enforce invariants:
        require(mostCompetitiveBuyPrice_ <= leastCompetitiveBuyPrice_, "M_bid must be <= L_bid");
        require(leastCompetitiveSellPrice_ <= mostCompetitiveSellPrice_, "L_ask must be <= M_ask");
        require(mostCompetitiveBuyPrice_ < mostCompetitiveSellPrice_, "M_bid must be < M_ask");

        // update prices and amounts
        leastCompetitiveBuyPrice = leastCompetitiveBuyPrice_;
        leastCompetitiveBuyAmount = leastCompetitiveBuyAmount_;
        leastCompetitiveSellPrice = leastCompetitiveSellPrice_;
        leastCompetitiveSellAmount = leastCompetitiveSellAmount_;
        mostCompetitiveBuyPrice = mostCompetitiveBuyPrice_;
        mostCompetitiveBuyAmount = mostCompetitiveBuyAmount_;
        mostCompetitiveSellPrice = mostCompetitiveSellPrice_;
        mostCompetitiveSellAmount = mostCompetitiveSellAmount_;

        revealed = true;

        emit LeastCompetitiveRevealed(
            tradingDay,
            leastCompetitiveBuyPrice,
            leastCompetitiveBuyAmount,
            leastCompetitiveSellPrice,
            leastCompetitiveSellAmount,
            mostCompetitiveBuyPrice,
            mostCompetitiveBuyAmount,
            mostCompetitiveSellPrice,
            mostCompetitiveSellAmount
        );
    }

    // SEQUENCE: 4
    function revealMatch(
        uint256 updatedBalanceCommitment_buyer,
        uint256 updatedBalanceCommitment_seller,
        uint256 buyer_fullyFilled,
        uint256 seller_fullyFilled,
        uint256 volume,
        uint256 price,
        address buyer,
        address seller,
        uint[2] calldata a,
        uint[2][2] calldata b,
        uint[2] calldata c
    ) 
        external 
        onlyOperator 
        phaseCheck(Phase.Cal)
        scalarFieldCheck(updatedBalanceCommitment_buyer)
        scalarFieldCheck(updatedBalanceCommitment_seller)
    {
        // check that the least competitive values have been revealed
        require(revealed, "Least competitive values have not been revealed yet.");

        // check that two different clients were provided
        require(buyer != seller, "Buyer and Seller must not be the same.");
        
        // check if buyer has provided all details, check if ciphertext exists
        require(dailyDetails[tradingDay][buyer].ciphertext[0] != 0, "No ciphertext provided by this buyer.");
    
        // check if seller has provided all details, check if ciphertext exists
        require(dailyDetails[tradingDay][seller].ciphertext[0] != 0, "No ciphertext provided by this seller.");

        uint[22] memory publicInputs;
        publicInputs[0] = updatedBalanceCommitment_buyer;
        publicInputs[1] = updatedBalanceCommitment_seller;
        publicInputs[2] = buyer_fullyFilled;
        publicInputs[3] = seller_fullyFilled;
        publicInputs[4] = volume;
        publicInputs[5] = price;
        publicInputs[6] = dailyDetails[tradingDay][buyer].partialFill;
        publicInputs[7] = dailyDetails[tradingDay][seller].partialFill;
        publicInputs[8] = dailyDetails[tradingDay][buyer].ciphertext[0];
        publicInputs[9] = dailyDetails[tradingDay][buyer].ciphertext[1];
        publicInputs[10] = dailyDetails[tradingDay][buyer].ciphertext[2];
        publicInputs[11] = dailyDetails[tradingDay][seller].ciphertext[0];
        publicInputs[12] = dailyDetails[tradingDay][seller].ciphertext[1];
        publicInputs[13] = dailyDetails[tradingDay][seller].ciphertext[2];
        publicInputs[14] = dailyDetails[tradingDay][buyer].nonce;
        publicInputs[15] = dailyDetails[tradingDay][seller].nonce;
        publicInputs[16] = balanceCommitments[dailyDetails[tradingDay][buyer].userId];
        publicInputs[17] = balanceCommitments[dailyDetails[tradingDay][seller].userId];
        publicInputs[18] = leastCompetitiveBuyPrice;
        publicInputs[19] = leastCompetitiveBuyAmount;
        publicInputs[20] = leastCompetitiveSellPrice;
        publicInputs[21] = leastCompetitiveSellAmount;

        require(
            zkBalanceUpdateVerifier.verifyProof(a, b, c, publicInputs),
            "Invalid proof"
        );

        balanceCommitments[dailyDetails[tradingDay][buyer].userId] = updatedBalanceCommitment_buyer;
        balanceCommitments[dailyDetails[tradingDay][seller].userId] = updatedBalanceCommitment_seller;

        dailyDetails[tradingDay][buyer].partialFill += volume;
        dailyDetails[tradingDay][seller].partialFill += volume;

        if (buyer_fullyFilled == 1 && !dailyDetails[tradingDay][buyer].proven) {
            dailyDetails[tradingDay][buyer].proven = true;
            proofNum += 1;
            emit OrderProven(buyer, tradingDay);
        }
        if (seller_fullyFilled == 1 && !dailyDetails[tradingDay][seller].proven) {
            dailyDetails[tradingDay][seller].proven = true;
            proofNum += 1;
            emit OrderProven(seller, tradingDay);
        }

        emit MatchRevealed(buyer, seller, tradingDay, volume, price);
    }

    // SEQUENCE: 5
    function resPhase(uint256 time) 
        external 
        onlyOperator 
        phaseCheck(Phase.Cal) 
    {
        // change to results phase
        phase = Phase.Res;
        // set expiration time
        expiration = block.number + time;
        emit PhaseChanged(Phase.Cal, Phase.Res, tradingDay);
    }

    // SEQUENCE: 5
    // for each client whose order was not executed, a ZKP is provided that shows their order was not competitive enough to be executed. This should:
    //  1. Not reveal any information about the order itself (direction, price, quantity)
    //  2. Check if the order was buy or sell, 
    //      if it was buy, check if the price was lower than the lowest sell price,
    //      if it was sell, check if the price was higher than the highest buy price
    function proveOrder(
        address client,
        uint[2] calldata a,
        uint[2][2] calldata b,
        uint[2] calldata c
    ) 
        external 
        onlyOperator 
        phaseCheck(Phase.Res) 
    {
        require(!dailyDetails[tradingDay][client].proven, "Order already proven.");

        uint[8] memory publicInputs;
        publicInputs[0] = dailyDetails[tradingDay][client].ciphertext[0];
        publicInputs[1] = dailyDetails[tradingDay][client].ciphertext[1];
        publicInputs[2] = dailyDetails[tradingDay][client].ciphertext[2];
        publicInputs[3] = dailyDetails[tradingDay][client].nonce;
        publicInputs[4] = mostCompetitiveBuyPrice;
        publicInputs[5] = mostCompetitiveBuyAmount;
        publicInputs[6] = mostCompetitiveSellPrice;
        publicInputs[7] = mostCompetitiveSellAmount;

        require(
            zkOrderProofVerifier.verifyProof(a, b, c, publicInputs),
            "Invalid proof"
        );

        // Mark the client's order as proven
        dailyDetails[tradingDay][client].proven = true;
        proofNum += 1; 

        emit OrderProven(client, tradingDay);
    }

    // SEQUENCE: 5
    function proveExecution()
        external 
        onlyOperator 
        phaseCheck(Phase.Res)
    {
        // The execution for a trading day is completely proven when all order are either revealed or proven not to be competitive
        require(orderNum == proofNum, "Not enough proofs");
        emit ExecutionProven(tradingDay);
    }

    // SEQUENCE: 6 (SEQUENCE: 1)
    function regPhase() 
        external 
        onlyOperator 
        phaseCheck(Phase.Res) 
        expirationCheck 
    {
        require(orderNum == proofNum, "Proof of complete execution required before the starting of a new trading day.");
        // increment trading day
        tradingDay += 1;
        // change to the registration phase
        phase = Phase.Reg;
        // reset variables
        clientNumber = 0;
        leastCompetitiveSellPrice = 0;
        leastCompetitiveSellAmount = 0;
        leastCompetitiveBuyPrice = 2**252 - 1;
        leastCompetitiveBuyAmount = 0;
        mostCompetitiveBuyPrice = 0;
        mostCompetitiveBuyAmount = 0;
        mostCompetitiveSellPrice = 2**252 - 1;
        mostCompetitiveSellAmount = 0;
        revealed = false;
        orderNum = 0;
        proofNum = 0;
        stake = 0;
        expiration = 0;
        delete registeredClients;
        emit PhaseChanged(Phase.Res, Phase.Reg, tradingDay);
    }

    // *** Helper/utility functions ***

    function isKnownRoot(uint256 root) 
        public 
        view 
        returns (bool) 
    {
        for (uint256 i = 0; i < ROOT_HISTORY_SIZE; ++i) {
            if (_rootHistory[i] == root) {
                return true;
            }
        }
        return false;
    }

    // SEQUENCE: 2
    // Returns the Merkle proof (sibling values + left/right directions) for a leaf index:
    // pathIndices[i] == 0 means the node at that level is the left child, 1 means right child.
    function getMerkleProof(uint256 leafIndex)
        external
        view
        returns (
            uint256[] memory, 
            uint8[] memory
        )
    {
        require(leafIndex >= 2 ** treeDepth - 1 && leafIndex < 2 ** (treeDepth + 1) - 1, "Invalid leaf index");

        uint8 depth = treeDepth;
        uint256[] memory pathElements = new uint256[](depth);
        uint8[] memory pathIndices = new uint8[](depth);

        uint256 index = leafIndex;
        uint8 l = depth;

        for (uint256 i = 0; i < depth; ++i) {
            if (index % 2 == 0) {
                // right child: sibling is the left neighbour
                pathElements[i] = tree[index - 1];
                pathIndices[i] = 1;
            } else {
                // left child: sibling is the right neighbour
                pathElements[i] = tree[index + 1];
                pathIndices[i] = 0;
            }

            if (i < depth - 1) {
                index = _parentIndex(index, l);
                l -= 1;
            }
        }

        return (pathElements, pathIndices);
    }

    // SEQUENCE: 4
    function getClientOrderDetails(
        uint256 dayId, 
        address client
    ) 
        external 
        view 
        returns (clientOrderDetails memory) 
    {
        return dailyDetails[dayId][client];
    }

    function _insertIntoTree(uint256 leaf) internal {
        _updateTreeNode(nextLeafIndex, leaf);
        numberOfLeaves += 1;
        nextLeafIndex += 1;
    }

    function _removeFromTree(uint256 leafIndex) internal {
        _updateTreeNode(leafIndex, 0);
    }

    // Computes the index of the parent of `index`, where `levelWidth` is the number of
    // levels remaining between `index` and the leaf level.
    function _parentIndex(
        uint256 index, 
        uint8 levelWidth
    )
        internal 
        pure 
        returns (uint256) 
    {
        return (index - (2 ** levelWidth - 1)) / 2 + (2 ** (levelWidth - 1) - 1);
    }

    function _updateTreeNode(
        uint256 leafIndex, 
        uint256 newLeaf
    ) 
        internal 
    {
        uint256 hash = newLeaf;
        uint8 depth = treeDepth;
        uint8 l = depth;
        uint256 index = leafIndex;

        // Compute path indices and update tree in single pass
        for (uint256 i = 0; i < depth; ++i) {
            tree[index] = hash;

            if (index % 2 == 0) {
                // Right child: hash with left sibling
                hash = PoseidonT3.hash([tree[index - 1], tree[index]]);
            } else {
                // Left child: hash with right sibling
                hash = PoseidonT3.hash([tree[index], tree[index + 1]]);
            }

            // Compute next index in path
            if (i < depth - 1) {
                index = _parentIndex(index, l);
                l -= 1;
            }
        }

        treeRoot = hash;

        // Update root history
        _rootHistory[rootHistoryIndex] = hash;
        rootHistoryIndex = (rootHistoryIndex + 1) % ROOT_HISTORY_SIZE;
    }

    function _isVerified(address user) 
        internal 
        view 
        returns (bool) 
    {
        return dailyDetails[tradingDay][user].registered;
    }

    // *** Client functions ***

    // SEQUENCE: 1
    function submitApplication(uint256 userID, uint256 balanceCommitment) 
        external 
        phaseCheck(Phase.Reg) 
        scalarFieldCheck(userID) 
        scalarFieldCheck(balanceCommitment)
    {
        require(userID > 0, "The leaf must be > 0");
        applications[msg.sender].userId = userID;
        applications[msg.sender].balanceCommitment = balanceCommitment;
        emit NewApplication(msg.sender);
    }

    // SEQUENCE: 2
    function proveKYC(
        uint[2] calldata a,
        uint[2][2] calldata b,
        uint[2] calldata c,
        bytes32 publicKey,
        uint256 merkleRoot,
        uint256 nullifier
    )
        external 
        phaseCheck(Phase.Trd) 
        scalarFieldCheck(merkleRoot) 
        scalarFieldCheck(nullifier) 
    {
        require(isKnownRoot(merkleRoot), "Unknown or expired Merkle root");
        require(!usedNullifiers[nullifier], "Nullifier already used");

        uint[4] memory publicInputs;
        publicInputs[0] = merkleRoot;
        publicInputs[1] = nullifier; // nullifier = poseidon(secret, tradingDay, address)
        publicInputs[2] = tradingDay;
        publicInputs[3] = uint256(uint160(msg.sender)); // address of the user

        require(
            zkMemberVerifier.verifyProof(a, b, c, publicInputs),
            "Invalid proof"
        );

        // mark nullifier as used
        usedNullifiers[nullifier] = true;
        // add client
        dailyDetails[tradingDay][msg.sender].registered = true;
        dailyDetails[tradingDay][msg.sender].nullifier = nullifier;
        dailyDetails[tradingDay][msg.sender].publicKey = publicKey;
        
        registeredClients.push(msg.sender);
        clientNumber += 1;
    }

    // SEQUENCE: 2
    function commitOrder(bytes32 hashedOrder) 
        external 
        payable 
        phaseCheck(Phase.Trd) 
        registeredCheck 
        uniqueCommitmentCheck(hashedOrder)
    {
        // check if enough collateral is provided
        require(msg.value >= stake, "Please provide enough collateral.");
        // check if commitment exists
        require(dailyDetails[tradingDay][msg.sender].commitment == 0, "Order already committed.");
        // add commitment
        dailyDetails[tradingDay][msg.sender].commitment = hashedOrder;
        // mark commitment as used
        usedCommitments[tradingDay][hashedOrder] = true;
        // add nonce, initially 0 but as an order can be deleted and re-added, incremented each time
        dailyDetails[tradingDay][msg.sender].nonce += 1;
        require(dailyDetails[tradingDay][msg.sender].nonce < SNARK_SCALAR_FIELD, "Nonce limit reached (must be < SNARK_SCALAR_FIELD)");
    }

    // SEQUENCE: 2
    function cancelOrder() 
        external 
        phaseCheck(Phase.Trd) 
        registeredCheck 
        commitmentCheck 
    {
        // delete commitment
        delete dailyDetails[tradingDay][msg.sender].commitment;
        // return collateral
        (bool success,) = msg.sender.call{value: stake}("");
        require(success, "Collateral return failed");
    }

    // SEQUENCE: 2
    function changeOrder(bytes32 hashedOrder) 
        external 
        phaseCheck(Phase.Trd) 
        registeredCheck 
        commitmentCheck
        uniqueCommitmentCheck(hashedOrder) 
    {
        // change the commitment
        dailyDetails[tradingDay][msg.sender].commitment = hashedOrder;
        // mark commitment as used
        usedCommitments[tradingDay][hashedOrder] = true;
        // change the nonce
        dailyDetails[tradingDay][msg.sender].nonce += 1;
        require(dailyDetails[tradingDay][msg.sender].nonce < SNARK_SCALAR_FIELD, "Nonce limit reached (must be < SNARK_SCALAR_FIELD)");
    }
    
    // SEQUENCE: 3
    function revealOrder(
        uint[2] calldata a,
        uint[2][2] calldata b,
        uint[2] calldata c,
        uint256[3] memory ciphertext,
        uint256 userId
    ) 
        external 
        phaseCheck(Phase.Rev) 
        registeredCheck 
        commitmentCheck 
        scalarFieldCheck(ciphertext[0])
        scalarFieldCheck(ciphertext[1])
        scalarFieldCheck(ciphertext[2])
    {
        // check if ciphertext exists
        require(dailyDetails[tradingDay][msg.sender].ciphertext[0] == 0, "Ciphertext already revealed.");
        // check that the ciphertext matches the commitment
        // require(PoseidonT2.hash([ciphertext]) == dailyDetails[tradingDay][msg.sender].commitment, "Ciphertext does not match commitment.");
        require(keccak256(abi.encode(ciphertext)) == dailyDetails[tradingDay][msg.sender].commitment, "Ciphertext does not match commitment.");

        uint[8] memory publicInputs;
        publicInputs[0] = ciphertext[0];
        publicInputs[1] = ciphertext[1];
        publicInputs[2] = ciphertext[2];
        publicInputs[3] = dailyDetails[tradingDay][msg.sender].nonce;
        publicInputs[4] = userId;
        publicInputs[5] = balanceCommitments[userId];
        publicInputs[6] = dailyDetails[tradingDay][msg.sender].nullifier;
        publicInputs[7] = tradingDay;

        require(
            zkRevealVerifier.verifyProof(a, b, c, publicInputs),
            "Invalid proof"
        );

        // increment order number
        orderNum += 1;

        // add userId
        dailyDetails[tradingDay][msg.sender].userId = userId;
        // add ciphertext
        dailyDetails[tradingDay][msg.sender].ciphertext = ciphertext;
        
        // return deposit
        (bool success, ) = msg.sender.call{value: stake}("");
        require(success, "Deposit transfer failed.");
    }
}
