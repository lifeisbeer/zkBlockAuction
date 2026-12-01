// SPDX-License-Identifier: GPL-3.0
/*
    Copyright 2021 0KIMS association.

    This file is generated with [snarkJS](https://github.com/iden3/snarkjs).

    snarkJS is a free software: you can redistribute it and/or modify it
    under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    snarkJS is distributed in the hope that it will be useful, but WITHOUT
    ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public
    License for more details.

    You should have received a copy of the GNU General Public License
    along with snarkJS. If not, see <https://www.gnu.org/licenses/>.
*/

pragma solidity >=0.7.0 <0.9.0;

contract Groth16Verifier {
    // Scalar field size
    uint256 constant r    = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    // Base field size
    uint256 constant q   = 21888242871839275222246405745257275088696311157297823662689037894645226208583;

    // Verification Key data
    uint256 constant alphax  = 20491192805390485299153009773594534940189261866228447918068658471970481763042;
    uint256 constant alphay  = 9383485363053290200918347156157836566562967994039712273449902621266178545958;
    uint256 constant betax1  = 4252822878758300859123897981450591353533073413197771768651442665752259397132;
    uint256 constant betax2  = 6375614351688725206403948262868962793625744043794305715222011528459656738731;
    uint256 constant betay1  = 21847035105528745403288232691147584728191162732299865338377159692350059136679;
    uint256 constant betay2  = 10505242626370262277552901082094356697409835680220590971873171140371331206856;
    uint256 constant gammax1 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 constant gammax2 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 constant gammay1 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 constant gammay2 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;
    uint256 constant deltax1 = 15262907483254578657083753892895960759409422162378935468952482393197949407950;
    uint256 constant deltax2 = 9119400315268733310196318812209882455823581319059050063144261712796559420135;
    uint256 constant deltay1 = 3865946165845427045184903517088683441038508064048407747001985555885400265793;
    uint256 constant deltay2 = 8481538938784017043174037931918742406205401089286311642220596946104794580338;

    
    uint256 constant IC0x = 1487799210356612978527056989311698360842896999019374287312674734809474047552;
    uint256 constant IC0y = 6839627060239191437101444861988551325829741802832799093596866879010562914676;
    
    uint256 constant IC1x = 5594411080575337563952094739502676864537535779019921092237660488487764815010;
    uint256 constant IC1y = 6664389984812586363559967334377339711413705570982707181541557925338003688923;
    
    uint256 constant IC2x = 17472678362225445362927266859346689822841182744239620838614442447615787468215;
    uint256 constant IC2y = 11606198159190513942032204542462105893407530763595182533839531820201671983453;
    
    uint256 constant IC3x = 21020626017475188488566152407864491011389540208986886368528505339878196654314;
    uint256 constant IC3y = 8147760612519329255405276154538054814827833065769597251769716155519993475607;
    
    uint256 constant IC4x = 9015237090199005177060605095105331569536261985471427154792998274061263573185;
    uint256 constant IC4y = 511235095931109266416142563343418768718848317963578217212329672815113172599;
    
    uint256 constant IC5x = 5183691272541448218638008435176607447861764536990268650276027211476361434872;
    uint256 constant IC5y = 19587801128358613801831468152564394754144246774138821277522682299016420676822;
    
    uint256 constant IC6x = 14346614751725500691701752730079326911039122822364844753208905457951643234915;
    uint256 constant IC6y = 17515434218016195655121616967437462119773276781101995837593885769108356963605;
    
    uint256 constant IC7x = 17126087081852199341596623108230580206302873957992688724367540449994020944456;
    uint256 constant IC7y = 19107819985338607364965276795844554014849804421738757963217067899776932305345;
    
    uint256 constant IC8x = 6909204480630360049066871023464695010402482942129219969733369134432179998390;
    uint256 constant IC8y = 13885278452864017235668150181218935072183156452032021845358314704500142947533;
    
    uint256 constant IC9x = 12398463439752879982421365405891969199461268132949319023776533698579428614039;
    uint256 constant IC9y = 6452154179084807713372869221080091934700862463696133734610166176896393393464;
    
    uint256 constant IC10x = 5156613290119470118251706860999249659569531861379643475192025476883703903837;
    uint256 constant IC10y = 5206122110495355562419688034395327777616510908348509762551915866236170734667;
    
    uint256 constant IC11x = 9436484633134572167859852591674983503168211649440371122068784269235660490059;
    uint256 constant IC11y = 21722105413806055247484291374654328153863650327349031914128619851630172981055;
    
    uint256 constant IC12x = 3971038313781410694968470321152867193442088200350044915189477690939857670450;
    uint256 constant IC12y = 2090472280628528288390142727324188706610600543778076794048650065970313783272;
    
    uint256 constant IC13x = 12298469408506784693970286738804596480044358240916487370992378336290280681123;
    uint256 constant IC13y = 2875780976620539332427650352934728569048007705024585128247559105235495774831;
    
    uint256 constant IC14x = 568020993375029593912957319541974387253380677108159282855733755206663776696;
    uint256 constant IC14y = 4093965179161374906580107045707034243909189310516826169003942192243743819489;
    
    uint256 constant IC15x = 19554612748893995013197032324106140011495437959793695071821749513888506495943;
    uint256 constant IC15y = 12864421345226141328788394675944451347643584025026099509381868937243850050732;
    
    uint256 constant IC16x = 7493079915437845733164518038160042633599840500451402407472419869280261196327;
    uint256 constant IC16y = 19653946093791729535522030371959702117391666893851913427148484802371978935332;
    
    uint256 constant IC17x = 8805056784310240554328754528016955057502114083534311201964946421064109525312;
    uint256 constant IC17y = 2948103883980490127414804953294221127975507402522476448475874416766785887097;
    
    uint256 constant IC18x = 15429372467090793843065792791410096904753899551402894347734142051265502872597;
    uint256 constant IC18y = 10898276022553465551082184738520308479490956715944578670509999965426029492086;
    
    uint256 constant IC19x = 12634323188520627028918184039933740395077808461298498455196876998644016608513;
    uint256 constant IC19y = 2503514243453917270267134147594253225294422948422030650418606493295324518649;
    
    uint256 constant IC20x = 5926724954262815859797061226178917976785531810442622417605301461020065449266;
    uint256 constant IC20y = 13377545677806365550103251971612343279528551400248696597396922510951089758077;
    
    uint256 constant IC21x = 10366030391883298240788945696098511649892395330491349746712618781237883544770;
    uint256 constant IC21y = 3805498166685254133413551175618956467453124584517297809874320504794360301823;
    
    uint256 constant IC22x = 9922080629834184850407915928415781782279354804739410565826392077069146604477;
    uint256 constant IC22y = 12817972909317302592878239524776502129598049549174611420897696658910015668735;
    
 
    // Memory data
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;

    uint16 constant pLastMem = 896;

    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, uint[2] calldata _pC, uint[22] calldata _pubSignals) public view returns (bool) {
        assembly {
            function checkField(v) {
                if iszero(lt(v, r)) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }
            
            // G1 function to multiply a G1 value(x,y) to value in an address
            function g1_mulAccC(pR, x, y, s) {
                let success
                let mIn := mload(0x40)
                mstore(mIn, x)
                mstore(add(mIn, 32), y)
                mstore(add(mIn, 64), s)

                success := staticcall(sub(gas(), 2000), 7, mIn, 96, mIn, 64)

                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }

                mstore(add(mIn, 64), mload(pR))
                mstore(add(mIn, 96), mload(add(pR, 32)))

                success := staticcall(sub(gas(), 2000), 6, mIn, 128, pR, 64)

                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }

            function checkPairing(pA, pB, pC, pubSignals, pMem) -> isOk {
                let _pPairing := add(pMem, pPairing)
                let _pVk := add(pMem, pVk)

                mstore(_pVk, IC0x)
                mstore(add(_pVk, 32), IC0y)

                // Compute the linear combination vk_x
                
                g1_mulAccC(_pVk, IC1x, IC1y, calldataload(add(pubSignals, 0)))
                
                g1_mulAccC(_pVk, IC2x, IC2y, calldataload(add(pubSignals, 32)))
                
                g1_mulAccC(_pVk, IC3x, IC3y, calldataload(add(pubSignals, 64)))
                
                g1_mulAccC(_pVk, IC4x, IC4y, calldataload(add(pubSignals, 96)))
                
                g1_mulAccC(_pVk, IC5x, IC5y, calldataload(add(pubSignals, 128)))
                
                g1_mulAccC(_pVk, IC6x, IC6y, calldataload(add(pubSignals, 160)))
                
                g1_mulAccC(_pVk, IC7x, IC7y, calldataload(add(pubSignals, 192)))
                
                g1_mulAccC(_pVk, IC8x, IC8y, calldataload(add(pubSignals, 224)))
                
                g1_mulAccC(_pVk, IC9x, IC9y, calldataload(add(pubSignals, 256)))
                
                g1_mulAccC(_pVk, IC10x, IC10y, calldataload(add(pubSignals, 288)))
                
                g1_mulAccC(_pVk, IC11x, IC11y, calldataload(add(pubSignals, 320)))
                
                g1_mulAccC(_pVk, IC12x, IC12y, calldataload(add(pubSignals, 352)))
                
                g1_mulAccC(_pVk, IC13x, IC13y, calldataload(add(pubSignals, 384)))
                
                g1_mulAccC(_pVk, IC14x, IC14y, calldataload(add(pubSignals, 416)))
                
                g1_mulAccC(_pVk, IC15x, IC15y, calldataload(add(pubSignals, 448)))
                
                g1_mulAccC(_pVk, IC16x, IC16y, calldataload(add(pubSignals, 480)))
                
                g1_mulAccC(_pVk, IC17x, IC17y, calldataload(add(pubSignals, 512)))
                
                g1_mulAccC(_pVk, IC18x, IC18y, calldataload(add(pubSignals, 544)))
                
                g1_mulAccC(_pVk, IC19x, IC19y, calldataload(add(pubSignals, 576)))
                
                g1_mulAccC(_pVk, IC20x, IC20y, calldataload(add(pubSignals, 608)))
                
                g1_mulAccC(_pVk, IC21x, IC21y, calldataload(add(pubSignals, 640)))
                
                g1_mulAccC(_pVk, IC22x, IC22y, calldataload(add(pubSignals, 672)))
                

                // -A
                mstore(_pPairing, calldataload(pA))
                mstore(add(_pPairing, 32), mod(sub(q, calldataload(add(pA, 32))), q))

                // B
                mstore(add(_pPairing, 64), calldataload(pB))
                mstore(add(_pPairing, 96), calldataload(add(pB, 32)))
                mstore(add(_pPairing, 128), calldataload(add(pB, 64)))
                mstore(add(_pPairing, 160), calldataload(add(pB, 96)))

                // alpha1
                mstore(add(_pPairing, 192), alphax)
                mstore(add(_pPairing, 224), alphay)

                // beta2
                mstore(add(_pPairing, 256), betax1)
                mstore(add(_pPairing, 288), betax2)
                mstore(add(_pPairing, 320), betay1)
                mstore(add(_pPairing, 352), betay2)

                // vk_x
                mstore(add(_pPairing, 384), mload(add(pMem, pVk)))
                mstore(add(_pPairing, 416), mload(add(pMem, add(pVk, 32))))


                // gamma2
                mstore(add(_pPairing, 448), gammax1)
                mstore(add(_pPairing, 480), gammax2)
                mstore(add(_pPairing, 512), gammay1)
                mstore(add(_pPairing, 544), gammay2)

                // C
                mstore(add(_pPairing, 576), calldataload(pC))
                mstore(add(_pPairing, 608), calldataload(add(pC, 32)))

                // delta2
                mstore(add(_pPairing, 640), deltax1)
                mstore(add(_pPairing, 672), deltax2)
                mstore(add(_pPairing, 704), deltay1)
                mstore(add(_pPairing, 736), deltay2)


                let success := staticcall(sub(gas(), 2000), 8, _pPairing, 768, _pPairing, 0x20)

                isOk := and(success, mload(_pPairing))
            }

            let pMem := mload(0x40)
            mstore(0x40, add(pMem, pLastMem))

            // Validate that all evaluations ∈ F
            
            checkField(calldataload(add(_pubSignals, 0)))
            
            checkField(calldataload(add(_pubSignals, 32)))
            
            checkField(calldataload(add(_pubSignals, 64)))
            
            checkField(calldataload(add(_pubSignals, 96)))
            
            checkField(calldataload(add(_pubSignals, 128)))
            
            checkField(calldataload(add(_pubSignals, 160)))
            
            checkField(calldataload(add(_pubSignals, 192)))
            
            checkField(calldataload(add(_pubSignals, 224)))
            
            checkField(calldataload(add(_pubSignals, 256)))
            
            checkField(calldataload(add(_pubSignals, 288)))
            
            checkField(calldataload(add(_pubSignals, 320)))
            
            checkField(calldataload(add(_pubSignals, 352)))
            
            checkField(calldataload(add(_pubSignals, 384)))
            
            checkField(calldataload(add(_pubSignals, 416)))
            
            checkField(calldataload(add(_pubSignals, 448)))
            
            checkField(calldataload(add(_pubSignals, 480)))
            
            checkField(calldataload(add(_pubSignals, 512)))
            
            checkField(calldataload(add(_pubSignals, 544)))
            
            checkField(calldataload(add(_pubSignals, 576)))
            
            checkField(calldataload(add(_pubSignals, 608)))
            
            checkField(calldataload(add(_pubSignals, 640)))
            
            checkField(calldataload(add(_pubSignals, 672)))
            

            // Validate all evaluations
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
             return(0, 0x20)
         }
     }
 }
