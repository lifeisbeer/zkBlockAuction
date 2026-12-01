import { defineConfig } from "hardhat/config";
import hardhatContractSizer from '@solidstate/hardhat-contract-sizer';
import hardhatToolboxViemPlugin from "@nomicfoundation/hardhat-toolbox-viem";

export default defineConfig({
  solidity: {
    version: "0.8.28",
    settings: {
      optimizer: {
        enabled: true,
        runs: 1000, // Lower numbers optimize for deployment size, higher numbers optimize for runtime execution cost
      },
    },
  },
  // networks: {
  //   hardhat: {
  //     mining: {
  //       auto: false,
  //       interval: [1000, 2000]
  //     }
  //   }
  // },
  networks: {
    node: {
      type: "edr-simulated",
      allowUnlimitedContractSize: true,
      mining: {
        auto: false,
        interval: 1000,
      }
    }
  },
  plugins: [
    hardhatContractSizer,
    hardhatToolboxViemPlugin
  ],
  contractSizer: {
    alphaSort: true,
    runOnCompile: true,
    flat: true
  }
});
