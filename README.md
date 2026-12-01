# Ochain

Fast EVM sidechain anchored on the Obyte DAG with BFT Block Producers, peer batch archives, GBYTE governance (`contracts/governance.oscript`), and permissionless censorship escape.

## Live Testnet (`chain_id = 424242`)

- Gateway / Faucet: `https://159.69.183.117:8443/`
- Speed Demo: `https://159.69.183.117:8443/#demo`
- JSON-RPC: `https://159.69.183.117:8443/rpc`
- Blockscout: `https://159.69.183.117:8444`
- Governance AA: `4ORJHY3BT2GTQDJNS4TWRODKWJXJXOEI`
- Genesis Hash: `0x11c3753bb16b5ba11624b95c3b3abe533e4413352c9d1b7f1790e49aa39e8948`
- `StepperGame`: `0xa7fbb7b8d773bed7490713910d1ee740f851783e` (block `#1`, tx `0x41972cc385518077b466399f79f3b2de5d4401ce8637ed9e58cd6dc376367fd5`)

## Local Docker

```sh
docker compose up -d --build --wait   # http://127.0.0.1:8545/ (/health, /rpc)
docker compose ps
docker compose down
```

## Setup & Build

Requires Node.js `^22.18.0 || >=24.0.0`.

```sh
npm install
./scripts/bootstrap.sh
./scripts/cargo.sh build --release --bin ochain-node

# Offline rebuild after bootstrap
./scripts/cargo.sh build --offline --release --bin ochain-node
```

## Tests

```sh
./scripts/cargo.sh test --offline --workspace
npm run test:unit
npm run test:aa
npm run test:e2e
OCHAIN_GATEWAY_BIN=./target/release/ochain-node npm run test:browser
npm test
```

## Cluster CLI

Env tokens (32–512 printable non-space ASCII): `BRIDGE_MUTATION_TOKEN` (bridge, BPs, and any validator using `--enable-peasant` or `OCHAIN_FORCE_SUBMIT_TOKEN`), `BRIDGE_READ_TOKEN` (bridge + read-only validators), `OCHAIN_FORCE_SUBMIT_TOKEN` (optional `ochain_submitForce` RPC auth).

```sh
# 1. Generate BFT keypair (mode 0600)
./target/release/ochain-node keygen --out ./bp0.key

# 2. Initialize chain bundle
./target/release/ochain-node genesis \
  --chain-id 424242 \
  --gov-aa <AA_ADDRESS> \
  --initial-bp-obyte <BP_OBYTE_ADDR> \
  --fee-recipient <0xFEE_RECIPIENT> \
  --threshold 2 \
  --cosigners <PK0,PK1,PK2> \
  --out-dir ./chain-init

# 3. Run Obyte bridge (loopback)
OBYTE_TESTNET=1 OBYTE_DATA_DIR=.data/testnet BRIDGE_PORT=8651 \
  BRIDGE_MUTATION_TOKEN=<MUT_TOKEN> BRIDGE_READ_TOKEN=<READ_TOKEN> \
  npm run bridge

# 4. Run BP node (--vote-journal-dir must live outside --datadir)
BRIDGE_MUTATION_TOKEN=<MUT_TOKEN> ./target/release/ochain-node run \
  --role bp \
  --datadir ./run/bp0 \
  --vote-journal-dir ./ochain-votes \
  --genesis ./chain-init/genesis.json \
  --ochain-config ./chain-init/ochain-config.json \
  --bridge-url http://127.0.0.1:8651 \
  --bft-key-file ./bp0.key \
  --p2p-addr 127.0.0.1:9101 \
  --self-p2p-url http://127.0.0.1:9101 \
  --bft-peer http://127.0.0.1:9102 \
  --bft-peer http://127.0.0.1:9103

# 5. Run Read-Only Follower Validator
#    To enable censorship escape (`--enable-peasant`), also set `BRIDGE_MUTATION_TOKEN=<MUT_TOKEN>`
#    and keep the local bridge wallet funded with Obyte bytes.
BRIDGE_READ_TOKEN=<READ_TOKEN> ./target/release/ochain-node run \
  --role validator \
  --datadir ./run/val1 \
  --genesis ./chain-init/genesis.json \
  --ochain-config ./chain-init/ochain-config.json \
  --bridge-url http://127.0.0.1:8651 \
  --http-port 8555 \
  --archive-peer http://127.0.0.1:9101

# 6. Run Public Gateway / Faucet
./target/release/ochain-node gateway \
  --listen-addr 0.0.0.0:8545 \
  --validator-rpc http://127.0.0.1:8555 \
  --explorer-url http://127.0.0.1:4000 \
  --faucet-key-file ./faucet.key \
  --hmac-secret-file ./hmac.key \
  --game-contract <0xCONTRACT>
```
