# rgdecryptshield

Decrypts RAILGUN shield note calldata using a viewing key, recovering the note's blinding factor and reconstructing the recipient's `0zk` address.

## How it works

RAILGUN shield transactions encrypt a random blinding factor to the recipient's viewing public key using ECDH (ed25519) + AES-256-GCM. If you hold the recipient's viewing key you can:

1. Derive the shared secret from `ECDH(viewingPrivateKey, shieldKey)`
2. Decrypt the blinding factor from `encryptedBundle[0..1]`
3. Reconstruct the recipient's `0zk` address from `masterPublicKey` + `viewingPublicKey`

Works with both direct `shield()` calls to `RailgunSmartWallet` and transactions routed through the `RelayAdapt` multicall wrapper.

## Usage

```
node decrypt.js --rpc <url> --tx <hash> --vk <hex> [--vk <hex> ...]
                [--bundle <b0,b1,b2>]
```

| Flag | Required | Description |
|------|----------|-------------|
| `--rpc` | yes | Ethereum JSON-RPC endpoint URL |
| `--tx` | yes | Transaction hash (`0x...`) |
| `--vk` | yes (repeatable) | Msgpack-encoded RAILGUN viewing key as hex. Repeat the flag to try multiple keys. |
| `--bundle` | no | Comma-separated `encryptedBundle[0,1,2]` to target a specific shield request. If omitted, every request in the tx is tried against every key. |

### Viewing key format

The `--vk` value is the hex-encoded msgpack of `{ vpriv: "<hex>", spub: "<hex>" }` — the format exported by the RAILGUN wallet app.

### Example

```sh
node decrypt.js \
  --rpc https://your-node.example.com \
  --tx 0xabc...def \
  --vk 82a576...
```

On success the script prints the decrypted blinding factor and the recipient's `0zk` address for both all-chains and ETH mainnet encodings.

## Tests

```sh
npm test
```

Uses Node's built-in test runner (`node:test`). No network calls — all crypto fixtures are generated locally from the `yellow × 12` test mnemonic and ephemeral random keys.
