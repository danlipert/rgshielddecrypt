# rgdecryptshield

Decrypts RAILGUN shield note calldata using a viewing key, recovering the note's random blinding factor and reconstructing the recipient's `0zk` address.

## How it works

RAILGUN shield transactions encrypt a 16-byte random blinding factor to the recipient's viewing public key. The process uses:

1. **Key agreement** — Ed25519 scalar multiplication (EdDH): the sender's ephemeral private key scalar (derived via `SHA-512(privKey)[0:32]` with X25519-style bit-clamping) is multiplied against the recipient's Ed25519 public key point on the twisted Edwards curve. SHA-256 of the resulting point gives the 32-byte symmetric key.
2. **Encryption** — AES-256-GCM encrypts the 16-byte `random` value.
3. **Bundle layout** stored on-chain:
   - `encryptedBundle[0]` — AES-GCM IV (16 B) ‖ auth tag (16 B)
   - `encryptedBundle[1]` — AES-GCM ciphertext of `random` (16 B) ‖ AES-CTR IV for `[2]` (16 B)
   - `encryptedBundle[2]` — receiver's viewing public key encrypted with AES-256-CTR keyed on the sender's ephemeral private key (not needed for decryption)
   - `shieldKey` — sender's ephemeral Ed25519 public key (compressed 32-byte Edwards point)
4. **Address reconstruction** — `masterPublicKey` + `viewingPublicKey` are bech32m-encoded as the recipient's `0zk` address (`version(1B) | masterPublicKey(32B) | networkID(8B) | viewingPublicKey(32B)`).

Given the recipient's viewing key the script:
1. Derives the shared secret via `SHA-256(scalar(viewingPrivKey) × shieldKey)`
2. AES-256-GCM decrypts `random` from `encryptedBundle[0..1]`
3. Reconstructs the recipient's `0zk` address from `masterPublicKey` (from `spub`) and `viewingPublicKey` (derived from `vpriv`)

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

The `--vk` value is the hex-encoded msgpack of `{ vpriv: "<hex>", spub: "<hex>" }` — the format exported by the RAILGUN wallet app. `vpriv` is the 32-byte Ed25519 viewing private key; `spub` is the 32-byte `masterPublicKey` (a Poseidon hash of the spending public key and nullifying key).

### Example

```sh
node decrypt.js \
  --rpc https://your-node.example.com \
  --tx 0xabc...def \
  --vk 82a576...
```

On success the script prints the decrypted `random` value and the recipient's `0zk` address for both all-chains and ETH mainnet encodings.

## Tests

```sh
npm test
```

Uses Node's built-in test runner (`node:test`). No network calls — all crypto fixtures are generated locally from the `yellow × 12` test mnemonic and ephemeral random keys.
