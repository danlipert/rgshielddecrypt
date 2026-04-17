'use strict';

const path = require('path');
const { ethers } = require('ethers');
const { decode: msgpackDecode } = require('@msgpack/msgpack');
const { ABIRailgunSmartWallet, ABIRelayAdapt } = require('@railgun-community/engine');
const minimist = require('minimist');

const RGUARD = path.join(__dirname, 'node_modules/@railgun-community/engine/dist');
const { getSharedSymmetricKey, getPublicViewingKey } = require(`${RGUARD}/utils/keys-utils.js`);
const { AES } = require(`${RGUARD}/utils/encryption/aes.js`);
const { ByteUtils } = require(`${RGUARD}/utils/bytes.js`);
const { encodeAddress } = require(`${RGUARD}/key-derivation/bech32.js`);
const { initCurve25519Promise } = require(`${RGUARD}/utils/scalar-multiply.js`);

const ifaceWallet = new ethers.Interface(ABIRailgunSmartWallet);
const ifaceRelay  = new ethers.Interface(ABIRelayAdapt);
const SEL_SHIELD    = ifaceWallet.getFunction('shield').selector;
const SEL_MULTICALL = ifaceRelay.getFunction('multicall').selector;

// ── CLI ───────────────────────────────────────────────────────────────────────

const USAGE = `
Usage: node decrypt.js --rpc <url> --tx <hash> --vk <hex> [--vk <hex> ...]
                       [--bundle <b0,b1,b2>]

  --rpc     Ethereum JSON-RPC endpoint URL
  --tx      Transaction hash (0x...)
  --vk      Msgpack-encoded RAILGUN viewing key (hex); repeat for multiple keys
  --bundle  Optional: comma-separated encryptedBundle[0,1,2] to match a specific
            shield request; if omitted, all requests in the tx are tried

Examples:
  node decrypt.js \\
    --rpc https://my-node.example.com \\
    --tx 0xabc...def \\
    --vk 82a576... \\
    --vk 82a576...

  node decrypt.js \\
    --rpc https://my-node.example.com \\
    --tx 0xabc...def \\
    --vk 82a576... \\
    --bundle 0xe7bd...,0x0c44...,0x3184...
`.trim();

function parseArgs() {
  const argv = minimist(process.argv.slice(2), { string: ['rpc', 'tx', 'vk', 'bundle'] });

  if (argv.help || argv.h) { console.log(USAGE); process.exit(0); }

  const missing = ['rpc', 'tx', 'vk'].filter(k => !argv[k]);
  if (missing.length) {
    console.error(`Missing required argument(s): ${missing.map(k => '--' + k).join(', ')}\n`);
    console.error(USAGE);
    process.exit(1);
  }

  // --vk can appear once (string) or multiple times (array)
  const vkRaw = Array.isArray(argv.vk) ? argv.vk : [argv.vk];

  // --bundle is an optional comma-separated triplet
  const bundleRaw = argv.bundle
    ? argv.bundle.split(',').map(s => s.trim())
    : null;

  if (bundleRaw && bundleRaw.length !== 3) {
    console.error('--bundle must be exactly three comma-separated hex values');
    process.exit(1);
  }

  return { rpc: argv.rpc, txHash: argv.tx, vkHexList: vkRaw, bundle: bundleRaw };
}

// ── Viewing key decoding ──────────────────────────────────────────────────────

function decodeViewingKey(hexStr) {
  const buf = Buffer.from(hexStr, 'hex');
  const decoded = msgpackDecode(buf);
  const obj = decoded instanceof Map ? Object.fromEntries(decoded) : decoded;
  const vpriv = typeof obj.vpriv === 'string' ? obj.vpriv : Buffer.from(obj.vpriv).toString('utf8');
  const spub  = typeof obj.spub  === 'string' ? obj.spub  : Buffer.from(obj.spub).toString('utf8');
  return { vpriv, spub };
}

// ── Calldata extraction ───────────────────────────────────────────────────────

/**
 * Returns all ShieldRequest structs from tx.data, regardless of whether the
 * call is a direct shield() to RailgunSmartWallet or routed through RelayAdapt
 * (multicall or any other RelayAdapt entry point that embeds inner Call[]).
 */
function extractShieldRequests(data) {
  const selector = data.slice(0, 10).toLowerCase();

  // Path 1: direct shield() on RailgunSmartWallet
  if (selector === SEL_SHIELD) {
    console.log('  detected: direct shield() call');
    const decoded = ifaceWallet.decodeFunctionData('shield', data);
    return Array.from(decoded[0]);
  }

  // Path 2: multicall() on RelayAdapt — scan inner Call[] for shield() calls
  if (selector === SEL_MULTICALL) {
    console.log('  detected: RelayAdapt multicall() — scanning inner calls');
    const decoded = ifaceRelay.decodeFunctionData('multicall', data);
    const calls = Array.from(decoded[1]);
    const requests = [];
    for (const call of calls) {
      if (call.data.slice(0, 10).toLowerCase() === SEL_SHIELD) {
        const inner = ifaceWallet.decodeFunctionData('shield', call.data);
        requests.push(...Array.from(inner[0]));
      }
    }
    return requests;
  }

  // Path 3: other RelayAdapt entry points — try decoding and walking Call[] args
  console.log(`  unknown selector ${selector} — trying RelayAdapt generic decode`);
  try {
    const fn = ABIRelayAdapt.find(
      f => f.type === 'function' && ifaceRelay.getFunction(f.name).selector === selector,
    );
    if (fn) {
      const decoded = ifaceRelay.decodeFunctionData(fn.name, data);
      const requests = [];
      for (const arg of decoded) {
        const arr = Array.isArray(arg) ? arg : (arg?.[Symbol.iterator] ? Array.from(arg) : []);
        for (const call of arr) {
          try {
            if (call?.data?.slice(0, 10)?.toLowerCase() === SEL_SHIELD) {
              const inner = ifaceWallet.decodeFunctionData('shield', call.data);
              requests.push(...Array.from(inner[0]));
            }
          } catch { /* not a Call struct */ }
        }
      }
      if (requests.length) return requests;
    }
  } catch { /* fall through */ }

  throw new Error(`Could not extract shield requests from tx with selector ${selector}`);
}

// ── Note decryption ───────────────────────────────────────────────────────────

async function tryDecrypt(req, vk, keyIndex) {
  const bundle     = req.ciphertext.encryptedBundle;
  const shieldKey  = req.ciphertext.shieldKey;
  const vprivBytes = Buffer.from(vk.vpriv, 'hex');

  // Derive and display viewing public key for diagnostics
  const vpubBytes = await getPublicViewingKey(vprivBytes);
  const vpubHex   = Buffer.from(vpubBytes).toString('hex');
  console.log(`  VK${keyIndex} viewingPubKey: 0x${vpubHex}`);

  const sharedKey = await getSharedSymmetricKey(
    vprivBytes,
    Buffer.from(shieldKey.replace('0x', ''), 'hex'),
  );
  if (!sharedKey) {
    console.log(`  VK${keyIndex}: ECDH failed (invalid point)`);
    return null;
  }

  // ShieldNote.decryptRandom layout:
  //   iv   = bundle[0][0..16]   tag  = bundle[0][16..32]
  //   data = bundle[1][0..16]
  const b0 = bundle[0].replace('0x', '').padStart(64, '0');
  const b1 = bundle[1].replace('0x', '').padStart(64, '0');

  try {
    const [decryptedRandom] = AES.decryptGCM(
      { iv: b0.slice(0, 32), tag: b0.slice(32, 64), data: [b1.slice(0, 32)] },
      sharedKey,
    );

    console.log(`\n✓ VK${keyIndex} decrypted successfully!`);
    console.log(`  random:          0x${decryptedRandom}`);
    console.log(`  viewingPubKey:   0x${vpubHex}`);

    const spubHex         = vk.spub.padStart(64, '0');
    const masterPublicKey = ByteUtils.hexToBigInt(spubHex);
    console.log(`  masterPublicKey: 0x${spubHex}`);

    for (const [label, chain] of [['all-chains', undefined], ['ETH mainnet', { type: 1, id: 1 }]]) {
      try {
        const address = encodeAddress({ masterPublicKey, viewingPublicKey: vpubBytes, version: 1, chain });
        console.log(`  0zk address (${label}): ${address}`);
      } catch (e) {
        console.log(`  (${label} address error: ${e.message})`);
      }
    }

    return decryptedRandom;
  } catch {
    console.log(`  VK${keyIndex}: AES-GCM auth failed — key does not match this recipient`);
    return null;
  }
}

// ── Exports (used by tests) ───────────────────────────────────────────────────

module.exports = { decodeViewingKey, extractShieldRequests, tryDecrypt };

// ── Main ──────────────────────────────────────────────────────────────────────

async function main() {
  const { rpc, txHash, vkHexList, bundle: filterBundle } = parseArgs();

  await initCurve25519Promise;

  // Decode viewing keys
  console.log(`Decoding ${vkHexList.length} viewing key(s)...`);
  const viewingKeys = vkHexList.map((hex, i) => {
    const vk = decodeViewingKey(hex);
    console.log(`  VK${i + 1} vpriv: ${vk.vpriv}`);
    console.log(`  VK${i + 1} spub:  ${vk.spub}`);
    return vk;
  });

  // Fetch transaction
  console.log('\nFetching transaction...');
  const provider = new ethers.JsonRpcProvider(rpc);
  const tx = await provider.getTransaction(txHash);
  if (!tx) throw new Error('Transaction not found');
  console.log(`  to:      ${tx.to}`);
  console.log(`  data:    ${tx.data.length} chars`);

  // Decode shield requests
  const allRequests = extractShieldRequests(tx.data);
  console.log(`  shield requests found: ${allRequests.length}`);

  // Filter to a specific bundle if --bundle was supplied
  let requests = allRequests;
  if (filterBundle) {
    const target = filterBundle[0].toLowerCase();
    requests = allRequests.filter(r => r.ciphertext.encryptedBundle[0].toLowerCase() === target);
    if (!requests.length) {
      console.error('\nNo shield request matched --bundle value.');
      console.error('Bundles present in tx:');
      allRequests.forEach((r, i) =>
        console.error(`  [${i}] ${r.ciphertext.encryptedBundle[0]}`),
      );
      process.exit(1);
    }
  }

  // Try every (request × viewing key) combination
  let anySuccess = false;
  for (const [ri, req] of requests.entries()) {
    console.log(`\n═══ Shield request [${ri}] ═══`);
    console.log(`  shieldKey:    ${req.ciphertext.shieldKey}`);
    console.log(`  npk:          ${req.preimage.npk}`);
    console.log(`  tokenAddress: ${req.preimage.token.tokenAddress}`);
    console.log(`  value:        ${req.preimage.value}`);

    for (const [ki, vk] of viewingKeys.entries()) {
      console.log(`\n--- VK${ki + 1} ---`);
      const result = await tryDecrypt(req, vk, ki + 1);
      if (result) anySuccess = true;
    }
  }

  if (!anySuccess) {
    console.log('\nNo viewing key successfully decrypted any shield request.');
  }
}

if (require.main === module) {
  main().catch(err => { console.error(err.message ?? err); process.exit(1); });
}
