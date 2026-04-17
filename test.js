'use strict';

const { test, before, describe } = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const { ethers } = require('ethers');
const { encode: msgpackEncode } = require('@msgpack/msgpack');
const { ABIRailgunSmartWallet, ABIRelayAdapt } = require('@railgun-community/engine');

const RGUARD = path.join(__dirname, 'node_modules/@railgun-community/engine/dist');
const { getSharedSymmetricKey, getPublicViewingKey } = require(`${RGUARD}/utils/keys-utils.js`);
const { AES } = require(`${RGUARD}/utils/encryption/aes.js`);
const { ByteUtils, ByteLength } = require(`${RGUARD}/utils/bytes.js`);
const { WalletNode, deriveNodes } = require(`${RGUARD}/key-derivation/wallet-node.js`);
const { initCurve25519Promise } = require(`${RGUARD}/utils/scalar-multiply.js`);
const ed25519 = require(path.join(__dirname, 'node_modules/@noble/ed25519/lib/index.js'));
const { bytesToHex } = ed25519;
const { randomBytes } = ed25519.utils;

const { decodeViewingKey, extractShieldRequests, tryDecrypt } = require('./decrypt.js');

const ifaceWallet = new ethers.Interface(ABIRailgunSmartWallet);
const ifaceRelay  = new ethers.Interface(ABIRelayAdapt);

// ── Fixtures ─────────────────────────────────────────────────────────────────

const TEST_MNEMONIC = 'yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow';

// Populated in the top-level before() hook once async key derivation is done
let walletFixture; // { vpriv, spub, hex }

// ── Helpers ───────────────────────────────────────────────────────────────────

/**
 * Builds a minimal ShieldRequest-shaped object with a freshly encrypted note.
 * Returns { req, viewingPriv, random } so tests can verify the decrypted value.
 */
async function makeShieldRequest() {
  const shieldPriv  = randomBytes(32);
  const viewingPriv = randomBytes(32);
  const shieldPub   = await getPublicViewingKey(shieldPriv);
  const viewingPub  = await getPublicViewingKey(viewingPriv);

  // Encrypt a 16-byte random value the same way ShieldNote.serialize does
  const random    = randomBytes(16);
  const randomHex = bytesToHex(random);
  const sharedKey = await getSharedSymmetricKey(shieldPriv, viewingPub);
  const encRandom = AES.encryptGCM([randomHex], sharedKey);

  // encryptedReceiver.iv occupies the second half of bundle[1]
  const receiverEncIv = bytesToHex(randomBytes(16));

  const bundle = [
    '0x' + encRandom.iv + encRandom.tag,          // [0]: iv (16B) + tag (16B)
    '0x' + encRandom.data[0] + receiverEncIv,      // [1]: ciphertext (16B) + receiver iv (16B)
    '0x' + bytesToHex(randomBytes(32)),             // [2]: encrypted receiver vpub (not needed for decrypt)
  ];

  const req = {
    preimage: {
      npk: '0x' + '0'.repeat(64),
      token: { tokenType: 0, tokenAddress: ethers.ZeroAddress, tokenSubID: 0n },
      value: 0n,
    },
    ciphertext: {
      encryptedBundle: bundle,
      shieldKey: '0x' + bytesToHex(shieldPub),
    },
  };

  return { req, viewingPriv: bytesToHex(viewingPriv), random: randomHex };
}

/**
 * Encodes a shield() call wrapping the given ShieldRequest data, then wraps
 * that inside a multicall() so we can test both decode paths.
 */
function encodeDirectShield(requests) {
  return ifaceWallet.encodeFunctionData('shield', [
    requests.map(r => ({
      preimage: r.preimage,
      ciphertext: r.ciphertext,
    })),
  ]);
}

function encodeMulticallShield(requests) {
  const innerData = encodeDirectShield(requests);
  return ifaceRelay.encodeFunctionData('multicall', [
    true,
    [{ to: ethers.ZeroAddress, data: innerData, value: 0n }],
  ]);
}

// ── Tests ─────────────────────────────────────────────────────────────────────

before(async () => {
  await initCurve25519Promise;

  // Derive viewing key from the all-yellow test mnemonic
  const nodes      = deriveNodes(TEST_MNEMONIC, 0);
  const viewingKP  = await nodes.viewing.getViewingKeyPair();
  const spendingKP = nodes.spending.getSpendingKeyPair();
  const nullifying = await nodes.viewing.getNullifyingKey();
  const masterPK   = WalletNode.getMasterPublicKey(spendingKP.pubkey, nullifying);

  const vpriv = bytesToHex(viewingKP.privateKey);
  const spub  = ByteUtils.nToHex(masterPK, ByteLength.UINT_256, false);

  walletFixture = {
    vpriv,
    spub,
    hex: Buffer.from(msgpackEncode({ vpriv, spub })).toString('hex'),
  };
});

// ── decodeViewingKey ──────────────────────────────────────────────────────────

describe('decodeViewingKey', () => {
  test('round-trips vpriv and spub derived from test mnemonic', () => {
    const vk = decodeViewingKey(walletFixture.hex);
    assert.equal(vk.vpriv, walletFixture.vpriv);
    assert.equal(vk.spub,  walletFixture.spub);
  });

  test('throws on invalid hex', () => {
    assert.throws(() => decodeViewingKey('not hex!'));
  });
});

// ── extractShieldRequests ─────────────────────────────────────────────────────

describe('extractShieldRequests', () => {
  test('direct shield() call returns one request', async () => {
    const { req } = await makeShieldRequest();
    const calldata = encodeDirectShield([req]);
    const requests = extractShieldRequests(calldata);
    assert.equal(requests.length, 1);
    assert.equal(
      requests[0].ciphertext.shieldKey.toLowerCase(),
      req.ciphertext.shieldKey.toLowerCase(),
    );
    assert.equal(
      requests[0].ciphertext.encryptedBundle[0].toLowerCase(),
      req.ciphertext.encryptedBundle[0].toLowerCase(),
    );
  });

  test('RelayAdapt multicall() containing shield() returns same request', async () => {
    const { req } = await makeShieldRequest();
    const calldata = encodeMulticallShield([req]);
    const requests = extractShieldRequests(calldata);
    assert.equal(requests.length, 1);
    assert.equal(
      requests[0].ciphertext.shieldKey.toLowerCase(),
      req.ciphertext.shieldKey.toLowerCase(),
    );
  });

  test('multicall with multiple shield requests returns all of them', async () => {
    const [a, b] = await Promise.all([makeShieldRequest(), makeShieldRequest()]);
    const calldata = encodeMulticallShield([a.req, b.req]);
    const requests = extractShieldRequests(calldata);
    assert.equal(requests.length, 2);
  });

  test('unrecognized selector throws', () => {
    assert.throws(
      () => extractShieldRequests('0xdeadbeef' + '00'.repeat(32)),
      /could not extract/i,
    );
  });
});

// ── tryDecrypt ────────────────────────────────────────────────────────────────

describe('tryDecrypt', () => {
  test('correct viewing key decrypts note and returns random', async () => {
    const { req, viewingPriv, random } = await makeShieldRequest();
    const vk = { vpriv: viewingPriv, spub: '0'.repeat(64) };

    const origLog = console.log;
    console.log = () => {};
    let result;
    try { result = await tryDecrypt(req, vk, 1); } finally { console.log = origLog; }

    assert.equal(result, random);
  });

  test('wrong viewing key returns null', async () => {
    const { req } = await makeShieldRequest();
    const wrongPriv = bytesToHex(randomBytes(32));
    const vk = { vpriv: wrongPriv, spub: '0'.repeat(64) };

    const origLog = console.log;
    console.log = () => {};
    const result = await tryDecrypt(req, vk, 1);
    console.log = origLog;

    assert.equal(result, null);
  });

  test('decrypted random matches expected value across both paths', async () => {
    // Encode via multicall, extract via extractShieldRequests, then decrypt
    const { req, viewingPriv, random } = await makeShieldRequest();
    const calldata = encodeMulticallShield([req]);
    const [extracted] = extractShieldRequests(calldata);
    const vk = { vpriv: viewingPriv, spub: '0'.repeat(64) };

    const origLog = console.log;
    console.log = () => {};
    const result = await tryDecrypt(extracted, vk, 1);
    console.log = origLog;

    assert.equal(result, random);
  });
});
