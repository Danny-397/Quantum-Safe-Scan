// Unit tests for the Crypto page's address checker (frontend/crypto.js).
const test = require("node:test");
const assert = require("node:assert");
const { addressType, classifyBtc, classifyEth } = require("../../frontend/crypto.js");

const stats = (f, s, fsum, ssum) => ({
  chain_stats: { funded_txo_count: f, spent_txo_count: s, funded_txo_sum: fsum, spent_txo_sum: ssum },
  mempool_stats: { funded_txo_count: 0, spent_txo_count: 0, funded_txo_sum: 0, spent_txo_sum: 0 },
});

test("address types", () => {
  assert.equal(addressType("1PuJjnF476W3zXfVYmJfGnouzFDAXakkL4"), "p2pkh");
  assert.equal(addressType("34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo"), "p2sh");
  assert.equal(addressType("bc1qnwyrwzsqk703kd2kvrazc6vquu9rs43tfnv004"), "p2wpkh");
  assert.equal(addressType("BC1QNWYRWZSQK703KD2KVRAZC6VQUU9RS43TFNV004"), "p2wpkh");
  assert.equal(addressType("bc1p2uftyhglpzj4evcf8asktq8sewazkaqaw3yaqnvdl665xpehvqpsdmn200"), "p2tr");
  assert.equal(addressType("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"), "eth");
  assert.equal(addressType("bc1qNwyrwzsqk703kd2kvrazc6vquu9rs43tfnv004"), null); // mixed case
  assert.equal(addressType("tb1qnwyrwzsqk703kd2kvrazc6vquu9rs43tfnv004"), "p2wpkh"); // testnet
  assert.equal(addressType("hello"), null);
});

test("bitcoin exposure rules", () => {
  assert.equal(classifyBtc("p2pkh", stats(0, 0, 0, 0)).verdict, "unused");
  assert.equal(classifyBtc("p2pkh", stats(2, 0, 5e8, 0)).verdict, "hidden");
  const spent = classifyBtc("p2wpkh", stats(3, 1, 4e8, 1e8));
  assert.equal(spent.verdict, "exposed-spent");
  assert.equal(spent.balance, 3);
  assert.equal(classifyBtc("p2tr", stats(1, 0, 1e8, 0)).verdict, "exposed-structural");
});

test("ethereum exposure rules", () => {
  assert.equal(classifyEth("0x0", "0x", "0x0").verdict, "unused");
  assert.equal(classifyEth("0x0", "0x", "0xde0b6b3a7640000").verdict, "hidden");
  const sent = classifyEth("0x5", "0x", "0x1bc16d674ec80000");
  assert.equal(sent.verdict, "exposed-spent");
  assert.equal(sent.balance, 2);
  assert.equal(classifyEth("0x1", "0x6080", "0x0").verdict, "contract");
  // EIP-7702 delegated account: still an ordinary key, already exposed.
  assert.equal(classifyEth("0x1757", "0xef010063c0c19a282a1b52b07dd5a65b58948a07dae32b", "0x0").verdict, "exposed-spent");
});

const { makeDeriver, scanWallet, timelineHtml } = require("../../frontend/crypto.js");
const ZPUB = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
const XPUB86 = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";

test("xpub derivation matches the BIP84 and BIP86 test vectors", async () => {
  const btc = await import("../../frontend/vendor/btc.js");
  assert.equal(addressType(ZPUB), "zpub");
  const z = makeDeriver(btc, ZPUB, "p2wpkh");
  assert.equal(z(0, 0), "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
  assert.equal(z(0, 1), "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");
  assert.equal(z(1, 0), "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el");
  const t = makeDeriver(btc, XPUB86, "p2tr");
  assert.equal(t(0, 0), "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr");
});

test("wallet scan stops after 20 unused in a row and sums exposed balances", async () => {
  // Receive: index 0 spent (exposed, 1 BTC left), index 3 received only (2 BTC). Change: index 0 spent, empty.
  const activity = { "0/0": stats(2, 1, 3e8, 2e8), "0/3": stats(1, 0, 2e8, 0), "1/0": stats(1, 1, 1e8, 1e8) };
  const unused = stats(0, 0, 0, 0);
  const derive = (chain, i) => `${chain}/${i}`;
  const w = await scanWallet(derive, "p2wpkh", async (a) => activity[a] || unused);
  assert.equal(w.balance, 3);
  assert.equal(w.exposedBalance, 1);
  assert.equal(w.exposed.length, 2);
  assert.equal(w.used.length, 3);
  assert.equal(w.checked, 24 + 21); // 20 unused in a row after the last used index on each chain
  assert.deepEqual(w.reused.map((u) => u.address), ["0/0"]); // paid twice
  assert.equal(classifyBtc("p2wpkh", stats(3, 0, 3e8, 0)).received, 3);
});

test("timeline cites the survey years and figures", () => {
  const h = timelineHtml("exposed-spent");
  for (const s of ["By 2035", "28–49%", "51–70%", "at least 69%", "already public"]) assert.ok(h.includes(s), s);
  assert.ok(timelineHtml("hidden").includes("minutes a transaction waits"));
});

test("batch summary totals exposed share per coin", () => {
  const { batchSummary } = require("../../frontend/crypto.js");
  const s = batchSummary([
    { unit: "BTC", balance: 3, exposed: 1 },
    { unit: "BTC", balance: 1, exposed: 0 },
    { unit: "ETH", balance: 2, exposed: 2 },
  ]);
  assert.deepEqual(s.BTC, { total: 4, exposed: 1, pct: 25 });
  assert.deepEqual(s.ETH, { total: 2, exposed: 2, pct: 100 });
  assert.deepEqual(batchSummary([{ unit: "BTC", balance: 0, exposed: 0 }]).BTC.pct, 0);
});

// Move to safety: build the unsigned sweep, then sign it the way a wallet does,
// finding each key from the PSBT's fingerprint + derivation path alone.
test("move-to-safety PSBT is signable by the wallet that owns the keys", async () => {
  const btc = await import("../../frontend/vendor/btc.js");
  const { buildSweep, makeDeriver } = require("../../frontend/crypto.js");
  const master = btc.HDKey.fromMasterSeed(new Uint8Array(32).fill(7));
  const hex = (b) => Buffer.from(b).toString("hex");
  for (const [script, purpose] of [["p2pkh", 44], ["p2sh-p2wpkh", 49], ["p2wpkh", 84], ["p2tr", 86]]) {
    const acc = master.derive(`m/${purpose}'/0'/0'`);
    const derive = makeDeriver(btc, acc.publicExtendedKey, script);
    const coins = [[0, 0, 60000n], [1, 3, 40000n]].map(([chain, index, value], n) => {
      const prev = new btc.Transaction();
      prev.addInput({ txid: new Uint8Array(32).fill(n + 1), index: 0 });
      prev.addOutputAddress(derive(chain, index), value);
      return { chain, index, txid: prev.id, vout: 0, value: Number(value), prevHex: hex(prev.unsignedTx) };
    });
    const dest = btc.p2wpkh(master.derive("m/84'/0'/1'/0/0").publicKey).address;
    const r = buildSweep(btc, { derive, script, coins, dest, feeRate: 5, fingerprint: master.fingerprint });
    assert.equal(r.amount + r.fee, 100000n, script);
    assert.ok(r.fee > 0n && r.fee < 5000n, script);

    const tx = btc.Transaction.fromPSBT(r.psbt, { allowLegacyWitnessUtxo: true });
    for (let i = 0; i < tx.inputsLength; i++) {
      const inp = tx.getInput(i);
      const [, d] = inp.bip32Derivation ? inp.bip32Derivation[0] : [null, inp.tapBip32Derivation[0][1].der];
      assert.equal(d.fingerprint, master.fingerprint, script);
      const key = d.path.reduce((k, c) => k.deriveChild(c), master);
      assert.ok(tx.signIdx(key.privateKey, i), script);
    }
    tx.finalize();
    assert.ok(tx.extract().length > 0, script);
    assert.equal(btc.Address().encode(btc.OutScript.decode(tx.getOutput(0).script)), dest);
  }
});

test("move-to-safety refuses bad data instead of building", async () => {
  const btc = await import("../../frontend/vendor/btc.js");
  const { buildSweep, makeDeriver, parseFingerprint } = require("../../frontend/crypto.js");
  const master = btc.HDKey.fromMasterSeed(new Uint8Array(32).fill(7));
  const acc = master.derive("m/84'/0'/0'");
  const derive = makeDeriver(btc, acc.publicExtendedKey, "p2wpkh");
  const prev = new btc.Transaction();
  prev.addInput({ txid: new Uint8Array(32).fill(1), index: 0 });
  prev.addOutputAddress(derive(0, 0), 50000n);
  const coin = { chain: 0, index: 0, txid: prev.id, vout: 0, value: 50000, prevHex: Buffer.from(prev.unsignedTx).toString("hex") };
  const base = { derive, script: "p2wpkh", coins: [coin], dest: derive(0, 1), feeRate: 5, fingerprint: master.fingerprint };
  assert.ok(buildSweep(btc, base).psbt.length > 0);
  assert.throws(() => buildSweep(btc, { ...base, coins: [{ ...coin, value: 60000 }] }), /didn't check out/); // explorer lies about the amount
  assert.throws(() => buildSweep(btc, { ...base, feeRate: 100 }), /over 10%/);
  assert.throws(() => buildSweep(btc, { ...base, feeRate: 0 }), /fee rate/);
  assert.throws(() => buildSweep(btc, { ...base, fingerprint: null }), /fingerprint/);
  assert.throws(() => buildSweep(btc, { ...base, dest: "bc1qnotanaddress" }), /valid Bitcoin address/);
  const deep = makeDeriver(btc, acc.deriveChild(0).publicExtendedKey, "p2wpkh"); // not an account key
  assert.throws(() => buildSweep(btc, { ...base, derive: deep }), /standard wallet account key/);
  assert.equal(parseFingerprint("73C5DA0A"), 0x73c5da0a);
  assert.equal(parseFingerprint("73c5da0"), null);
});

test("destination check", () => {
  const { destinationCheck } = require("../../frontend/crypto.js");
  assert.equal(destinationCheck("p2wpkh", "unused").ok, true);
  assert.equal(destinationCheck("p2wpkh", "hidden").ok, true);
  assert.equal(destinationCheck("p2wpkh", "exposed-spent").ok, false);
  assert.equal(destinationCheck("p2tr", "unused").ok, false);
  assert.equal(destinationCheck("eth", "contract"), null);
});

test("testnet: addresses, derivation path and a signable PSBT", async () => {
  const btc = await import("../../frontend/vendor/btc.js");
  const { addressType, isTestnet, buildSweep, makeDeriver } = require("../../frontend/crypto.js");
  assert.equal(addressType("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn"), "p2pkh");
  assert.equal(addressType("2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc"), "p2sh");
  assert.equal(isTestnet("tb1qnwyrwzsqk703kd2kvrazc6vquu9rs43tfnv004"), true);
  assert.equal(isTestnet("bc1qnwyrwzsqk703kd2kvrazc6vquu9rs43tfnv004"), false);
  const V = { private: 0x045f18bc, public: 0x045f1cf6 };
  const master = btc.HDKey.fromMasterSeed(new Uint8Array(32).fill(9), V);
  const vpub = master.derive("m/84'/1'/0'").publicExtendedKey;
  assert.equal(addressType(vpub), "vpub");
  const derive = makeDeriver(btc, vpub, "p2wpkh");
  assert.ok(derive(0, 0).startsWith("tb1q"));
  const prev = new btc.Transaction();
  prev.addInput({ txid: new Uint8Array(32).fill(3), index: 0 });
  prev.addOutputAddress(derive(0, 0), 80000n, btc.TEST_NETWORK);
  const coin = { chain: 0, index: 0, txid: prev.id, vout: 0, value: 80000, prevHex: Buffer.from(prev.unsignedTx).toString("hex") };
  const base = { derive, script: "p2wpkh", coins: [coin], dest: derive(0, 1), feeRate: 2, fingerprint: master.fingerprint };
  const tx = btc.Transaction.fromPSBT(buildSweep(btc, base).psbt);
  const [, d] = tx.getInput(0).bip32Derivation[0];
  assert.equal(d.path[1], 0x80000001); // coin type 1'
  tx.signIdx(d.path.reduce((k, c) => k.deriveChild(c), master).privateKey, 0);
  tx.finalize();
  assert.throws(() => buildSweep(btc, { ...base, dest: "bc1qnwyrwzsqk703kd2kvrazc6vquu9rs43tfnv004" }), /testnet address/);
});

test("animated QR (BC-UR crypto-psbt) decodes back to the same PSBT", async () => {
  const { psbtEncoder, URDecoder } = await import("../../frontend/vendor/ur.js");
  const psbt = Uint8Array.from({ length: 1800 }, (_, i) => (i * 31) & 255);
  const enc = psbtEncoder(psbt), dec = new URDecoder();
  for (let n = 0; !dec.isComplete() && n < 100; n++) dec.receivePart(enc.nextPart().toUpperCase());
  const ur = dec.resultUR();
  assert.equal(ur.type, "crypto-psbt");
  assert.deepEqual(Uint8Array.from(ur.decodeCBOR()), psbt);
});
