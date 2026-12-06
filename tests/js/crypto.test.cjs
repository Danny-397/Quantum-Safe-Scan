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
  assert.equal(addressType("tb1qnwyrwzsqk703kd2kvrazc6vquu9rs43tfnv004"), null); // testnet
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
