// Crypto address checker: is this address's public key already on-chain?
// Runs in the browser against public explorers; no backend, no keys.
(function () {
  "use strict";

  const BTC_API = "https://mempool.space/api/address/";
  const ETH_RPC = "https://ethereum-rpc.publicnode.com";

  // Mainnet address type from its prefix and length. null = not an address we know.
  function addressType(raw) {
    const a = raw.trim();
    if (/^0x[0-9a-fA-F]{40}$/.test(a)) return "eth";
    if (/^1[a-km-zA-HJ-NP-Z1-9]{25,34}$/.test(a)) return "p2pkh";
    if (/^3[a-km-zA-HJ-NP-Z1-9]{25,34}$/.test(a)) return "p2sh";
    const b = a.toLowerCase();
    if (a !== b && a !== a.toUpperCase()) return null; // bech32 is single-case
    if (/^bc1q[02-9ac-hj-np-z]{38}$/.test(b)) return "p2wpkh";
    if (/^bc1q[02-9ac-hj-np-z]{58}$/.test(b)) return "p2wsh";
    if (/^bc1p[02-9ac-hj-np-z]{58}$/.test(b)) return "p2tr";
    return null;
  }

  // Same rule as Bitview's exposure series: Taproot shows its key once funded,
  // every other type once it has spent (the spend reveals key or script).
  function classifyBtc(type, info) {
    const c = info.chain_stats, m = info.mempool_stats;
    const funded = c.funded_txo_count + m.funded_txo_count;
    const spent = c.spent_txo_count + m.spent_txo_count;
    const sats = (c.funded_txo_sum - c.spent_txo_sum) + (m.funded_txo_sum - m.spent_txo_sum);
    let verdict;
    if (funded === 0) verdict = "unused";
    else if (type === "p2tr") verdict = "exposed-structural";
    else if (spent > 0) verdict = "exposed-spent";
    else verdict = "hidden";
    return { verdict, balance: sats / 1e8, unit: "BTC" };
  }

  // Ethereum: any sent transaction reveals the key (signatures are recoverable);
  // a contract account has no key of its own. EIP-7702 delegation code
  // (0xef0100 + address) sits on an ordinary key-held account, so it is not a contract.
  function classifyEth(nonceHex, code, balanceHex) {
    const wei = BigInt(balanceHex);
    const balance = Number(wei / 10n ** 12n) / 1e6; // ETH to 6 decimals
    let verdict;
    if (code && code !== "0x" && !code.toLowerCase().startsWith("0xef0100")) verdict = "contract";
    else if (BigInt(nonceHex) > 0n) verdict = "exposed-spent";
    else if (wei === 0n) verdict = "unused";
    else verdict = "hidden";
    return { verdict, balance, unit: "ETH" };
  }

  const TEXT = {
    "exposed-structural": ["Public key exposed", "danger",
      "Taproot addresses put the public key on-chain the moment they receive coins. A large enough quantum computer could derive the private key from it."],
    "exposed-spent": ["Public key exposed", "danger",
      "This address has sent a transaction, which put its public key on-chain. A large enough quantum computer could derive the private key from it."],
    "hidden": ["Public key not yet exposed", "safe",
      "This address has only received, so only a hash of its key is on-chain. The key appears the first time it spends."],
    "unused": ["No activity", "muted",
      "This address has never received anything, so nothing about its key is on-chain."],
    "contract": ["Smart contract account", "muted",
      "Contracts have no private key of their own. Check the keys of whoever controls it (owners, multisig signers)."],
  };
  const ADVICE = {
    "exposed-structural": "Move the funds to a new receive address that has never spent, and don't reuse it after spending. No quantum-safe address type is active yet (BIP-360 is a draft).",
    "exposed-spent": "Move the funds to a new address that has never spent, and send change to a fresh address each time. No quantum-safe address type is active yet (BIP-360 is a draft for Bitcoin).",
    "hidden": "Keep it that way: when you spend, send the change to a new address so the remaining balance never sits behind a revealed key.",
    "unused": "Nothing to do.",
    "contract": "Look up who can move the contract's funds and check their addresses here.",
  };

  async function lookup(address, type) {
    if (type === "eth") {
      const call = (method, params) => fetch(ETH_RPC, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      }).then((r) => r.json()).then((j) => { if (j.error) throw new Error(j.error.message); return j.result; });
      const [nonce, code, bal] = await Promise.all([
        call("eth_getTransactionCount", [address, "latest"]),
        call("eth_getCode", [address, "latest"]),
        call("eth_getBalance", [address, "latest"]),
      ]);
      return classifyEth(nonce, code, bal);
    }
    const r = await fetch(BTC_API + encodeURIComponent(address));
    if (r.status === 400) throw new Error("The explorer does not recognise that address. Check it for typos.");
    if (!r.ok) throw new Error("The explorer answered " + r.status + ". Try again in a minute.");
    return classifyBtc(type, await r.json());
  }

  function init() {
    const input = document.getElementById("addr-input");
    const btn = document.getElementById("addr-run");
    const msg = document.getElementById("addr-msg");
    const out = document.getElementById("addr-result");
    if (!input || !btn) return;

    async function run() {
      const address = input.value.trim();
      const type = addressType(address);
      msg.className = "msg"; out.hidden = true;
      if (!type) {
        msg.className = "msg error";
        msg.textContent = "That doesn't look like a Bitcoin (1…, 3…, bc1…) or Ethereum (0x…) mainnet address.";
        return;
      }
      btn.disabled = true; btn.textContent = "Checking…";
      try {
        const res = await lookup(address, type);
        const [title, tone, why] = TEXT[res.verdict];
        out.innerHTML = "";
        const h = document.createElement("h3");
        h.className = "addr-verdict addr-" + tone;
        h.textContent = title;
        const bal = document.createElement("p");
        bal.className = "mono";
        bal.textContent = "Balance: " + res.balance.toLocaleString(undefined, { maximumFractionDigits: 8 }) + " " + res.unit
          + (res.verdict.startsWith("exposed") && res.balance > 0 ? "  (at risk)" : "");
        const p1 = document.createElement("p"); p1.textContent = why;
        const p2 = document.createElement("p"); p2.innerHTML = "<strong>What to do:</strong> ";
        p2.append(ADVICE[res.verdict]);
        out.append(h, bal, p1, p2);
        out.hidden = false;
      } catch (e) {
        msg.className = "msg error";
        msg.textContent = e.message && !/fetch/i.test(e.message) ? e.message
          : "Couldn't reach the blockchain explorer. Check your connection and try again.";
      } finally {
        btn.disabled = false; btn.textContent = "Check address";
      }
    }
    btn.addEventListener("click", run);
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
    document.querySelectorAll(".addr-chip").forEach((c) =>
      c.addEventListener("click", () => { input.value = c.dataset.addr; run(); }));
  }

  if (typeof module !== "undefined") module.exports = { addressType, classifyBtc, classifyEth };
  else document.addEventListener("DOMContentLoaded", init);
})();
