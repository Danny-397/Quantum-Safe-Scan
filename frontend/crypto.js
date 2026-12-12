// Crypto address checker: is this address's (or wallet's) public key already on-chain?
// Runs in the browser against public explorers; no backend, no private keys.
(function () {
  "use strict";

  const BTC_API = "https://mempool.space/api/";
  const BTC_TEST_API = "https://mempool.space/testnet4/api/"; // practice coins, no value
  const ETH_RPC = "https://ethereum-rpc.publicnode.com";

  // Address / extended-key type from its prefix and length, mainnet or testnet. null = unknown.
  function addressType(raw) {
    const a = raw.trim();
    if (/^0x[0-9a-fA-F]{40}$/.test(a)) return "eth";
    if (/^[xyztuv]pub[1-9A-HJ-NP-Za-km-z]{100,112}$/.test(a)) return a.slice(0, 4);
    if (/^[1mn][a-km-zA-HJ-NP-Z1-9]{25,34}$/.test(a)) return "p2pkh";
    if (/^[32][a-km-zA-HJ-NP-Z1-9]{25,34}$/.test(a)) return "p2sh";
    const b = a.toLowerCase();
    if (a !== b && a !== a.toUpperCase()) return null; // bech32 is single-case
    if (/^(bc|tb)1q[02-9ac-hj-np-z]{38}$/.test(b)) return "p2wpkh";
    if (/^(bc|tb)1q[02-9ac-hj-np-z]{58}$/.test(b)) return "p2wsh";
    if (/^(bc|tb)1p[02-9ac-hj-np-z]{58}$/.test(b)) return "p2tr";
    return null;
  }

  // Testnet: tb1… / m… / n… / 2… addresses and tpub / upub / vpub keys.
  const isTestnet = (raw) => /^(tb1|[mn2]|[tuv]pub)/i.test(raw.trim());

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
    return { verdict, balance: sats / 1e8, unit: "BTC", received: funded };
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

  // ---- Whole wallet (xpub / ypub / zpub) ----

  // SLIP-132 version bytes; xpub also covers Taproot (BIP86), which has no prefix of its own.
  const XPUB_VERSIONS = {
    xpub: { private: 0x0488ade4, public: 0x0488b21e },
    ypub: { private: 0x049d7878, public: 0x049d7cb2 },
    zpub: { private: 0x04b2430c, public: 0x04b24746 },
    tpub: { private: 0x04358394, public: 0x043587cf },
    upub: { private: 0x044a4e28, public: 0x044a5262 },
    vpub: { private: 0x045f18bc, public: 0x045f1cf6 },
  };
  // xpub / tpub: user picks p2pkh or p2tr
  const XPUB_SCRIPT = { ypub: "p2sh-p2wpkh", zpub: "p2wpkh", upub: "p2sh-p2wpkh", vpub: "p2wpkh" };

  // The output (address, script, and redeemScript / tapInternalKey) a key pays to.
  function payment(btc, script, pub, net) {
    if (script === "p2wpkh") return btc.p2wpkh(pub, net);
    if (script === "p2sh-p2wpkh") return btc.p2sh(btc.p2wpkh(pub, net), net);
    if (script === "p2tr") return btc.p2tr(pub.slice(1), undefined, net);
    return btc.p2pkh(pub, net);
  }

  // (chain, index) -> address, from an account-level extended public key.
  // derive.account / derive.pub expose the keys for building a move transaction.
  function makeDeriver(btc, xpub, script) {
    const account = btc.HDKey.fromExtendedKey(xpub.trim(), XPUB_VERSIONS[xpub.trim().slice(0, 4)]);
    const chains = [account.deriveChild(0), account.deriveChild(1)];
    const pub = (chain, i) => chains[chain].deriveChild(i).publicKey;
    const net = isTestnet(xpub) ? btc.TEST_NETWORK : btc.NETWORK;
    const derive = (chain, i) => payment(btc, script, pub(chain, i), net).address;
    return Object.assign(derive, { account, pub, net, testnet: net === btc.TEST_NETWORK });
  }

  // Walk the receive (0) and change (1) chains until `gap` unused addresses in a
  // row (the BIP44 gap limit), capped at `max` per chain to bound the requests.
  // One request at a time: the free explorer rate-limits bursts.
  async function scanWallet(derive, type, fetchStats, onProgress, gap = 20, max = 200) {
    const used = [];
    let checked = 0, nextReceive = 0; // first receive index after the last used one: checked and unused
    for (const chain of [0, 1]) {
      let idle = 0;
      for (let i = 0; i < max && idle < gap; i++) {
        const address = derive(chain, i);
        const r = classifyBtc(type, await fetchStats(address));
        checked++;
        if (r.verdict === "unused") idle++;
        else { idle = 0; used.push({ address, chain, index: i, ...r }); if (chain === 0) nextReceive = i + 1; }
        if (onProgress) onProgress(checked);
      }
    }
    const exposed = used.filter((u) => u.verdict.startsWith("exposed"));
    const sum = (list) => Math.round(list.reduce((s, u) => s + u.balance, 0) * 1e8) / 1e8;
    const reused = used.filter((u) => u.received > 1); // paid to more than once: one spend exposes them all
    return { checked, used, exposed, reused, nextReceive, balance: sum(used), exposedBalance: sum(exposed) };
  }

  // ---- Is this a safe place to move coins to? ----
  // ok: true / false, or null when the question doesn't apply (contracts).
  function destinationCheck(type, verdict) {
    if (verdict === "contract") return null;
    if (type === "p2tr") return { ok: false, text: "Not a safe place to move coins: Taproot addresses show their public key as soon as they're funded." };
    if (verdict.startsWith("exposed")) return { ok: false, text: "Not a safe place to move coins: its public key is already on-chain." };
    if (verdict === "hidden") return { ok: true, text: "Safe to move coins to, unless its key was used elsewhere (see above). A brand-new address is better still, so the coins aren't linked." };
    return { ok: true, text: "Safe to move coins to: it has never been used, so its key is hidden." };
  }

  // ---- Move to safety: an UNSIGNED transaction the user signs in their own wallet ----
  const PURPOSE = { p2pkh: 44, "p2sh-p2wpkh": 49, p2wpkh: 84, p2tr: 86 };
  const HARD = 0x80000000;

  function parseFingerprint(s) {
    return /^[0-9a-fA-F]{8}$/.test((s || "").trim()) ? parseInt(s.trim(), 16) >>> 0 : null;
  }

  // m/purpose'/0'/account' for a standard depth-3 account key, else null: without
  // the path a wallet can't tell which of its keys signs each input.
  function accountPath(account, script, testnet) {
    if (account.depth !== 3 || account.index < HARD) return null;
    return [PURPOSE[script] + HARD, (testnet ? 1 : 0) + HARD, account.index]; // coin type 1' = testnet
  }

  const hexToBytes = (h) => Uint8Array.from(h.match(/../g) || [], (b) => parseInt(b, 16));
  const sameBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

  // coins: [{ chain, index, txid, vout, value, prevHex }] -> one output to `dest`, every
  // input spent. Checks what the explorer said against the transaction it builds.
  function buildSweep(btc, { derive, script, coins, dest, feeRate, fingerprint }) {
    const path = accountPath(derive.account, script, derive.testnet);
    if (addressType(dest) === "p2tr") throw new Error("Don't move coins to a Taproot address: it shows its public key as soon as it's funded.");
    if (!path) throw new Error("This key isn't a standard wallet account key, so the transaction couldn't tell your wallet which keys sign. Use your wallet's own send screen.");
    if (fingerprint == null) throw new Error("Enter your wallet's master fingerprint: 8 characters, 0-9 and a-f.");
    if (!Number.isInteger(feeRate) || feeRate < 1 || feeRate > 500) throw new Error("Pick a fee rate between 1 and 500 sat/vB.");
    if (!coins.length) throw new Error("No confirmed coins on exposed addresses to move.");
    if (coins.length > 500) throw new Error("Over 500 coins to move: do it in parts from your wallet.");
    let destScript;
    try { destScript = btc.OutScript.encode(btc.Address(derive.net).decode(dest)); } catch (e) {
      throw new Error("The destination isn't a valid " + (derive.testnet ? "testnet" : "Bitcoin") + " address.");
    }
    let total = 0n;
    const inputs = coins.map((c) => {
      const pub = derive.pub(c.chain, c.index);
      const pay = payment(btc, script, pub, derive.net);
      const amount = BigInt(c.value);
      total += amount;
      const der = { fingerprint, path: [...path, c.chain, c.index] };
      const input = { ...pay, txid: c.txid, index: c.vout, witnessUtxo: { script: pay.script, amount } };
      delete input.type; delete input.address;
      if (script === "p2tr") {
        input.tapBip32Derivation = [[pub.slice(1), { hashes: [], der }]];
      } else {
        // Hardware wallets want the whole previous transaction; check it is the one claimed.
        const prev = btc.Transaction.fromRaw(hexToBytes(c.prevHex), { allowUnknownOutputs: true });
        const out = prev.getOutput(c.vout);
        if (prev.id !== c.txid || !out || out.amount !== amount || !sameBytes(out.script, pay.script))
          throw new Error("The explorer's data for a coin didn't check out. Nothing was built; try again later.");
        input.nonWitnessUtxo = hexToBytes(c.prevHex);
        input.bip32Derivation = [[pub, der]];
      }
      return input;
    });
    const r = btc.selectUTXO(inputs, [], "all", {
      feePerByte: BigInt(feeRate), changeAddress: dest, createTx: true, bip69: false, network: derive.net,
      allowLegacyWitnessUtxo: true,
    });
    if (!r || !r.tx) throw new Error("These coins are too small to cover the fee at this rate.");
    const tx = r.tx;
    const out = tx.outputsLength === 1 ? tx.getOutput(0) : null;
    if (!out || !sameBytes(out.script, destScript) || out.amount + r.fee !== total)
      throw new Error("The transaction didn't come out as expected. Nothing was built.");
    if (r.fee * 10n > total) throw new Error("Fees would take over 10% of these coins. Try a lower fee rate or wait for cheaper fees.");
    return { psbt: tx.toPSBT(), fee: r.fee, amount: out.amount, total, vsize: Math.ceil(r.weight / 4), inputs: coins.length };
  }

  // ---- Many addresses / xpubs at once ----
  // rows: [{ unit, balance, exposed }] -> per unit { total, exposed, pct }.
  function batchSummary(rows) {
    const out = {};
    for (const r of rows) {
      const t = out[r.unit] || (out[r.unit] = { total: 0, exposed: 0 });
      t.total += r.balance; t.exposed += r.exposed;
    }
    for (const t of Object.values(out)) {
      t.total = Math.round(t.total * 1e8) / 1e8;
      t.exposed = Math.round(t.exposed * 1e8) / 1e8;
      t.pct = t.total > 0 ? Math.round((t.exposed / t.total) * 1000) / 10 : 0;
    }
    return out;
  }

  // ---- When could a key break? ----
  // Quantum Threat Timeline Report 2025 (GRI / evolutionQ, March 2026), averaged
  // expert likelihood of a CRQC, pessimistic-optimistic interpretation of the bins.
  const TIMELINE = [
    { year: 2030, text: "Low: most of 26 experts put it under 5%; 8 put it at 5% or more" },
    { year: 2035, lo: 28, hi: 49 },
    { year: 2040, lo: 51, hi: 70 },
    { year: 2045, lo: 69, text: "at least 69%" },
  ];

  function timelineHtml(verdict) {
    const lead = {
      "exposed-structural": "This key is already public, so the balance is at risk from the day a large enough quantum computer exists.",
      "exposed-spent": "This key is already public, so the balance is at risk from the day a large enough quantum computer exists.",
      "hidden": "A hidden key is safe at rest. The risk starts when it spends: Google Quantum AI (2026) found a fast quantum computer could break a key in the minutes a transaction waits to confirm (about 10 on Bitcoin).",
    }[verdict] || "";
    const rows = TIMELINE.map((t) => {
      const label = t.text || `${t.lo}–${t.hi}%`;
      const bar = t.lo == null ? "" : `<span class="tl-bar"><span style="left:${t.lo}%;width:${(t.hi || 100) - t.lo}%"${t.hi ? "" : ' class="tl-open"'}></span></span>`;
      return `<tr><td class="mono">By ${t.year}</td><td>${bar}<span class="tl-label">${label}</span></td></tr>`;
    }).join("");
    return `<h4 class="tl-h">When could a quantum computer break it?</h4>`
      + (lead ? `<p>${lead}</p>` : "")
      + `<table class="tbl tl"><tbody>${rows}</tbody></table>`
      + `<p class="muted tl-note">Chance that a quantum computer able to break RSA-2048 within 24 hours exists, averaged over 26 experts
         (<a href="https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/">Quantum Threat Timeline Report 2025</a>).
         A Bitcoin key needs fewer resources than RSA-2048: about 1,200–1,450 logical qubits and under half a million physical qubits,
         running in minutes (<a href="https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf">Google Quantum AI, 2026</a>),
         so for Bitcoin these odds are, if anything, low. Nobody can give odds for one address: they are the same for every exposed key.</p>`;
  }

  const TEXT = {
    "exposed-structural": ["Public key exposed", "danger",
      "Taproot addresses put the public key on-chain the moment they receive coins. A large enough quantum computer could derive the private key from it."],
    "exposed-spent": ["Public key exposed", "danger",
      "This address has sent a transaction, which put its public key on-chain. A large enough quantum computer could derive the private key from it."],
    "hidden": ["Public key not yet exposed", "safe",
      "This address has only received, so only a hash of its key is on-chain. The key appears the first time it spends. " +
      "This check sees only this address's own spends: if the same key was ever paid to directly (early Bitcoin mining " +
      "rewards, such as the genesis address) or spent on a fork such as Bitcoin Cash, it is already public."],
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
  // Ethereum accounts have no change outputs: an account that has sent stays exposed.
  const ETH_ADVICE = {
    "exposed-spent": "Ethereum can't hide a key again once the account has sent. Keep long-term savings in an account that has never sent a transaction; there is no post-quantum account type on Ethereum yet.",
    "hidden": "Keep it receive-only for savings: the first transaction it sends exposes its key for good.",
  };

  const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));

  // A rate-limited reply has no CORS header, so the browser reports a network
  // error instead of 429: back off and retry before giving up.
  async function mempoolGet(path, asText, testnet) {
    let r;
    for (let attempt = 0; ; attempt++) {
      try {
        r = await fetch((testnet ? BTC_TEST_API : BTC_API) + path);
        if (r.status !== 429) break;
      } catch (e) {
        if (attempt >= 3) throw e;
      }
      if (attempt >= 3) break;
      await sleep(2000 * 2 ** attempt);
    }
    if (r.status === 400) throw new Error("The explorer does not recognise that address. Check it for typos.");
    if (!r.ok) throw new Error("The explorer answered " + r.status + ". Try again in a minute.");
    return asText ? r.text() : r.json();
  }
  const btcStats = (address) => mempoolGet("address/" + encodeURIComponent(address), false, isTestnet(address));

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
    const r = classifyBtc(type, await btcStats(address));
    if (isTestnet(address)) r.unit = "tBTC";
    return r;
  }

  const fmt = (n) => n.toLocaleString(undefined, { maximumFractionDigits: 8 });
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

  function renderAddress(out, res, type) {
    const [title, tone, why] = TEXT[res.verdict];
    const p2 = el("p"); p2.innerHTML = "<strong>What to do:</strong> ";
    p2.append((res.unit === "ETH" && ETH_ADVICE[res.verdict]) || ADVICE[res.verdict]);
    out.append(
      res.unit === "tBTC" ? testnetNote() : "",
      el("h3", "addr-verdict addr-" + tone, title),
      el("p", "mono", "Balance: " + fmt(res.balance) + " " + res.unit
        + (res.verdict.startsWith("exposed") && res.balance > 0 ? "  (at risk)" : "")),
      el("p", null, why), p2);
    const dest = destinationCheck(type, res.verdict);
    if (dest) out.append(el("p", dest.ok ? "addr-safe" : "addr-danger", dest.text));
    if (res.received > 1) out.append(reuseNote(`This address has been paid ${res.received} times.`));
    out.append(todoLink());
    if (TEXT[res.verdict] && res.verdict !== "unused" && res.verdict !== "contract") {
      const tl = el("div", "tl-wrap"); tl.innerHTML = timelineHtml(res.verdict); out.append(tl);
    }
  }

  // Reuse is what keeps exposing keys: the first spend reveals the key for every later payment too.
  function reuseNote(lead) {
    return el("p", "addr-warn", lead + " Reusing an address means one spend exposes the key for everything sent to it, before and after."
      + " Give out a new receive address each time: your wallet makes one under Receive.");
  }

  function testnetNote() {
    return el("p", "addr-note testnet-note", "Testnet4: practice coins with no value. Use it to try Move to safety before doing it for real.");
  }

  const WALLET_SCOPE = "Checked: whether the public keys behind these addresses are already on-chain. Not checked: how"
    + " your seed phrase and keys are stored, your devices, or other wallets. No Bitcoin or Ethereum account is fully"
    + " quantum-safe yet: a hidden key stays safe only until it signs, until the networks adopt post-quantum signatures.";

  // Ends every result: the checklist link, then what the check did and did not cover.
  function todoLink() {
    const box = el("div");
    const p = el("p"); const a = el("a", null, "Full checklist: what to do now ↓"); a.href = "#todo"; p.append(a);
    box.append(p, el("p", "addr-note muted", WALLET_SCOPE));
    return box;
  }

  function renderBatch(out, rows) {
    const sum = batchSummary(rows.filter((r) => !r.error));
    const units = Object.entries(sum);
    const anyExposed = units.some(([, t]) => t.exposed > 0);
    out.append(el("h3", "addr-verdict addr-" + (anyExposed ? "danger" : "safe"),
      units.length ? units.map(([u, t]) => `${fmt(t.exposed)} of ${fmt(t.total)} ${u} behind exposed keys (${t.pct}%)`).join(" · ")
        : "Nothing could be checked"));
    const wrap = el("div", "table-wrap");
    const t = el("table", "tbl wallet-tbl");
    t.innerHTML = "<thead><tr><th>Address / xpub</th><th>Status</th><th>Balance</th><th>Exposed</th></tr></thead>";
    const tb = el("tbody");
    for (const r of rows) {
      const tr = el("tr");
      const status = r.error ? r.error : r.exposed > 0 || r.verdict.startsWith("exposed") ? "Exposed"
        : (TEXT[r.verdict] ? TEXT[r.verdict][0] : r.verdict);
      tr.append(el("td", "mono", r.item.length > 20 ? r.item.slice(0, 10) + "…" + r.item.slice(-6) : r.item),
        el("td", r.error ? "addr-muted" : status === "Exposed" ? "addr-danger" : "addr-safe", status),
        el("td", "mono", r.error ? "" : fmt(r.balance) + " " + r.unit),
        el("td", "mono", r.error ? "" : fmt(r.exposed)));
      tb.append(tr);
    }
    t.append(tb); wrap.append(t); out.append(wrap);
    if (rows.some((r) => !r.error && r.verdict === "hidden")) {
      out.append(el("p", "addr-note muted", "\"Not yet exposed\" sees only each address's own spends: if the same key was"
        + " ever paid to directly (early Bitcoin mining rewards, such as the genesis address) or spent on a fork such as"
        + " Bitcoin Cash, it is already public."));
    }
    out.append(todoLink());
  }

  function renderWallet(out, w) {
    const tone = w.exposedBalance > 0 ? "danger" : "safe";
    const unit = w.unit || "BTC";
    if (unit === "tBTC") out.append(testnetNote());
    const title = w.exposedBalance > 0 ? fmt(w.exposedBalance) + " " + unit + " behind exposed keys"
      : w.used.length ? "No funds behind exposed keys" : "No activity found";
    out.append(
      el("h3", "addr-verdict addr-" + tone, title),
      el("p", "mono", `Wallet balance: ${fmt(w.balance)} ${unit} · ${w.used.length} used addresses, ${w.exposed.length} exposed · ${w.checked} checked`));
    const rows = w.used.filter((u) => u.balance > 0 || u.verdict.startsWith("exposed"))
      .sort((a, b) => b.balance - a.balance).slice(0, 50);
    if (rows.length) {
      const wrap = el("div", "table-wrap");
      const t = el("table", "tbl wallet-tbl");
      t.innerHTML = `<thead><tr><th>Address</th><th>Status</th><th>Balance (${unit})</th></tr></thead>`;
      const tb = el("tbody");
      for (const u of rows) {
        const tr = el("tr");
        tr.append(el("td", "mono", u.address.slice(0, 10) + "…" + u.address.slice(-6) + (u.chain ? " (change)" : "")),
          el("td", u.verdict.startsWith("exposed") ? "addr-danger" : "addr-safe", u.verdict.startsWith("exposed") ? "Exposed" : "Hidden"),
          el("td", "mono", fmt(u.balance)));
        tb.append(tr);
      }
      t.append(tb); wrap.append(t); out.append(wrap);
    }
    const advice = el("p"); advice.innerHTML = "<strong>What to do:</strong> ";
    advice.append(w.exposedBalance > 0
      ? "Move the exposed balances to fresh addresses in this wallet that have never spent, and let the wallet send change to new addresses."
      : "Keep spending from it the usual way: a modern wallet sends change to a new address each time, so balances stay behind hidden keys.");
    out.append(advice);
    if (w.reused && w.reused.length) {
      const n = w.reused.length;
      out.append(reuseNote(`${n} address${n > 1 ? "es were" : " was"} paid more than once.`));
    }
    if (w.exposedBalance > 0 && w.ctx) out.append(moveSection(w));
    out.append(todoLink());
    if (w.used.length) {
      const tl = el("div", "tl-wrap"); tl.innerHTML = timelineHtml(w.exposedBalance > 0 ? "exposed-spent" : "hidden"); out.append(tl);
    }
  }

  // Builds the unsigned sweep in the browser; the user signs it in their own wallet.
  function moveSection(w) {
    const { btc, derive, script } = w.ctx;
    const box = el("details", "move");
    const fresh = script === "p2tr" ? "" : derive(0, w.nextReceive);
    box.innerHTML = `<summary>Move the exposed coins to safety</summary>
      <p>This builds an <strong>unsigned</strong> transaction that moves every confirmed coin on this
        wallet's exposed addresses to one address whose key is still hidden. Nothing moves until you open
        it in your own wallet, check it there and sign it. Never paste a seed phrase or private key here.</p>
      <label for="mv-fp">Master fingerprint (8 characters; Sparrow: Settings, under the keystore; Electrum: Wallet → Information)</label>
      <input id="mv-fp" type="text" maxlength="8" autocomplete="off" spellcheck="false" placeholder="e.g. 73c5da0a" />
      <label for="mv-dest">Move to ${script === "p2tr"
        ? "(Taproot addresses always show their key, so use a bc1q… address from a non-Taproot wallet)"
        : "(the next unused receive address in this wallet)"}</label>
      <input id="mv-dest" type="text" autocomplete="off" spellcheck="false" />
      <label for="mv-fee">Fee rate, sat/vB (mempool.space's 30-minute estimate)</label>
      <input id="mv-fee" type="number" min="1" max="500" step="1" />
      <button class="btn btn-primary" id="mv-run" type="button">Build transaction</button>
      <div id="mv-msg" class="msg" role="alert"></div>
      <div id="mv-out"></div>`;
    const q = (id) => box.querySelector("#" + id);
    q("mv-dest").value = fresh;
    mempoolGet("v1/fees/recommended", false, derive.testnet).then((f) => { if (!q("mv-fee").value) q("mv-fee").value = f.halfHourFee; }).catch(() => {});
    q("mv-run").addEventListener("click", async () => {
      const run = q("mv-run"), msg = q("mv-msg"), outEl = q("mv-out");
      msg.className = "msg"; msg.textContent = ""; outEl.innerHTML = "";
      run.disabled = true; run.textContent = "Building…";
      try {
        const fingerprint = parseFingerprint(q("mv-fp").value);
        if (fingerprint == null) throw new Error("Enter your wallet's master fingerprint: 8 characters, 0-9 and a-f.");
        const dest = q("mv-dest").value.trim();
        const dt = addressType(dest);
        if (!dt || dt === "eth" || XPUB_VERSIONS[dt]) throw new Error("Move to a single Bitcoin address (1…, 3… or bc1q…).");
        if (isTestnet(dest) !== derive.testnet) throw new Error(derive.testnet ? "This is a testnet wallet: move to a testnet address (tb1q…)." : "That is a testnet address; this wallet is on the real Bitcoin network.");
        if (w.exposed.some((u) => u.address === dest)) throw new Error("That is one of the exposed addresses.");
        const check = destinationCheck(dt, classifyBtc(dt, await btcStats(dest)).verdict);
        if (!check.ok) throw new Error(check.text);
        const coins = [];
        let pending = 0;
        for (const u of w.exposed.filter((x) => x.balance > 0)) {
          await sleep(250);
          for (const x of await mempoolGet("address/" + u.address + "/utxo", false, derive.testnet)) {
            if (!x.status || !x.status.confirmed) { pending++; continue; } // an unconfirmed parent can still change
            coins.push({ chain: u.chain, index: u.index, txid: x.txid, vout: x.vout, value: x.value });
          }
        }
        if (script !== "p2tr") {
          const raw = {};
          for (const c of coins) {
            if (!raw[c.txid]) { await sleep(250); raw[c.txid] = (await mempoolGet("tx/" + c.txid + "/hex", true, derive.testnet)).trim(); }
            c.prevHex = raw[c.txid];
          }
        }
        renderPsbt(outEl, buildSweep(btc, { derive, script, coins, dest, feeRate: Number(q("mv-fee").value), fingerprint }), dest, pending, w.unit || "BTC");
      } catch (e) {
        msg.className = "msg error";
        msg.textContent = e.message && !/fetch/i.test(e.message) ? e.message : "Couldn't reach the blockchain explorer. Try again in a minute.";
      } finally {
        run.disabled = false; run.textContent = "Build transaction";
      }
    });
    return box;
  }

  function renderPsbt(box, r, dest, pending, unit) {
    let bin = "";
    for (const b of r.psbt) bin += String.fromCharCode(b);
    const b64 = btoa(bin);
    const btcAmt = (sats) => fmt(Number(sats) / 1e8) + " " + unit;
    const dl = el("a", "btn btn-primary", "Download .psbt");
    dl.href = URL.createObjectURL(new Blob([r.psbt], { type: "application/octet-stream" }));
    dl.download = "move-to-safety.psbt";
    const copy = el("button", "btn", "Copy as text");
    copy.type = "button";
    copy.addEventListener("click", () => navigator.clipboard.writeText(b64).then(() => { copy.textContent = "Copied"; }));
    const ta = el("textarea", "mono"); ta.readOnly = true; ta.rows = 3; ta.value = b64;
    ta.setAttribute("aria-label", "The unsigned transaction (PSBT, base64)");
    const steps = el("ol");
    steps.innerHTML = `<li>Open it in your wallet: Sparrow (File → Open Transaction) or Electrum (Tools → Load transaction).
        A hardware wallet signs through either.</li>
      <li><strong>Check the destination</strong> on your wallet's screen, and on the device if you have one. It must be exactly
        <span class="mono"></span>, and your wallet should show it as one of its own addresses. If it doesn't match, don't sign.</li>
      <li>Check the amount and fee, then sign and broadcast from your wallet.</li>`;
    steps.querySelector("span").textContent = dest;
    const qrBtn = el("button", "btn", "Show QR (air-gapped wallet)");
    qrBtn.type = "button";
    const qr = el("div", "move-qr"); qr.hidden = true;
    qrBtn.addEventListener("click", async () => {
      qrBtn.disabled = true;
      try {
        const { psbtEncoder, qrSvg } = await import("./vendor/ur.js");
        const enc = psbtEncoder(r.psbt);
        const frame = el("div", "move-qr-frame");
        qr.append(frame, el("p", "muted", `Animated QR (BC-UR, ${enc.fragmentsLength} part${enc.fragmentsLength === 1 ? "" : "s"}): scan it with your wallet's camera, e.g. Sparrow, Keystone, Passport or SeedSigner. Keep it on screen until the wallet says it's complete.`));
        qr.hidden = false; qrBtn.hidden = true;
        const show = () => { frame.innerHTML = qrSvg(enc.nextPart()); };
        show();
        // A single-part PSBT is a still image; a longer one cycles. Stops once the result is replaced.
        if (enc.fragmentsLength > 1) { const t = setInterval(() => { if (!frame.isConnected) clearInterval(t); else show(); }, 300); }
      } catch (e) {
        qrBtn.disabled = false; qrBtn.textContent = "Couldn't load the QR code; try again";
      }
    });
    const row = el("div", "move-actions"); row.append(dl, copy, qrBtn);
    box.append(
      el("h4", "tl-h", "Ready to sign in your wallet"),
      el("p", "mono", `${r.inputs} coin${r.inputs === 1 ? "" : "s"} · ${btcAmt(r.total)} in · fee ${btcAmt(r.fee)} (${r.vsize} vB) · ${btcAmt(r.amount)} arrives`),
      row, qr, ta, steps);
    if (pending) box.append(el("p", "muted", `${pending} unconfirmed coin${pending === 1 ? " was" : "s were"} left out; move ${pending === 1 ? "it" : "them"} once confirmed.`));
  }

  function init() {
    const input = document.getElementById("addr-input");
    const btn = document.getElementById("addr-run");
    const msg = document.getElementById("addr-msg");
    const out = document.getElementById("addr-result");
    const xrow = document.getElementById("xpub-row");
    const xtype = document.getElementById("xpub-type");
    const page = document.getElementById("timeline");
    if (page) page.innerHTML = timelineHtml("");
    if (!input || !btn) return;

    const binput = document.getElementById("batch-input");
    const bbtn = document.getElementById("batch-run");
    const lines = () => (binput ? binput.value.split(/[\s,]+/).filter(Boolean) : []);
    const syncXpubRow = () => {
      const picks = (v) => ["xpub", "tpub"].includes(addressType(v)); // the prefix doesn't say legacy or Taproot
      if (xrow) xrow.hidden = !picks(input.value) && !lines().some(picks);
    };
    input.addEventListener("input", syncXpubRow);
    if (binput) binput.addEventListener("input", syncXpubRow);
    const paced = async (a) => { await sleep(250); return btcStats(a); };
    let btc = null; // vendor bundle, loaded on first xpub
    async function checkWallet(address, type, onProgress) {
      btc = btc || await import("./vendor/btc.js");
      const script = XPUB_SCRIPT[type] || (xtype && xtype.value) || "p2pkh";
      const derive = makeDeriver(btc, address, script);
      const w = await scanWallet(derive, script === "p2tr" ? "p2tr" : script, paced, onProgress);
      return Object.assign(w, { ctx: { btc, derive, script }, unit: derive.testnet ? "tBTC" : "BTC" });
    }

    async function runBatch() {
      const items = [...new Set(lines())];
      msg.className = "msg"; out.hidden = true;
      if (!items.length) { msg.className = "msg error"; msg.textContent = "Paste at least one address or xpub."; return; }
      if (items.length > 50) { msg.className = "msg error"; msg.textContent = "Up to 50 at a time, so the free explorers aren't overloaded."; return; }
      bbtn.disabled = true;
      const rows = [];
      try {
        for (const [i, item] of items.entries()) {
          bbtn.textContent = `Checking ${i + 1} of ${items.length}…`;
          const type = addressType(item);
          try {
            if (!type) throw new Error("Not an address or xpub");
            if (XPUB_VERSIONS[type]) {
              const w = await checkWallet(item, type);
              rows.push({ item, unit: w.unit, verdict: w.exposedBalance > 0 ? "exposed-spent" : w.used.length ? "hidden" : "unused",
                balance: w.balance, exposed: w.exposedBalance });
            } else {
              if (type !== "eth") await sleep(250);
              const r = await lookup(item, type);
              rows.push({ item, unit: r.unit, verdict: r.verdict, balance: r.balance,
                exposed: r.verdict.startsWith("exposed") ? r.balance : 0 });
            }
          } catch (e) {
            rows.push({ item, error: e.message && !/fetch/i.test(e.message) ? e.message : "Explorer unreachable" });
          }
        }
        out.innerHTML = ""; renderBatch(out, rows); out.hidden = false;
      } finally {
        bbtn.disabled = false; bbtn.textContent = "Check all";
      }
    }
    if (bbtn) bbtn.addEventListener("click", runBatch);

    async function run() {
      const address = input.value.trim();
      const type = addressType(address);
      syncXpubRow();
      msg.className = "msg"; out.hidden = true;
      if (!type) {
        msg.className = "msg error";
        msg.textContent = "That doesn't look like a Bitcoin address (1…, 3…, bc1…), a wallet's xpub / ypub / zpub, or an Ethereum address (0x…).";
        return;
      }
      btn.disabled = true; btn.textContent = "Checking…";
      try {
        out.innerHTML = "";
        if (XPUB_VERSIONS[type]) {
          renderWallet(out, await checkWallet(address, type, (n) => { btn.textContent = "Checked " + n + "…"; }));
        } else {
          renderAddress(out, await lookup(address, type), type);
        }
        out.hidden = false;
      } catch (e) {
        msg.className = "msg error";
        msg.textContent = e.message && !/fetch/i.test(e.message) ? e.message
          : "Couldn't reach the blockchain explorer. Check your connection and try again.";
      } finally {
        btn.disabled = false; btn.textContent = "Check";
      }
    }
    btn.addEventListener("click", run);
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
    document.querySelectorAll(".addr-chip").forEach((c) =>
      c.addEventListener("click", () => { input.value = c.dataset.addr; run(); }));
  }

  if (typeof module !== "undefined") module.exports = { addressType, isTestnet, accountPath, batchSummary, buildSweep, classifyBtc, classifyEth, destinationCheck, makeDeriver, parseFingerprint, scanWallet, timelineHtml };
  else document.addEventListener("DOMContentLoaded", init);
})();
