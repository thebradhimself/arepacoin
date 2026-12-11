# Arepacoin security review findings

Scanned commit: `6c4a5331b0c1497d66fb75fc92b7d7ed22a7c0fb`  
Scope: (1) injection / SwiftTX / RPC path writes; (2) Cryptography, Secrets, TLS, Alert/Spork keys, Zerocoin, protocol crypto.

## HIGH — AREPA-001: Rejected SwiftTX `ix` permanently poisons `mapLockedInputs`

**Attacker:** unauthenticated P2P peer  
**Impact:** Freeze arbitrary mature UTXOs in the victim mempool; with default `SPORK_3_SWIFTTX_BLOCK_FILTERING`, reject blocks that spend them (node-local consensus failure until restart). Facilitates double-spends against services trusting that node.

### Attack chain

1. Connect to a synced peer with SwiftTX active (`SPORK_2` default is a past timestamp → active).
2. Build a tx spending victim mature UTXOs (≥5 conf), normal P2PKH outputs, fee ≥ 0.01 COIN, **invalid signatures**.
3. Send P2P `ix`.
4. `IsIXTXValid` / `CreateNewLock` proceed; `AcceptToMemoryPool` fails.
5. Rejected branch still inserts every `prevout` into `mapLockedInputs`.
6. Legitimate spends fail mempool admission (`tx-lock-conflict`); blocks may fail `CheckBlock` under SPORK_3.
7. `CleanTransactionLocksList` only clears `mapLockedInputs` when the tx is still in `mapTxLockReq` — rejected-only entries persist for the process lifetime.

### Evidence

```92:105:src/swifttx.cpp
        } else {
            mapTxLockReqRejected.insert(make_pair(tx.GetHash(), tx));
            // ...
            BOOST_FOREACH (const CTxIn& in, tx.vin) {
                if (!mapLockedInputs.count(in.prevout)) {
                    mapLockedInputs.insert(make_pair(in.prevout, tx.GetHash()));
                }
            }
```

```432:445:src/swifttx.cpp
            if (mapTxLockReq.count(it->second.txHash)) {
                CTransaction& tx = mapTxLockReq[it->second.txHash];
                BOOST_FOREACH (const CTxIn& in, tx.vin)
                    mapLockedInputs.erase(in.prevout);
                // ...
            }
            mapTxLocks.erase(it++);
```

```1563:1570:src/main.cpp
    BOOST_FOREACH (const CTxIn& in, tx.vin) {
        if (mapLockedInputs.count(in.prevout)) {
            if (mapLockedInputs[in.prevout] != tx.GetHash()) {
                return state.DoS(0,
                    error("AcceptToMemoryPool : conflicts with existing transaction lock: %s", reason),
                    REJECT_INVALID, "tx-lock-conflict");
```

```3925:3937:src/main.cpp
    if (IsSporkActive(SPORK_3_SWIFTTX_BLOCK_FILTERING)) {
        BOOST_FOREACH (const CTransaction& tx, block.vtx) {
            // ...
                    if (mapLockedInputs.count(in.prevout)) {
                        if (mapLockedInputs[in.prevout] != tx.GetHash()) {
                            // ...
                            return state.DoS(0, error("CheckBlock() : found conflicting transaction with transaction lock"),
                                REJECT_INVALID, "conflicting-tx-ix");
```

---

## HIGH — AREPA-002: SwiftTX `txlvote` stored before signature validation

**Attacker:** unauthenticated P2P peer  
**Impact:** InstantSend locks never complete on the victim; IX-finality merchants can be double-spent.

### Attack chain

1. Learn/predict top masternode `vin`s for the lock height (public list).
2. For each, send `txlvote` with that `vinMasternode`, target `txHash`, garbage signature.
3. `GetHash()` = `vin.hash + vin.n + txHash` (no signature material).
4. `mapTxLockVote.insert` runs **before** `SignatureValid()`.
5. Invalid vote occupies the slot; the real masternode vote is ignored as a duplicate.
6. Lock never reaches 6-of-10 signatures.

### Evidence

```132:138:src/swifttx.cpp
        if (mapTxLockVote.count(ctx.GetHash())) {
            return;
        }

        mapTxLockVote.insert(make_pair(ctx.GetHash(), ctx));

        if (ProcessConsensusVote(pfrom, ctx)) {
```

```452:455:src/swifttx.cpp
uint256 CConsensusVote::GetHash() const
{
    return vinMasternode.prevout.hash + vinMasternode.prevout.n + txHash;
}
```

---

## MEDIUM — AREPA-003: `dumpwallet` / `backupwallet` unrestricted path write

**Attacker:** RPC-authenticated caller escalating to arbitrary filesystem write as the daemon user  
**Impact:** Overwrite arbitrary writable paths; `dumpwallet` can place private-key material at a chosen path.

### Evidence

```350:351:src/rpcdump.cpp
    ofstream file;
    file.open(params[0].get_str().c_str());
```

```889:896:src/walletdb.cpp
                filesystem::path pathSrc = GetDataDir() / wallet.strWalletFile;
                filesystem::path pathDest(strDest);
                if (filesystem::is_directory(pathDest))
                    pathDest /= wallet.strWalletFile;
                // copy_file / stream copy with overwrite, no datadir jail
```

---

## HIGH — AREPA-004: Zerocoin spend `Verify()` skipped (IBD or tip older than 24h)

**Attacker:** anyone who can mine/relay a crafted zerocoin spend while `SPORK_17_ENABLE_ZEROCOIN` is active and nodes skip crypto checks  
**Impact:** Unbacked zPIV→PIV redemption (supply inflation). Accumulator/serial ZK proofs are not checked.

**Precondition:** `SPORK_17` default is **OFF** (`4070908800` / 2099-01-01). Exploitable only after spork activation. Full mint/spend RPC + consensus code remains compiled and gated only by that spork.

### Attack chain

1. Activate `SPORK_17` (spork key) to a past timestamp.
2. Wait for tip age ≥ 24h (stall/partition) or target IBD nodes.
3. `CheckTransaction` sets `fVerifySignature = !IsInitialBlockDownload() && (tip age < 24h)`.
4. `CheckZerocoinSpend` skips `CoinSpend::Verify` when that flag is false, but still accepts unique serials and credits outputs up to claimed denomination.
5. Attacker publishes a spend with garbage proofs paying themselves; stale-tip miners/IBD accept it; `ConnectBlock` does not re-verify.

### Evidence

```1432:1435:src/main.cpp
            // Do not require signature verification if this is initial sync and a block over 24 hours old
            bool fVerifySignature = !IsInitialBlockDownload() && (GetTime() - chainActive.Tip()->GetBlockTime() < (60*60*24));
            if (!CheckZerocoinSpend(tx, fVerifySignature, state))
                return state.DoS(100, error("CheckTransaction() : invalid zerocoin spend"));
```

```1328:1340:src/main.cpp
        // Skip signature verification during initial block download
        if (fVerifySignature) {
            // ...
            if(!newSpend.Verify(accumulator))
                return state.DoS(100, error("CheckZerocoinSpend(): zerocoin spend did not verify"));
        }
```

```57:61:src/libzerocoin/CoinSpend.cpp
bool CoinSpend::Verify(const Accumulator& a) const
{
    return (a.getDenomination() == this->denomination) && commitmentPoK.Verify(...) && accumulatorPoK.Verify(...) && serialNumberSoK.Verify(...);
}
```

**Mitigation:** Always verify spends for mempool and ConnectBlock; or remove Zerocoin / keep SPORK_17 permanently disabled and delete mint/spend consensus paths.

---

## MEDIUM — AREPA-005: RPC SSL allows TLS 1.0 (TLS 1.1 not disabled)

**Attacker:** on-path adversary to `-rpcssl` RPC  
**Impact:** Downgrade to TLS 1.0; exposure/tampering risk for RPC Basic auth and wallet-controlling JSON.

### Evidence

```647:669:src/rpcserver.cpp
    rpc_ssl_context = new ssl::context(*rpc_io_service, ssl::context::sslv23);
    // ...
        rpc_ssl_context->set_options(ssl::context::no_sslv2 | ssl::context::no_sslv3);
        // ...
        string strCiphers = GetArg("-rpcsslciphers", "TLSv1.2+HIGH:TLSv1+HIGH:!SSLv2:!aNULL:!eNULL:!3DES:@STRENGTH");
        SSL_CTX_set_cipher_list(rpc_ssl_context->impl(), strCiphers.c_str());
```

```112:113:src/pivx-cli.cpp
    ssl::context context(io_service, ssl::context::sslv23);
    context.set_options(ssl::context::no_sslv2 | ssl::context::no_sslv3);
```

```93:93:contrib/debian/examples/pivx.conf
#rpcsslciphers=TLSv1+HIGH:!SSLv2:!aNULL:!eNULL:!AH:!3DES:@STRENGTH
```

**Mitigation:** `SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1` (or TLS 1.3-only); default ciphers TLS 1.2+ only; fix debian example.

---

## MEDIUM — AREPA-006: RPC TLS is classical-only (no post-quantum hybrid)

**Attacker:** harvest-now-decrypt-later / future CRQC against recorded `-rpcssl` sessions  
**Impact:** Long-term confidentiality failure for RPC credentials and admin commands.

**Evidence:** `src/rpcserver.cpp:647-669` and `src/pivx-cli.cpp:110-115` — Boost.Asio/OpenSSL classical ECDHE/RSA only; no hybrid ML-KEM (or similar) configuration.

**Mitigation:** TLS 1.3 + hybrid PQ KEX on RPC (or terminate behind a PQ-capable proxy and disable built-in `-rpcssl`).

---

## Explicit negatives

| Topic | Result |
| --- | --- |
| Hardcoded alert/spork/masternode **private** keys | **None found.** Public spork keys (`04…`) only; alert pubkey invalid (`00…`); example masternode WIF is testnet-version comment text. |
| Bitcoin historical alert-key CVE / forgeable alerts | **Not applicable / fail-closed.** `vAlertPubKey` invalid → `CPubKey::Verify` false. |
| secp256k1 ECDSA as “weak crypto” | **Not reported** (expected Bitcoin-family curve). |
| Zerocoin active on mainnet by default | **Default OFF** (SPORK_17 → 2099). AREPA-004 is conditional on activation. |
| Wallet KDF iterations | Floor **25000** — not extremely low. |
| `random.cpp` for keys | `GetRandBytes` → OpenSSL `RAND_bytes` (assert on failure). |
| BIP38 / Obfuscation theft | No validated medium+ remote theft chain this pass. |
| `src/httpserver` | **Not in tree**; RPC TLS is `rpcserver.cpp`. |
| P2P → `system()` / `popen` | Only notify hooks from local config. |
| contrib command injection | No validated medium+ user-facing sink. |
