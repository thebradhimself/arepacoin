# Arepacoin security review findings

Scanned commit: `6c4a5331b0c1497d66fb75fc92b7d7ed22a7c0fb`  
Scope: injection, path traversal, SwiftTX/masternode logic, alerts, RPC file writes, unsafe deserialization (src/ + contrib/, tests skipped).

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

## Explicit negatives

| Topic | Result |
| --- | --- |
| Bitcoin historical alert-key CVE | **Not applicable.** Mainnet `vAlertPubKey` (`src/chainparams.cpp:112`) starts with `0x00`, so `CPubKey` is invalid and `Verify` fails closed. Bytes ≠ Bitcoin alert key. |
| P2P → `system()` / `popen` | Only `-alertnotify`/`-blocknotify`/`-walletnotify` → `runCommand`; not attacker-controlled without local config + (for alerts) a valid alert key. |
| contrib command injection | No validated medium+ user-facing sink. |
| Format-string / money overflow coin creation | No validated medium+ path from attacker input to coin creation in this pass. |
