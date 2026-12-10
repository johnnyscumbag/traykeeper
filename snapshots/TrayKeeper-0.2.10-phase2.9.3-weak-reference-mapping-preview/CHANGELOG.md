# Changelog

## 0.2.10, Phase 2.9.3 weak-reference mapping preview

Phase 2.9.3 integration continues the Phase 2.9.2 work. The source header remains `0.2.10-phase2.9.3-integration`.

Compared with `TrayKeeper-2.9.2-integration-symbol-scan-prioritized.cpp`, the final corrected source has 397 insertions and 163 deletions. This source-level comparison includes the descriptive corrections below; executable logic was not changed during this review.

The reviewed candidate's weak-reference mapping:

- Stores owned weak-reference interfaces for live icon mappings instead of retaining long-lived raw COM object pointers.
- Resolves a temporary strong reference for each lookup operation.
- Uses implementation addresses only as mapping keys, not as object handles to dereference.
- Preserves separate instances that share one Windows identity and uses instance tokens for exact stale-entry cleanup.
- Keeps deferred-placement records free of COM pointers and releases replaced mapping owners outside the mapping lock.

Review corrections:

- Replaced the stale embedded “normal Phase 2.8 test build” text and matching code comment with the Phase 2.9.3 preview identity.
- Clarified that the listed 0.2.0 behaviors are inherited Tray Order Lock functionality.
- Clarified that predecessor `IsPromoted` restoration uses prior Windows registry state and is not a separate user-configurable visibility preference persisted in TrayKeeper's canonical-order data.
- Rebuilt the DLL from the corrected source using the Windhawk bundled x64 Clang configuration and actual editor response file. See `BUILD-METADATA.txt` for final hashes, command, exit status, warnings, and PE validation.

A separate temporary diagnostic mod observed weak-reference creation, agility, resolution, expiration, and replacement behavior for Steam notification-area icon instances. That probe tested weak-reference mechanics only; it did not test candidate integration with TrayKeeper.

**Status: Build verified; runtime integration testing pending.**
