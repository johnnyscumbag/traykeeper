# Weak-reference mapping preview

**Status: Build verified; runtime integration testing pending.**

This directory preserves the reviewed Phase 2.9.3 weak-reference mapping candidate as a development snapshot. It is not a release and must not replace or be enabled as the production TrayKeeper mod.

## Contents and provenance

- `TrayKeeper-0.2.10-phase2.9.3-weak-reference-mapping-preview.wh.cpp` — derived from the exact reviewed source uploaded in the originating conversation. Only stale embedded documentation and a matching code comment were corrected; executable logic was not changed.
- `TrayKeeper-0.2.10-phase2.9.3-weak-reference-mapping-preview.dll` — rebuilt from this corrected source with the same Windhawk bundled Clang configuration and editor response file documented in `BUILD-METADATA.txt`.
- `BUILD-METADATA.txt` — original and final hashes, build command/result, warnings, PE architecture, phase lineage, source comparison, and separate probe evidence.
- `CHANGELOG.md` — reviewed candidate behavior and the documentation-only corrections made in this review.

The source header identifies project version `0.2.10` and source phase `2.9.3-integration`. Phase 2.9.3 continues the Phase 2.9.2 integration work. Neither label was changed. The embedded Windhawk readme now names the Phase 2.9.3 preview instead of a Phase 2.8 test build and clarifies inherited Tray Order Lock 0.2.0 behavior.

## Runtime status

A separate temporary diagnostic mod tested weak-reference mechanics with Steam notification-area icon instances: creation, agility queries, resolution, expiration, and replacement. It did **not** test integration of this candidate DLL with TrayKeeper. The candidate has not been installed or enabled in Windhawk; candidate runtime integration testing remains pending.

The source retains restoration of a uniquely identified predecessor's Windows `IsPromoted` state during an identity update. That is distinct from persisting a separate user-configurable visible/overflow preference in TrayKeeper's canonical-order data.
