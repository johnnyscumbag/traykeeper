# TrayKeeper

TrayKeeper is a Windhawk project for preserving the order of Windows 11 notification-area icons while allowing users to choose how manual reordering works.

It is based on [Tray Order Lock](https://github.com/Yusseter/tray-order-lock), created by **Yusseter**. The original project and its MIT attribution are preserved in [`LICENSE`](LICENSE).

The current Windhawk source still identifies itself as Tray Order Lock (`tray-order-lock`, version `0.2.0`). TrayKeeper is the project and fork identity used for its documentation and development snapshots; this README does not rename or replace the production source.

## Status

Longer-term real-world use of Tray Order Lock 0.2.0 exposed order drift in **Preserve order, allow manual changes** mode: some icons moved from positions users had previously chosen. Development fixes for the reported drift are now in place and are awaiting validation through daily use.

Official Windhawk submission remains paused pending validation of the fixes. TrayKeeper relies on internal Windows taskbar symbols and interfaces, which can change between Windows builds.

## Implemented functionality

The current mod source provides two ordering modes.

### Lock all reordering

- Blocks notification-area icon move requests.
- Prevents manual tray reordering while this mode is active.
- Does not directly modify `UIOrderList`.

### Preserve order, allow manual changes

- Learns successful manual moves and stores a canonical logical order in Windhawk local storage.
- Restores known icons to their canonical relative positions when they are recreated.
- Uses Windows' notification-area move path for restoration; it does not directly write or reconstruct `UIOrderList`.
- Identifies icons by `IconGuid` when available, or by a version-normalized executable path and UID.
- Preserves an icon's position across an update or relaunch when its previous and current identities can be matched without ambiguity. Ambiguous or unsupported cases are left untouched.

New icons have two placement policies: **Use Windows default position** and **Place new icons at the end**. Windows-default placement is adopted into the canonical order without moving the icon when a safe relation can be determined; the at-end policy places new icons at the end of the overflow area. Both policies were validated during inherited Tray Order Lock 0.2.0 testing on Windows 11 25H2, build 26200.8973. The remaining concern is validating their behavior on newer Windows builds.

The mod writes diagnostic logs under `%LOCALAPPDATA%\TrayOrderLock\Logs` and prunes older files when the folder exceeds 64 MB. Logs can contain tray executable paths and tooltips; review them before sharing.

## Planned development

The longer-term goal is to preserve the tray as the user arranged it, including each icon's order and whether it belongs in the visible tray or Windows overflow area.

Planned work includes:

- Continue validating the order-drift fixes through daily use on current Windows builds.
- Improve regression coverage for identity changes, delayed metadata, and new-icon placement.
- Investigate persistent visible/overflow state, including learning manual visibility changes and restoring them after an icon is recreated.

**Visibility persistence is not implemented.** The plan keeps the normal Windows notification-area interface and does not create custom tray folders.

## Requirements and validation

- Windows 11
- 64-bit Explorer
- Windhawk

The inherited 0.2.0 validation on Windows 11 25H2, build 26200.8973, confirmed manual move learning and persistence, restoration of known icons, persistence across Explorer restarts, safe handling of user-initiated moves, both new-icon placement policies, the Lock all reordering behavior, and Explorer stability during the final test sequence. This does not establish that later identity-continuity fixes work reliably on newer Windows builds.

The repository tests exercise extracted logic with simulated state. They do not cover Explorer hooks; those require runtime validation in Windhawk. Run the tests with Python 3 and `g++` or `clang++` available:

```powershell
pwsh scripts/run-tests.ps1
```

## Local installation

TrayKeeper is not available in the official Windhawk catalog. To load the current root mod for local use:

1. Open Windhawk and create a new local mod.
2. Open the repository's root `tray-order-lock.wh.cpp` file and copy its complete contents into the local mod editor.
3. Compile the mod in Windhawk.
4. Enable it in Windhawk.
5. Open the mod's settings and choose the ordering behavior and new-icon placement policy.

The snapshot DLL under `snapshots/` is a development preview, not the normal installation file. Its status is **Build verified; runtime integration testing pending**.

## Research and repository layout

See [`docs/research.md`](docs/research.md) for the existing technical investigation; this README summarizes the project without duplicating that research.

The current repository layout is:

```text
.editorconfig
.gitattributes
.gitignore
.markdownlint-cli2.jsonc
.github/
└── workflows/
    └── tests.yml
.vscode/
├── c_cpp_properties.json
├── extensions.json
└── tasks.json
docs/
└── research.md
research/
├── analyzers/
│   ├── system-tray-index-analyzer.wh.cpp
│   ├── taskbar-symbol-enumerator.wh.cpp
│   ├── tray-add-path-analyzer.wh.cpp
│   └── tray-order-lock-analyzer.wh.cpp
└── experiments/
    ├── chatgpt-stable-tray-id-test.wh.cpp
    ├── nvidia-stable-tray-id-test.wh.cpp
    └── stable-tray-icons.wh.cpp
scripts/
├── copy-mod-to-clipboard.ps1
└── run-tests.ps1
tests/
└── *_test.py
tray-order-lock.wh.cpp
README.md
LICENSE
```

The test runner discovers the existing `tests/*_test.py` files. The configuration files set text formatting, Markdown linting, editor recommendations, and the Windows CI test workflow.

## VS Code workflow

With a `.wh.cpp` file active in VS Code, press **Ctrl+Shift+B** to run the default task **Copy active Windhawk mod to clipboard**. The task copies the complete active source file to the clipboard. Windhawk still handles compiling the mod and runtime testing.

## Attribution and license

Production Tray Order Lock releases use normal semantic-version tags:

```text
vX.Y.Z
```

Research checkpoints keep tool-specific annotated tag names so multiple analyzers can coexist in the repository.

TrayKeeper is based on [Tray Order Lock](https://github.com/Yusseter/tray-order-lock) by [Yusseter](https://github.com/Yusseter). The original MIT license and copyright notice remain in [`LICENSE`](LICENSE).
