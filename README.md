![Reborn logo](https://i.imgur.com/DUZk08U.png)

# Reborn-Client

Windows desktop client for Counter-Strike: Reborn (C++20, Win32, WebView2).

Handles web auth, `csreborn://` URI protocol (`inspect`, `connect`, `open`, `run`), SHA-256 game file verification, ECDSA P-256 signed updates, Workshop map sync, Steam Cloud config sync, friends/chat windows, and game launch.

## Layout

- `src/` - Win32 host, WebView2 bridge, verifier, updater, cloud/workshop sync, unit tests (`tests.cpp`)
- `ui/` - embedded HTML/CSS views
- `assets/` - UI graphics and `manifest.tsv` (game file SHA-256 manifest)
- `res/` - icon, app manifest, resource script (`assets.rc`)
- `scripts/generate_manifest.py` - regenerates `assets/manifest.tsv` from Steam depots and a game install
- `third_party/` - `nlohmann/json` and x64 WebView2 static loader

## Build

Requires Windows x64, Visual Studio 2022 (MSVC), and CMake 3.22+.

```bat
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release --parallel
```

Outputs `build/Release/csreborn-launcher.exe` and `build/Release/csreborn-launcher-tests.exe`.

## Manifest & Tests

After changing files in the game directory, update `assets/manifest.tsv` (configure paths in `scripts/generate_manifest.py`), touch `res/assets.rc` so resources re-embed, rebuild, and run:

```bat
.\build\Release\csreborn-launcher-tests.exe
```
