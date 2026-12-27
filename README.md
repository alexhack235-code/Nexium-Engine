# Nexium Engine

**Nexium Engine** is a cross-platform native runtime, rendering, and physics core written in **Rust, C, Assembly, and `#![no_std]` WebAssembly**. It is designed to offload cryptography, transient local storage, gesture physics, prefix search indexing, text/layout math, and hardware-tier scheduling out of JavaScript/WebView threads—or drive standalone Pixel-mode applications through a decoupled manifest (`nexium.toml`) and ABI (`nexium_abi`).

---

## Architecture Overview

Nexium splits responsibilities between portable Rust workspace crates and thin OS-specific backends:

- **Decoupled App ABI (`nexium_abi`)**: Defines `NEXIUM_ABI_VERSION` (`0x0002_0000`), capability flags (`CAP_CRYPTO`, `CAP_JOURNAL`, `CAP_TRIE`, `CAP_PHYSICS`, `CAP_POWER`, `CAP_PIXEL`, `CAP_LAYOUT`, `CAP_TEXT`), `EngineManifestConfig` (`nexium.toml` parser supporting `Pixel` and `Hybrid` modes), and zero-copy SPSC ring / frame arena primitives.
- **Asset Compressor & Streaming Pak (`crates/nexium_pak`)**: Zero-dependency `.nxpak` binary packager + pure-Rust LZ4 block (`lz4`) and multi-block chunked streaming (`lz4c`, default `64 KiB` chunks) codecs with SHA-256 & 64-bit FNV-1a integrity, aligned byte offsets for HTTP `Range` (`206 Partial Content`) streaming, automatic passthrough for pre-compressed media/GPU assets (`.png`, `.webp`, `.ktx2`, `.ogg`, `.mp4`), plus pure-Rust vertex `snorm16` / octahedral normal quantizers (`quantize_vec3_snorm16`, `quantize_oct_normal`) and mipmapped BC1 KTX2 encoding (`encode_rgba_to_bc1_ktx2`).
- **Core Native Engine (`crates/nexium_engine`)**:
  - `crypto.rs` — RFC 8439 ChaCha20-Poly1305 AEAD envelope sealing/opening (`seal_hex` / `open_hex`) and SHA-256 hashing.
  - `journal.rs` — App-private ephemeral `.njl` binary journal with TTL tracking (`append`, `read_window`, `delete_message`, `purge_expired`, `wipe_all`).
  - `sticker_trie.rs` — Prefix trie (`StickerTrie`) sorted by favorite and recency scores for 25,000+ entries.
  - `desktop_host.rs` — Loopback static host (`8` worker threads) supporting HTTP/1.1 `Connection: keep-alive` socket reuse (up to `64` requests per socket), `206` HTTP byte ranges, bounded `256 MiB` LRU eviction on `pak_cache/`, and the `/__nex_native/*` JSON-RPC bridge (`capabilities`, `sha256`, `sticker-trie/*`, `power-status`, `game-governor`, `/__nex_native/pak/manifest|warm|read`, working-set trim, path sanitization).
  - `power.rs`, `physics.rs`, `ffi.rs` — Thermal/charging power policies and C ABI exports (`include/nexium_engine.h`).
- **Rendering, Text, Layout, Input & GPU Pacing**:
  - `nexium_hal_gpu` — Pipeline pre-warming, triple-buffered mailbox updates, and host GPU/VSync pacing (`vsync_pacer` respects power caps and tracks dropped frames).
  - `nexium_pixel` — Damage region tracking and SDF compositor with thermal blur throttling.
  - `nexium_layout` — Flex row solver, transform-only fast path, and virtualized slot windowing.
  - `nexium_text` — Mixed-script BiDi/shaper + glyph atlas packing with grapheme/ZWJ emoji and Yoruba diacritic preservation.
  - `nexium_input` — Gesture arena (distinguishing edge-swipe, back, scroll, and tap) and IME buffer semantics.
- **Web-Game Accelerator & JS SDK (`sdk/nexium-game-boost.js`, `sdk/nexium-pak-worker.js`)**: Drop-in ES modules connecting WebGL2/WebGPU/Canvas2D games to a multi-worker `.nxpak` streaming pool (`lz4` & `lz4c` chunked) with priority scheduling (`0..2`), `AbortSignal` cancellation, bounded O(1) LRU `ImageBitmap` / `ArrayBuffer` caching (`maxCacheBytes`), `detectWasmSimd()` auto-selection of SIMD128 WASM, `KHR_parallel_shader_compile` async warmup, predictive `qualityTier` (`0..3`) shedding before dynamic DPR scaling, `connectPhysics()`, and `connectFrustumCuller()`.
- **`no_std` WebAssembly Core (`backend/rust_physics_wasm`, ABI `106`)**: Dual universal scalar (`nexium_physics.wasm`, `25,574` B) and SIMD128 (`nexium_physics_simd.wasm`, `25,574` B) builds (`wasm32-unknown-unknown`) with zero heap allocations—covering 8-channel 4× sub-stepped harmonic springs, hyperbolic rubber-band swipe damping, bidirectional 50-item chat windowing, FNV-1a hashing, UTF-8 query scoring, `nex_lz4_decompress_block` (`364.4 MB/s` SIMD128 vs `222.4 MB/s` scalar in Node WASM benchmark), a 2,048-body SoA spatial-hash collision solver (`1.0011 ms` SIMD128 / `1.2434 ms` scalar avg/frame for 2,000 active colliding bodies), and a 4,096-instance 3D frustum AABB culler + column-major `mat4` packer (`nex_game_cull_aabbs_frustum` + `nex_game_pack_instance_mat4s`: `0.3936 ms` SIMD128 / `0.4963 ms` scalar for 4,096 instances).
- **OS-Specific Hosts & Assembly Layers**:
  - **Android**: `android_cpp/` (`nexium_c_core.c`, `nexium_asm_arm64.S` with `cntvct_el0` and NEON vector peaks) + `backend/rust_android_core/`.
  - **Windows**: `crates/nexium_desktop_win/` (Win32 CPU/memory telemetry, priority boost, working-set trims, and x64 `nexium_win_asm.S`).
  - **Linux**: `crates/nexium_desktop_linux/` (`sysinfo`, `/proc/meminfo`, `malloc_trim`, and `nexium_linux_asm.S`).
  - **iOS**: `crates/nexium_ios/` (`nexium_ios_core.c` and ARM64 `nexium_ios_arm64.S`).

---

## Workspace Layout

```text
Nexium Engine/
├── Cargo.toml                     # Workspace root (9 core & CLI crates)
├── ENGINE_AND_STICKER_SPEC.md     # Hardware architecture & prefix-index spec
├── run-tests.ps1                  # Runs workspace, WASM, and Android crate checks
├── crates/
│   ├── nexium_abi/                # ABI v2 types, nexium.toml manifest & SPSC/arenas
│   ├── nexium_pak/                # .nxpak range container & pure-Rust LZ4 codec
│   ├── nexium_engine/             # Crypto, .njl TTL journal, trie, IPC host & C FFI
│   ├── nexium_hal_gpu/            # Host GPU backend detection, mailbox & VSync pacer
│   ├── nexium_pixel/              # SDF compositor & idle damage tracker
│   ├── nexium_layout/             # Flex row solver & virtual slot slicing
│   ├── nexium_text/               # BiDi/shaping, atlas packing & grapheme support
│   ├── nexium_input/              # Gesture arena & IME buffer semantics
│   ├── nexium_cli/                # `nexium` CLI toolchain (`pack`, `pak-info`, `build`)
│   ├── nexium_desktop_win/        # Standalone Windows loopback host + x64 ASM
│   ├── nexium_desktop_linux/      # Standalone Linux loopback host + POSIX/ASM
│   └── nexium_ios/                # iOS C/ARM64 native bridge sources
├── sdk/
│   ├── nexium-game-boost.js       # Web-game DPR governor, shader warmup & WASM physics SDK
│   └── nexium-pak-worker.js       # Off-main-thread .nxpak HTTP Range + WASM LZ4 worker
├── public/wasm/                   # Prebuilt nexium_physics.wasm + nexium_physics_simd.wasm (ABI 106)
├── backend/
│   ├── rust_physics_wasm/         # #![no_std] wasm32 physics, LZ4 & collision kernel
│   └── rust_android_core/         # Android JNI Rust crate (libnexium_rust_android.so)
├── android_cpp/                   # NDK C/ARM64 assembly core (CMakeLists.txt)
├── native/include/                # C headers (fortress_layers.h)
└── scripts/                       # Platform build scripts (WASM, Android, iOS, Win, Linux)
```

---

## Getting Started

### Prerequisites
- **Rust toolchain** (`rustup`, `cargo`) with targets as needed:
  - `wasm32-unknown-unknown` (WASM kernel)
  - `aarch64-linux-android` + Android NDK (Android `.so`)
  - `x86_64-pc-windows-msvc` + MSVC Build Tools / LLVM (Windows host)
  - `aarch64-apple-ios` / `aarch64-apple-ios-sim` + Xcode on macOS (iOS)

### Run Tests

On Windows (PowerShell):

```powershell
.\run-tests.ps1
```

Or run workspace and WASM crates individually with Cargo:

```bash
cargo test --workspace
cargo test --manifest-path backend/rust_physics_wasm/Cargo.toml
cargo test --manifest-path backend/rust_android_core/Cargo.toml
```

### CLI Toolchain (`crates/nexium_cli`)

```bash
cargo run -p nexium_cli -- doctor
cargo run -p nexium_cli -- create my-app
cargo run -p nexium_cli -- build windows --release
```

Available CLI subcommands:
- `nexium doctor` — Checks `rustc`, `cargo`, `rustup`, `node`, `java`, and detects host GPU/VSync backends.
- `nexium create <name> [--hybrid]` — Scaffolds a new Nexium Pixel or Hybrid application.
- `nexium pack <dir> <out.nxpak> [--raw] [--chunk-kb <N>]` — Compresses game/app assets with LZ4 or `lz4c` streaming chunks (`--chunk-kb`, default `64`) and builds a range-indexed `.nxpak` container.
- `nexium pak-info <file.nxpak>` — Lists entries, codecs, raw/packed sizes, byte offsets, and SHA-256 digests.
- `nexium run [--release]` — Builds and launches the project configured by `nexium.toml`.
- `nexium build <target> [--release]` — Targets `android`, `ios`, `windows`, or `linux`.

### Platform Build Scripts

- **WASM Physics**: `powershell -ExecutionPolicy Bypass -File scripts/build-rust-wasm.ps1`
- **Windows Host**: `powershell -ExecutionPolicy Bypass -File scripts/build-win-desktop.ps1`
- **Android Core**: `powershell -ExecutionPolicy Bypass -File scripts/build-rust-android.ps1`
- **Linux Host**: `bash scripts/build-linux-desktop.sh`
- **iOS Static Lib**: `bash scripts/build-rust-ios.sh`

For deep hardware notes on Android WebView boundaries and the TikTok-style prefix sticker matcher, see [ENGINE_AND_STICKER_SPEC.md](ENGINE_AND_STICKER_SPEC.md).
