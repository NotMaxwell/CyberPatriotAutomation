# Vendored: gpui-pre-windows 0.3.14

- **Source:** crates.io `gpui-pre-windows` 0.3.14, which is Zed's `gpui_windows`
  at `zed-industries/zed@f126950f9d3b62666f97437ae5d4ccac2272c4db`. Apache-2.0,
  Copyright Zed Industries (see `LICENSE-APACHE`).
- **Why it is vendored:** upstream's release build embeds shader bytecode that
  only a Windows host with `fxc.exe` can produce, and its debug build reads the
  HLSL from the build machine's path at run time and turns on the D3D debug
  layer. The patch compiles HLSL embedded in the exe with `D3DCompile` at
  start-up, so a release build runs on any Windows 8.1+ machine. It is wired in
  through `[patch.crates-io]` in `rust/Cargo.toml`.
- **Files changed from upstream:** `build.rs` (fxc compilation removed) and
  `src/directx_renderer.rs` (`mod shader_resources`; search for
  "PinnacleCyPat patch"). Every other file is as published.
  `Cargo.toml.orig` from the `.crate` is not included.
- **How to check:** download
  `https://static.crates.io/crates/gpui-pre-windows/gpui-pre-windows-0.3.14.crate`,
  extract it, and run `diff -rq --strip-trailing-cr` against this directory.
  Only the two files above and this file differ.
- **How to update:** re-vendor the new version and re-apply the
  `shader_resources` change. It must stay on the same version as the `gpui-pre`
  family that `gpui-kit` pins with `=` (`rust/crates/desktop/Cargo.toml`).
