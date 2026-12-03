# Vendored: gpui-pre-windows 0.3.14

- **Source:** crates.io `gpui-pre-windows` 0.3.14, which is Zed's `gpui_windows`
  at `zed-industries/zed@f126950f9d3b62666f97437ae5d4ccac2272c4db`. Apache-2.0,
  Copyright Zed Industries (see `LICENSE-APACHE`).
- **Why it is vendored:** upstream's release build embeds shader bytecode that
  only a Windows host with `fxc.exe` can produce, and its debug build reads the
  HLSL from the build machine's path at run time and turns on the D3D debug
  layer. The patch compiles HLSL embedded in the exe with `D3DCompile` at
  start-up, so a release build runs on any Windows 8.1+ machine. A second patch
  removes ICU's `u_strlen`, which imported icuuc.dll (Windows 10 1903+) and
  stopped the exe starting on Server 2019. It is wired in through
  `[patch.crates-io]` in `rust/Cargo.toml`.
- **Files changed from upstream:** `build.rs` (fxc compilation removed) and
  `src/directx_renderer.rs` (`mod shader_resources`; search for
  "PinnacleCyPat patch") and `src/destination_list.rs` (`wide_str_len`, also
  marked "PinnacleCyPat patch"). Every other file is as published.
  `Cargo.toml.orig` from the `.crate` is not included.
- **How to check:** download
  `https://static.crates.io/crates/gpui-pre-windows/gpui-pre-windows-0.3.14.crate`,
  extract it, and run `diff -rq --strip-trailing-cr` against this directory.
  Only the three files above and this file differ.
- **How to update:** re-vendor the new version and re-apply both patches
  (`shader_resources` and `wide_str_len`;
  `crates/desktop/tests/vendored_gpui.rs` fails if an ICU call comes back). It
  must stay on the same version as the `gpui-pre` family that `gpui-kit` pins
  with `=` (`rust/crates/desktop/Cargo.toml`).
