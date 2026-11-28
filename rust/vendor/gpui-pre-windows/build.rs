// PinnacleCyPat patch: shaders are compiled at run time from embedded HLSL
// (see shader_resources in src/directx_renderer.rs), so the build no longer
// needs fxc.exe or a Windows host.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
}
