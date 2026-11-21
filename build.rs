fn main() {
    tauri_build::build();
    // pcap crate links against wpcap.lib — we ship a locally generated import
    // library (vendor/wpcap.lib) built from the installed npcap wpcap.dll.
    println!("cargo:rustc-link-search=native=vendor");

    // wpcap.dll isn't on PATH — copy it (and its Packet.dll dependency) next
    // to the built exe so the loader finds them at process start.
    let npcap = std::path::Path::new(r"C:\Windows\System32\Npcap");
    if let Ok(out_dir) = std::env::var("OUT_DIR") {
        let out = std::path::Path::new(&out_dir);
        // OUT_DIR = <profile>/build/<pkg>-<hash>/out → profile dir is
        // parent of the "build" ancestor.
        if let Some(profile_dir) = out
            .ancestors()
            .find(|p| p.file_name() == Some(std::ffi::OsStr::new("build")))
            .and_then(|b| b.parent())
        {
            for dll in ["wpcap.dll", "Packet.dll"] {
                let src = npcap.join(dll);
                let dst = profile_dir.join(dll);
                if src.exists() && src != dst {
                    let _ = std::fs::copy(&src, &dst);
                }
            }
        }
    }
}
