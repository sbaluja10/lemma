fn main() {
    #[cfg(feature = "unbound")]
    {
        use std::{env, path::PathBuf};
        println!("cargo:rerun-if-env-changed=UNBOUND_PREFIX");
        println!("cargo:rerun-if-changed=benches/support/unbound.c");
        let prefix = PathBuf::from(env::var_os("UNBOUND_PREFIX").expect("Set UNBOUND_PREFIX"));
        cc::Build::new()
            .file("benches/support/unbound.c")
            .include(prefix.join("include"))
            .compile("unbound_adapter");
        println!(
            "cargo:rustc-link-search=native={}",
            prefix.join("lib").display()
        );
        println!("cargo:rustc-link-lib=unbound");
    }
}
