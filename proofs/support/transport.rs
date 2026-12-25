include!("../../src/lib.rs");

#[path = "../../src/transport.rs"]
#[allow(dead_code, unused_imports)]
mod validation;

#[allow(dead_code)]
#[path = "../../src/edns.rs"]
mod edns;
