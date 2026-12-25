include!("../../src/lib.rs");
#[allow(dead_code)]
#[path = "../../src/answer.rs"]
mod answer;
#[allow(dead_code)]
#[path = "../../src/policy.rs"]
mod policy;
#[allow(dead_code)]
#[path = "../../src/response.rs"]
mod response;
use answer::Status;
use response::{classify, Decision};

fn question(name: &Name) -> Question<'_> {
    Question {
        name: name.into(),
        qtype: 1,
        qclass: 1,
    }
}

fn response_header() -> Header {
    let mut header = Header::response_to(&Header::query(0));
    header.flags.authoritative = true;
    header
}
