#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../src/api/reply.rs"]
mod reply;

fuzz_target!(|data: &[u8]| {
    if data.len() <= 65_536 {
        match reply::read_reply(&mut &data[..]) {
            Ok(reply::Reply::Rows(rows)) => {
                std::hint::black_box(rows);
            }
            Ok(reply::Reply::Trap(message)) => {
                std::hint::black_box(message);
            }
            Err(_) => {}
        }
    }
});
