// Regenerate src/country_ranges.bin at build time from the hex-encoded
// data file (src/country_ranges.hex), because the binary file itself
// cannot be stored via GitHub snapshot pushes (UTF-8 only). The hex
// file is the exact same 113,246 merged IpToCountry ranges, 10 bytes
// per record: u32 BE start, u32 BE end, 2-byte country code.
use std::env;
use std::fs;
use std::path::Path;

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn main() {
    let hex = fs::read_to_string("src/country_ranges.hex")
        .expect("src/country_ranges.hex missing");
    let digits: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(digits.len() % 2 == 0, "odd hex length");
    let mut out = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks_exact(2) {
        let hi = hex_val(pair[0]).expect("bad hex");
        let lo = hex_val(pair[1]).expect("bad hex");
        out.push((hi << 4) | lo);
    }
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR missing");
    fs::write(Path::new(&out_dir).join("country_ranges.bin"), &out)
        .expect("write country_ranges.bin");
    println!("cargo:rerun-if-changed=src/country_ranges.hex");
}
