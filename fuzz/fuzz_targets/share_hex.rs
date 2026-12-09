//! `ShamirShare::from_hex` on any text.
//!
//! It must not panic. A share it accepts must encode to the same text in
//! lowercase, and to the bytes that the text spells.

#![no_main]

use libfuzzer_sys::fuzz_target;
use zid::ShamirShare;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let Ok(share) = ShamirShare::from_hex(text) else {
        return;
    };
    assert_eq!(share.to_hex().as_str(), text.to_ascii_lowercase());

    let spelled: Vec<u8> = text
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let digit = |c: u8| (c as char).to_digit(16).expect("an accepted hex digit") as u8;
            digit(pair[0]) << 4 | digit(pair[1])
        })
        .collect();
    assert_eq!(share.to_bytes().as_slice(), spelled);
    let again = ShamirShare::from_bytes(&spelled).expect("the bytes of an accepted share");
    assert_eq!(again.index(), share.index());
});
