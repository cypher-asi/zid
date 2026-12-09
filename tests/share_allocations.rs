//! Heap behaviour of share encoding and decoding.
//!
//! A buffer that grows while it holds a share can leave the share's bytes
//! in the block it moved out of, where no `Zeroizing` wrapper reaches
//! them. zid 0.7.0 decoded hex through the `hex` crate, which grew its
//! output three times for one share; with an allocator that moves on
//! `realloc` that left 8, 16 and 32 bytes of the share behind. These tests
//! pin the fix: decoding a share from hex touches the heap not at all, and
//! encoding allocates every buffer once at its final size.
//!
//! They also look at what is in a block at the moment it is freed: a
//! buffer that held a share must be all zeros by then. That is the wipe
//! itself, observed from outside `zeroize`, so it holds zid's use of
//! `Zeroizing` and the `zeroize` crate to their promise in whatever build
//! profile the tests run in (CI runs this file in a release build too,
//! where a wipe is most likely to be optimized away).
//!
//! This file is its own test binary because it replaces the global
//! allocator. The allocator counts, reads a block before it is freed, and
//! forwards to the system one; its `unsafe` is that forwarding and that
//! read. zid itself stays `#![forbid(unsafe_code)]`.

#![cfg(feature = "shamir")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use zid::testkit::shamir_split_from_seed;
use zid::ShamirShare;

thread_local! {
    /// Whether this thread is counting.
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    static REALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    /// Whether this thread is reading the blocks it frees.
    static INSPECTING: Cell<bool> = const { Cell::new(false) };
    static FREES: Cell<usize> = const { Cell::new(0) };
    /// Freed blocks that still held a non-zero byte.
    static UNWIPED_FREES: Cell<usize> = const { Cell::new(0) };
}

/// Counts allocations and reallocations made by the armed thread.
struct Counting;

fn count(counter: &'static std::thread::LocalKey<Cell<usize>>) {
    let armed = ARMED.try_with(Cell::get).unwrap_or(false);
    if armed {
        let _ = counter.try_with(|c| c.set(c.get() + 1));
    }
}

// SAFETY: every method forwards its arguments unchanged to `System`, which
// upholds the `GlobalAlloc` contract; `dealloc` only reads the block first.
// The counters are plain thread-local integers and never allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(&ALLOCATIONS);
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(&ALLOCATIONS);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if INSPECTING.try_with(Cell::get).unwrap_or(false) {
            // SAFETY: the block is still allocated and `layout.size()` bytes
            // long. Tests switch inspection on only around code whose freed
            // blocks were written in full (see `inspected`).
            let block = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
            let unwiped = block.iter().any(|&byte| byte != 0);
            let _ = FREES.try_with(|c| c.set(c.get() + 1));
            if unwiped {
                let _ = UNWIPED_FREES.try_with(|c| c.set(c.get() + 1));
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(&REALLOCATIONS);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Run `f` and return its result with the number of allocations and
/// reallocations this thread made meanwhile.
fn counted<T>(f: impl FnOnce() -> T) -> (T, usize, usize) {
    ALLOCATIONS.with(|c| c.set(0));
    REALLOCATIONS.with(|c| c.set(0));
    ARMED.with(|a| a.set(true));
    let out = f();
    ARMED.with(|a| a.set(false));
    (
        out,
        ALLOCATIONS.with(Cell::get),
        REALLOCATIONS.with(Cell::get),
    )
}

/// Run `f` and return how many blocks this thread freed meanwhile, and how
/// many of them still held a non-zero byte.
///
/// Only for code that fills every block it frees to its full capacity:
/// the allocator reads the whole block.
fn inspected(f: impl FnOnce()) -> (usize, usize) {
    FREES.with(|c| c.set(0));
    UNWIPED_FREES.with(|c| c.set(0));
    INSPECTING.with(|a| a.set(true));
    f();
    INSPECTING.with(|a| a.set(false));
    (FREES.with(Cell::get), UNWIPED_FREES.with(Cell::get))
}

fn shares() -> Vec<ShamirShare> {
    let secret: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap() ^ 0xc3);
    shamir_split_from_seed(&secret, 3, 2, &[7u8; 32]).unwrap()
}

/// A zid 0.4.0 share (`index ‖ y ‖ x`, 34 bytes) in hex.
fn legacy_hex() -> String {
    let mut text = String::from("05");
    text.push_str(&"a7".repeat(32));
    text.push_str("09");
    text
}

#[test]
fn the_counter_sees_growth() {
    let (_, allocations, reallocations) = counted(|| {
        let mut v = Vec::with_capacity(1);
        for i in 0..64u8 {
            v.push(i);
        }
        v
    });
    assert_eq!(allocations, 1);
    assert!(reallocations >= 1, "pushing past the capacity reallocates");
}

#[test]
fn decoding_a_share_from_hex_does_not_touch_the_heap() {
    let version_1 = shares()[0].to_hex();
    let upper = version_1.to_uppercase();
    let legacy = legacy_hex();
    for text in [version_1.as_str(), upper.as_str(), legacy.as_str()] {
        let (share, allocations, reallocations) = counted(|| ShamirShare::from_hex(text));
        assert!(share.is_ok());
        assert_eq!((allocations, reallocations), (0, 0), "{} chars", text.len());
    }
}

#[test]
fn decoding_a_share_from_bytes_does_not_touch_the_heap() {
    let raw = shares()[1].to_bytes();
    let (share, allocations, reallocations) = counted(|| ShamirShare::from_bytes(&raw));
    assert!(share.is_ok());
    assert_eq!((allocations, reallocations), (0, 0));
}

#[test]
fn refused_hex_never_grows_a_buffer() {
    let mut damaged = shares()[2].to_hex().to_string();
    damaged.replace_range(20..21, "x");
    let mut wrong_checksum = shares()[2].to_hex().to_string();
    let flipped = if wrong_checksum.ends_with('0') {
        "1"
    } else {
        "0"
    };
    wrong_checksum.replace_range(75..76, flipped);
    for text in [damaged.as_str(), wrong_checksum.as_str()] {
        let (share, _, reallocations) = counted(|| ShamirShare::from_hex(text));
        assert!(share.is_err());
        // The error message is allocated; nothing that held share bytes is.
        assert_eq!(reallocations, 0);
    }
}

#[test]
fn encoding_a_share_allocates_each_buffer_once() {
    let shares = shares();
    let (bytes, allocations, reallocations) = counted(|| shares[0].to_bytes());
    assert_eq!(bytes.len(), 38);
    assert_eq!((allocations, reallocations), (1, 0));

    // The byte encoding, then the string.
    let (text, allocations, reallocations) = counted(|| shares[0].to_hex());
    assert_eq!(text.len(), 76);
    assert_eq!((allocations, reallocations), (2, 0));
}

#[test]
fn the_inspector_sees_an_unwiped_block() {
    let block = std::hint::black_box(vec![0xa5u8; 64]);
    assert_eq!(inspected(|| drop(block)), (1, 1));

    let block = std::hint::black_box(vec![0u8; 64]);
    assert_eq!(inspected(|| drop(block)), (1, 0));
}

/// Every heap block that held a share is zero when it goes back to the
/// allocator: the byte encoding, the hex string, and the byte encoding
/// that `to_hex` makes on the way.
#[test]
fn share_buffers_are_zero_when_freed() {
    let shares = shares();

    let bytes = shares[0].to_bytes();
    assert!(bytes.iter().any(|&b| b != 0));
    assert_eq!(inspected(|| drop(bytes)), (1, 0));

    let text = shares[1].to_hex();
    assert_eq!(inspected(|| drop(text)), (1, 0));

    // The intermediate byte encoding inside `to_hex`, freed before it
    // returns.
    let mut text = None;
    assert_eq!(inspected(|| text = Some(shares[2].to_hex())), (1, 0));
    assert_eq!(inspected(|| drop(text)), (1, 0));
}
