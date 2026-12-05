//! Exact PE literal candidate enumeration for libclamav.

use daachorse::DoubleArrayAhoCorasick;
use std::ffi::{c_int, c_void};
use std::panic::catch_unwind;
use std::{ptr, slice};

type Automaton = DoubleArrayAhoCorasick<u32>;

/// The caller owns the returned handle and must release it with
/// `clamav_pe_daachorse_free`. Each key contains the length and the literal bytes.
#[no_mangle]
pub unsafe extern "C" fn clamav_pe_daachorse_build(keys: *const u32, count: u32) -> *mut c_void {
    catch_unwind(|| {
        let keys = unsafe { slice::from_raw_parts(keys, count as usize) };
        let encoded: Vec<[u8; 4]> = keys.iter().map(|key| key.to_be_bytes()).collect();
        let patterns = encoded
            .iter()
            .map(|bytes| &bytes[if bytes[0] == 3 { 1 } else { 2 }..]);
        Automaton::new(patterns)
            .map(|automaton| Box::into_raw(Box::new(automaton)).cast())
            .unwrap_or(ptr::null_mut())
    })
    .unwrap_or(ptr::null_mut())
}

/// The immutable handle may be scanned concurrently. The callback and its
/// private context are valid for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn clamav_pe_daachorse_scan(
    handle: *const c_void,
    bytes: *const u8,
    length: u32,
    hit: unsafe extern "C" fn(u32, u32, *mut c_void) -> c_int,
    context: *mut c_void,
) -> c_int {
    catch_unwind(|| {
        let automaton = unsafe { &*handle.cast::<Automaton>() };
        let bytes = unsafe { slice::from_raw_parts(bytes, length as usize) };
        for found in automaton.find_overlapping_iter(bytes) {
            let status = unsafe { hit(found.value(), found.end() as u32, context) };
            if status != 0 {
                return status;
            }
        }
        0
    })
    .unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "C" fn clamav_pe_daachorse_free(handle: *mut c_void) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle.cast::<Automaton>()) });
    }
}
