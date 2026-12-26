// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The module's exports. It imports nothing, so script instantiates it
//! without glue code.
//!
//! For one call, script reserves the request's length with [`alloc`],
//! writes the UTF-8 JSON request there and hands it to [`call`], which frees
//! it and returns the answer's length. [`answer`] points at the answer
//! until the next call. A panic traps, after which script discards the
//! instance and every handle it gave out.

use std::alloc::Layout;
use std::cell::RefCell;

use crate::calls::Core;

/// Refuses every request for randomness. Replaying, drafting and verifying
/// draw none: identifiers come with the operation, and signing happens
/// outside the module. A call that drew some would trap instead of running
/// on predictable bytes.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn no_entropy(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
getrandom::register_custom_getrandom!(no_entropy);

thread_local! {
    static CORE: RefCell<Core> = RefCell::default();
    static ANSWER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// The layout of a request buffer. A buffer of zero bytes still gets one,
/// since the allocator takes no empty layout.
fn layout(len: usize) -> Option<Layout> {
    Layout::array::<u8>(len.max(1)).ok()
}

/// Reserves `len` bytes for a request; null when that is impossible.
#[unsafe(no_mangle)]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    layout(len).map_or(std::ptr::null_mut(), |layout| {
        // SAFETY: the layout is never empty.
        unsafe { std::alloc::alloc_zeroed(layout) }
    })
}

/// Frees a buffer that was not handed to [`call`].
///
/// # Safety
///
/// `ptr` comes from [`alloc`] with the same `len` and is not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if let Some(layout) = layout(len)
        && !ptr.is_null()
    {
        // SAFETY: the caller passes what `alloc` returned for `len`.
        unsafe { std::alloc::dealloc(ptr, layout) }
    }
}

/// Runs the request of `len` bytes at `ptr`, frees it and returns the
/// length of the answer at [`answer`].
///
/// # Safety
///
/// `ptr` comes from [`alloc`] with the same `len` and is not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn call(ptr: *mut u8, len: usize) -> usize {
    let answer = if ptr.is_null() {
        CORE.with_borrow_mut(|core| core.run(&[]))
    } else {
        // SAFETY: `alloc` reserved and zeroed `len` bytes at `ptr`.
        let request = unsafe { std::slice::from_raw_parts(ptr, len) };
        let answer = CORE.with_borrow_mut(|core| core.run(request));
        // SAFETY: passed on from this function's own contract.
        unsafe { dealloc(ptr, len) };
        answer
    };
    let len = answer.len();
    ANSWER.replace(answer);
    len
}

/// Where the last call's answer starts.
#[unsafe(no_mangle)]
pub extern "C" fn answer() -> *const u8 {
    ANSWER.with_borrow(Vec::as_ptr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(request: &[u8]) -> serde_json::Value {
        let ptr = alloc(request.len());
        // SAFETY: `alloc` reserved the request's length, and `call` leaves
        // its answer in place until the next one.
        let answer = unsafe {
            std::ptr::copy_nonoverlapping(request.as_ptr(), ptr, request.len());
            let len = call(ptr, request.len());
            std::slice::from_raw_parts(answer(), len).to_vec()
        };
        serde_json::from_slice(&answer).expect("an answer is JSON")
    }

    #[test]
    fn a_request_crosses_the_boundary_and_its_answer_comes_back() {
        let answer = exchange(br#"{"call":"settings.default"}"#);
        assert_eq!(answer["ok"]["device_approval"], "manual");
        assert_eq!(exchange(b"")["error"]["kind"], "request");
    }

    #[test]
    fn an_unused_buffer_is_freed_and_null_is_ignored() {
        for len in [0, 1, 4096] {
            let ptr = alloc(len);
            assert!(!ptr.is_null());
            // SAFETY: the buffer was just reserved with this length.
            unsafe { dealloc(ptr, len) };
        }
        // SAFETY: null is no buffer and is ignored.
        unsafe { dealloc(std::ptr::null_mut(), 8) };
        assert!(alloc(usize::MAX).is_null());
    }
}
