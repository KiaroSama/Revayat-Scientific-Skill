//! Portable actual record/parser/layout/state assertions, not Win32 evidence.
use std::cell::RefCell;
mod abi {
    use super::*;
    pub type Handle = *mut core::ffi::c_void;
    std::thread_local! {
        static OUTPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        static RESPONSE: std::cell::Cell<Option<(i32, u32)>> = const { std::cell::Cell::new(None) };
    }
    pub fn respond(status: i32, count: u32) {
        RESPONSE.set(Some((status, count)));
    }
    pub unsafe fn write_file(
        handle: Handle,
        bytes: *const u8,
        count: u32,
        written: *mut u32,
        overlapped: Handle,
    ) -> i32 {
        assert_eq!(handle as usize, 1);
        assert!(count <= 256 && overlapped.is_null());
        let (status, delivered) = RESPONSE.take().unwrap_or((1, count));
        assert!(delivered <= count);
        // Only the real portable emit slice reaches this test-only transport sink.
        OUTPUT.with(|output| {
            *output.borrow_mut() =
                unsafe { core::slice::from_raw_parts(bytes, delivered as usize) }.to_vec();
        });
        unsafe { written.write(delivered) };
        status
    }
    pub unsafe fn exit_process(code: u32) -> ! {
        std::panic::panic_any(code)
    }
    pub use exit_process as ExitProcess;
    pub use write_file as WriteFile;
    pub fn output() -> Vec<u8> {
        OUTPUT.with(|output| output.borrow().clone())
    }
}
#[path = "native/module_dll.rs"]
mod module;
#[path = "native/emit.rs"]
mod native;

#[test]
fn emit_refuses_incomplete_writes() {
    let input = [b'a'; 256];
    let emit_failure = |handle: usize, bytes: &[u8]| {
        let error = std::panic::catch_unwind(|| native::emit(handle as abi::Handle, bytes, 125))
            .expect_err("invalid or incomplete writes must exit");
        assert_eq!(error.downcast_ref::<u32>(), Some(&125));
    };
    emit_failure(0, &input);
    emit_failure(usize::MAX, &input);
    emit_failure(1, &[0; 257]);
    for (status, count) in [(0, 0), (1, 255), (1, 1), (0, 0)] {
        abi::respond(status, count);
        emit_failure(1, &input);
        assert_eq!(abi::output(), input[..count as usize]);
        native::emit(1usize as abi::Handle, &input, 125);
        assert_eq!(abi::output(), input);
    }
}

pub(super) fn check() {
    module::check_validation();
    for value in (0..=255u32).chain([0x01020304, 0x01234567, 0x89abcdef, 0xdeadbeef, u32::MAX]) {
        let mut record = native::Record::new();
        assert!(record.bytes().is_empty());
        record.append(b"win32_error=0x");
        record.hexadecimal(value);
        record.append(b"\n");
        assert_eq!(
            record.bytes(),
            format!("win32_error=0x{value:08X}\n").as_bytes()
        );
    }
    let mut record = native::Record::new();
    record.append(&[b'x'; 248]);
    record.hexadecimal(u32::MAX);
    record.append(b"");
    assert_eq!(record.bytes().len(), 256);
    assert_eq!(record.bytes().get(248..), Some(&b"FFFFFFFF"[..]));
    native::emit(1usize as abi::Handle, record.bytes(), 121);
    assert_eq!(abi::output(), record.bytes());
    for oversized in [false, true] {
        let error = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if oversized {
                native::Record::new().append(&[0; 257]);
            } else {
                record.append(b"x");
            }
        }))
        .unwrap_err();
        assert_eq!(error.downcast_ref::<u32>(), Some(&121));
    }
}
