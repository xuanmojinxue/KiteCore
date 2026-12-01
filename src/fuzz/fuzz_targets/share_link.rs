#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    kite_config::fuzz_checks::share_link(data);
});
