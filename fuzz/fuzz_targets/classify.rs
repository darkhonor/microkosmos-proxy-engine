#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    microkosmos_proxy_engine::fuzz_classify(data);
});
