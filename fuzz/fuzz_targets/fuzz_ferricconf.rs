#![no_main]

use std::str::FromStr;

use ferricconf::Config;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    let Ok(config) = Config::from_str(input) else {
        return;
    };
    let text = config.to_string();
    let read_back = match Config::from_str(&text) {
        Ok(read_back) => read_back,
        Err(error) => panic!("written text can't be read: {error}\n{text}"),
    };
    assert!(
        config.is_equal_except_layout(read_back),
        "written text has another meaning:\n{text}"
    );
});
