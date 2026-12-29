#![no_main]

use std::str::FromStr;

use ferricconf::Config;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    let Ok(config) = Config::from_str(input) else {
        return;
    };
    let text = config.to_string();
    let read_back = Config::from_str(&text);
    assert_eq!(
        read_back.as_ref().err().map(ToString::to_string),
        None,
        "written text can't be read:\n{text}"
    );
    assert!(
        read_back.is_ok_and(|read_back| config.is_equal_except_layout(read_back)),
        "written text has another meaning:\n{text}"
    );
});
