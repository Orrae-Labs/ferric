use std::io::Write as _;

fn panic_hook(panic_info: &std::panic::PanicHookInfo) {
    let payload_any = panic_info.payload();
    let payload = payload_any
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload_any.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("<unknown crash>");
    let location = panic_info
        .location()
        .map_or_else(|| "<unknown location>".to_owned(), ToString::to_string);

    if !ferric_core::logging::is_init()
        && ferric_core::logging::init_stdio_logger(ferric_core::logging::LogLevel::Error).is_err()
    {
        let _nobody_reads_stderr = writeln!(
            std::io::stderr(),
            "Ferric web server just crashed (failed to init the logger): {payload} (at {location})"
        );
        return;
    }

    ferric_core::log_error!("Ferric web server just crashed (!): {payload} (at {location})");

    ferric_core::log_error!("Ferric version: {}", crate::build::PKG_VERSION);
    ferric_core::log_error!("Build target: {}", crate::build::BUILD_TARGET);

    ferric_core::log_error!(
        "If you believe it's a bug, please report it at \
        https://github.com/Orrae-Labs/ferric. Consider sharing the build \
        information (as shown above)."
    );
    // The process aborts after this.
    ferric_core::logging::flush();
}

/// Does nothing in debug builds, which keep the default panic hook.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn install_panic_hook() {
    if !shadow_rs::is_debug() {
        std::panic::set_hook(Box::new(panic_hook));
    }
}
