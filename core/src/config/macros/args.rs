/// The checks of [`validate_directive!`](crate::validate_directive) and [`validate_nested!`](crate::validate_nested) on the arguments of a directive.
///
/// `(directive, name, [patterns])` returns an error from the function around it for the first
/// argument that does not match the pattern at its position.
#[macro_export]
macro_rules! validate_args {
    ($directive:expr_2021, $name:ident, [$($pattern:pat),+]) => {
        $crate::validate_args!(@position $directive, $name, 0, [$($pattern),+])
    };

    (@position $directive:expr_2021, $name:ident, $idx:expr_2021, [$pattern:pat, $($rest:pat),+]) => {
        $crate::validate_args!(@position $directive, $name, $idx, [$pattern]);
        $crate::validate_args!(@position $directive, $name, $idx + 1, [$($rest),+]);
    };

    (@position $directive:expr_2021, $name:ident, $idx:expr_2021, [$pattern:pat]) => {
        if $directive.args.get($idx).is_some_and(|arg| !matches!(*arg, $pattern)) {
            return Err($crate::config::validator::ConfigurationValidationError {
                inner: format!(
                    "Invalid directive '{}': argument type mismatch at position {}",
                    stringify!($name), $idx
                ).into(),
                span: $directive.span.clone(),
            });
        }
    };

    // One signature of an "or" form: the argument count matches, and the
    // arguments match the patterns. A signature with no arguments ignores
    // its patterns.
    (@signature $directive:expr_2021, $count:expr_2021, [$($pattern:pat $(if $guard:expr_2021)?),+]) => {
        ($directive.args.len() == $count
            && ($directive.args.is_empty()
                || $crate::validate_args!(@check $directive, [$($pattern $(if $guard)?),+])))
    };

    // Whether a directive without a value stands for `true`: its value is
    // optional, and `true` is a value that the pattern accepts.
    (@bare_flag $directive:expr_2021, $count:expr_2021, [$pattern:pat $(if $guard:expr_2021)?]) => {
        ($directive.args.is_empty()
            && $count == 1
            && matches!($crate::config::ServerConfigurationValue::Boolean(true, None), $pattern $(if $guard)?))
    };

    (@bare_flag $directive:expr_2021, $count:expr_2021, [$($pattern:pat $(if $guard:expr_2021)?),+]) => {
        false
    };

    // Check helper - returns true if patterns match, false otherwise (for use in "or" variations)
    (@check $directive:expr_2021, [$($pattern:pat $(if $guard:expr_2021)?),+]) => {
        $crate::validate_args!(@check_impl $directive, 0, [$($pattern $(if $guard)?),+])
    };

    (@check_impl $directive:expr_2021, $idx:expr_2021, [$pattern:pat $(if $guard:expr_2021)?]) => {
        $directive.args.get($idx).is_some_and(|arg| matches!(*arg, $pattern $(if $guard)?))
    };

    (@check_impl $directive:expr_2021, $idx:expr_2021, [$pattern:pat $(if $guard:expr_2021)?, $($rest:tt)+]) => {
        $directive.args.get($idx).is_some_and(|arg| matches!(*arg, $pattern $(if $guard)?)) &&
        $crate::validate_args!(@check_impl $directive, $idx + 1, [$($rest)+])
    };
}
