# shellcheck shell=sh

# Exported variables:
#   FERRIC_VERSION        release version, from the name of the archive
#   FERRIC_ARCHIVE_PATH   path to the archive file

step_archive() {
    if [ -z "${FERRIC_ARCHIVE_PATH:-}" ]; then
        ui_spinner_pause
        ask_input FERRIC_ARCHIVE_PATH \
            "Path to the Ferric archive (built with 'cargo xtask package archive')"
        ui_spinner_resume
    fi

    if [ ! -f "${FERRIC_ARCHIVE_PATH:-}" ]; then
        log_write "error: archive file not found: ${FERRIC_ARCHIVE_PATH:-(none)}"
        log_write "build one with 'cargo xtask package archive', and set FERRIC_ARCHIVE_PATH to its path"
        return 1
    fi
    log_write "using archive: $FERRIC_ARCHIVE_PATH"

    if ! tar -tzf "$FERRIC_ARCHIVE_PATH" >/dev/null 2>&1; then
        log_write "error: $FERRIC_ARCHIVE_PATH is not a valid tar.gz archive"
        return 1
    fi
    log_write "archive validation passed"

    # The archive naming convention is ferric-{VERSION}-{TARGET}.tar.gz, such as
    # ferric-3.0.0-rc.11-x86_64-unknown-linux-gnu.tar.gz.
    FERRIC_VERSION=$(basename "$FERRIC_ARCHIVE_PATH" |
        sed -n 's/^ferric[^-]*-\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\(-[a-z][a-z]*\.[0-9][0-9]*\)\{0,1\}\)-.*/\1/p')
    if [ -n "$FERRIC_VERSION" ]; then
        log_write "detected version from filename: $FERRIC_VERSION"
    else
        log_write "warning: could not detect version from archive filename"
        FERRIC_VERSION="unknown"
    fi
}

if [ "$FERRIC_INSTALL_MODE" = "uninstall" ]; then
    : # not applicable in uninstall mode
elif [ "$FERRIC_INSTALL_METHOD" = "archive" ]; then
    run_step "Checking the Ferric archive" step_archive
fi
