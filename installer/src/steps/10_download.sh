# shellcheck shell=sh

# Exported variables:
#   FERRIC_VERSION        detected or user-specified release version
#   FERRIC_ARCHIVE_PATH   path to the downloaded or local archive file

step_download() {
    if [ "$FERRIC_INSTALL_METHOD" != "archive" ]; then
        step_skip "package manager handles binary distribution"
        return 0
    fi

    # Honor FERRIC_ARCHIVE_PATH as an explicit override for local installs.
    # If it's set and points to an existing file, we use local mode.
    # Otherwise we download from the internet.
    if [ -n "${FERRIC_ARCHIVE_PATH:-}" ] && [ -f "$FERRIC_ARCHIVE_PATH" ]; then
        FERRIC_INSTALL_SOURCE="archive"
        log_write "using local archive: $FERRIC_ARCHIVE_PATH"
    else
        FERRIC_INSTALL_SOURCE="download"
        log_write "install source: download from internet"
    fi

    if [ "$FERRIC_INSTALL_SOURCE" = "archive" ]; then
        # The user may have set FERRIC_ARCHIVE_PATH via environment, or we
        # ask them for the path.
        if [ ! -f "$FERRIC_ARCHIVE_PATH" ]; then
            ui_spinner_pause
            ask_input FERRIC_ARCHIVE_PATH \
                "Path to the downloaded Ferric archive"
            ui_spinner_resume
        fi

        if [ ! -f "$FERRIC_ARCHIVE_PATH" ]; then
            log_write "error: archive file not found: $FERRIC_ARCHIVE_PATH"
            return 1
        fi

        log_write "validating archive $FERRIC_ARCHIVE_PATH"
        if ! tar -tzf "$FERRIC_ARCHIVE_PATH" >/dev/null 2>&1; then
            log_write "error: $FERRIC_ARCHIVE_PATH is not a valid tar.gz archive"
            return 1
        fi
        log_write "archive validation passed"

        # Try to detect the version from the archive filename
        # (such as ferric-3.0.0-x86_64-unknown-linux-gnu.tar.gz).
        _archive_basename=$(basename "$FERRIC_ARCHIVE_PATH")
        # Extract version: look for pattern -{digits}.{digits}.{digits}-
        if printf '%s' "$_archive_basename" | grep -qE -- '-[0-9]+\.[0-9]+\.[0-9]+-'; then
            FERRIC_VERSION=$(printf '%s' "$_archive_basename" | sed -n 's/.*-\([0-9]\+\.[0-9]\+\.[0-9]\+\)-.*/\1/p')
            log_write "detected version from filename: $FERRIC_VERSION"
        else
            log_write "warning: could not detect version from archive filename"
            FERRIC_VERSION="unknown"
        fi

        return 0
    fi

    _download_cmd=""
    _download_args=""

    if command -v curl >/dev/null 2>&1; then
        _download_cmd="curl"
        _download_args="-fsSL"
    elif command -v wget >/dev/null 2>&1; then
        _download_cmd="wget"
        _download_args="-qO-"
    else
        log_write "error: neither curl nor wget is available"
        log_write "install one of them and retry, or use FERRIC_ARCHIVE_PATH for local install"
        return 1
    fi

    # Honor FERRIC_VERSION env override first. Then check if the user
    # wants the LTS channel. Finally, fetch the latest version from the
    # server.
    if [ -n "${FERRIC_VERSION:-}" ]; then
        log_write "using user-specified version: $FERRIC_VERSION"
    elif [ "$FERRIC_INSTALL_LTS" = "1" ]; then
        log_write "fetching LTS version from dl.ferron.sh"
        FERRIC_VERSION=$($_download_cmd $_download_args https://dl.ferron.sh/lts3.ferron 2>/dev/null)
        if [ -z "$FERRIC_VERSION" ]; then
            log_write "error: failed to fetch LTS version from dl.ferron.sh"
            return 1
        fi
        log_write "detected LTS version: $FERRIC_VERSION"
    else
        log_write "fetching latest version from dl.ferron.sh"
        FERRIC_VERSION=$($_download_cmd $_download_args https://dl.ferron.sh/latest3.ferron 2>/dev/null)
        if [ -z "$FERRIC_VERSION" ]; then
            log_write "error: failed to fetch latest version from dl.ferron.sh"
            return 1
        fi
        log_write "detected latest version: $FERRIC_VERSION"
    fi

    # The archive naming convention is:
    #   ferric-{VERSION}-{ARCH}-unknown-{OS}-{LIBC}.tar.gz
    # Examples:
    #   ferric-3.0.0-x86_64-unknown-linux-gnu.tar.gz
    #   ferric-3.0.0-aarch64-unknown-linux-musl.tar.gz
    #   ferric-3.0.0-x86_64-unknown-freebsd.tar.gz
    #   ferric-3.0.0-aarch64-apple-darwin.tar.gz

    _download_url="https://dl.ferron.sh/$FERRIC_VERSION/ferric-$FERRIC_VERSION-$FERRIC_TARGET_TRIPLE.tar.gz"
    log_write "download URL: $_download_url"

    FERRIC_ARCHIVE_PATH=$(mktemp /tmp/ferric-download.XXXXXX)
    log_write "downloading to $FERRIC_ARCHIVE_PATH"

    if ! $_download_cmd $_download_args "$_download_url" > "$FERRIC_ARCHIVE_PATH"; then
        log_write "error: failed to download ferric archive"
        rm -f "$FERRIC_ARCHIVE_PATH"
        return 1
    fi

    if [ ! -s "$FERRIC_ARCHIVE_PATH" ]; then
        log_write "error: downloaded archive is empty"
        rm -f "$FERRIC_ARCHIVE_PATH"
        return 1
    fi

    log_write "download complete ($(du -h "$FERRIC_ARCHIVE_PATH" | cut -f1))"

    log_write "verifying checksum"
    _expected_checksum=$($_download_cmd $_download_args "https://dl.ferron.sh/$FERRIC_VERSION/SHA256SUMS" 2>/dev/null | grep "ferric-$FERRIC_VERSION-$FERRIC_TARGET_TRIPLE.tar.gz" | awk '{print $1}')

    if [ -n "$_expected_checksum" ]; then
        _actual_checksum=$(sha256sum "$FERRIC_ARCHIVE_PATH" | awk '{print $1}')
        if [ "$_expected_checksum" != "$_actual_checksum" ]; then
            log_write "error: checksum mismatch"
            log_write "  expected: $_expected_checksum"
            log_write "  actual:   $_actual_checksum"
            rm -f "$FERRIC_ARCHIVE_PATH"
            return 1
        fi
        log_write "checksum verification passed"
    else
        log_write "warning: could not fetch checksum from server, skipping verification"
    fi

    log_write "downloaded ferric $FERRIC_VERSION for $FERRIC_TARGET_TRIPLE"
}

if [ "$FERRIC_INSTALL_MODE" = "uninstall" ]; then
    : # not applicable in uninstall mode
elif [ "$FERRIC_INSTALL_METHOD" = "archive" ]; then
    run_step "Downloading Ferric release" step_download
fi
