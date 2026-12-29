# shellcheck shell=sh

step_install_binaries() {
    if [ "$FERRIC_INSTALL_METHOD" != "archive" ]; then
        step_skip "package manager handles binary installation"
        return 0
    fi

    FERRIC_EXTRACT_DIR=$(mktemp -d /tmp/ferric-install.XXXXXX)
    log_write "extraction directory: $FERRIC_EXTRACT_DIR"

    log_write "extracting archive $FERRIC_ARCHIVE_PATH"
    if ! tar -xzf "$FERRIC_ARCHIVE_PATH" -C "$FERRIC_EXTRACT_DIR"; then
        log_write "error: failed to extract archive"
        rm -rf "$FERRIC_EXTRACT_DIR"
        return 1
    fi

    _expected_binaries="ferric ferric-fmt ferric-kdl2ferric ferric-passwd ferric-precompress ferric-serve"
    for _bin in $_expected_binaries; do
        if [ ! -f "$FERRIC_EXTRACT_DIR/$_bin" ]; then
            log_write "warning: binary $_bin not found in archive, skipping"
        fi
    done

    # If updating, back up existing binaries so we can restore on failure.
    if [ "$FERRIC_INSTALL_MODE" = "update" ]; then
        FERRIC_BACKUP_DIR=$(mktemp -d /tmp/ferric-backup.XXXXXX)
        log_write "backup directory: $FERRIC_BACKUP_DIR"
        for _bin in $_expected_binaries; do
            if [ -f "/usr/sbin/$_bin" ]; then
                cp "/usr/sbin/$_bin" "$FERRIC_BACKUP_DIR/"
                log_write "backed up /usr/sbin/$_bin"
            fi
        done
    fi

    for _bin in $_expected_binaries; do
        _src="$FERRIC_EXTRACT_DIR/$_bin"
        [ -f "$_src" ] || continue

        log_write "installing /usr/sbin/$_bin"
        if ! cp "$_src" "/usr/sbin/$_bin"; then
            log_write "error: failed to install /usr/sbin/$_bin"
            # Restore backup if update mode.
            if [ "$FERRIC_INSTALL_MODE" = "update" ] && [ -f "$FERRIC_BACKUP_DIR/$_bin" ]; then
                log_write "restoring backup /usr/sbin/$_bin"
                cp "$FERRIC_BACKUP_DIR/$_bin" "/usr/sbin/$_bin"
            fi
            rm -rf "$FERRIC_EXTRACT_DIR" "$FERRIC_BACKUP_DIR"
            return 1
        fi
        chmod 0755 "/usr/sbin/$_bin"
        log_write "installed /usr/sbin/$_bin (mode 0755)"
    done

    # The next run of the installer finds the installation by this file.
    printf '%s\n' "$FERRIC_VERSION" > /etc/.ferric-installer.version
}

if [ "$FERRIC_INSTALL_MODE" = "uninstall" ]; then
    : # not applicable in uninstall mode
elif [ "$FERRIC_INSTALL_METHOD" = "archive" ]; then
    run_step "Installing binaries" step_install_binaries
fi
