# shellcheck shell=sh

step_install_config() {
    if [ "$FERRIC_INSTALL_METHOD" != "archive" ]; then
        step_skip "package manager handles configuration"
        return 0
    fi

    # Only install the configuration file if it does not already exist.
    # This preserves the user's existing configuration across updates.
    if [ -f /etc/ferric/ferric.conf ]; then
        log_write "skipping config install: /etc/ferric/ferric.conf already exists"
    else
        # The bundled config comes from the installer bundle (placed by the
        # Makefile's `prepare` step into $FERRIC_INSTALLER_EXTRACT_DIR/ferric.conf),
        # not from the downloaded release archive.
        _conf_src="$FERRIC_INSTALLER_EXTRACT_DIR/ferric.conf"
        if [ -f "$_conf_src" ]; then
            log_write "installing /etc/ferric/ferric.conf from installer bundle"
            cp "$_conf_src" /etc/ferric/ferric.conf
            chown root:root /etc/ferric/ferric.conf
            chmod 0644 /etc/ferric/ferric.conf
            log_write "installed /etc/ferric/ferric.conf (mode 0644)"
        else
            log_write "warning: bundled ferric.conf not found in installer bundle at $_conf_src"
        fi
    fi

    # Only populate /var/www/ferric if it does not exist or is empty.
    # This preserves the user's existing website files across updates.
    if [ ! -d /var/www/ferric ]; then
        log_write "creating /var/www/ferric"
        mkdir -p /var/www/ferric
    fi

    _wwwroot_src="$FERRIC_EXTRACT_DIR/wwwroot"
    if [ -d "$_wwwroot_src" ]; then
        # Check if the directory already has content.
        if [ -z "$(ls -A /var/www/ferric 2>/dev/null)" ]; then
            log_write "populating /var/www/ferric with default files"
            cp -r "$_wwwroot_src"/* /var/www/ferric/
            chown -R ferric:ferric /var/www/ferric
            chmod -R 0755 /var/www/ferric
            log_write "populated /var/www/ferric"
        else
            log_write "skipping wwwroot install: /var/www/ferric already has content"
        fi
    else
        log_write "warning: wwwroot directory not found in archive"
    fi

    rm -rf "$FERRIC_EXTRACT_DIR"
    log_write "cleaned up extraction directory"

    if [ "$FERRIC_INSTALL_MODE" = "update" ]; then
        rm -rf "$FERRIC_BACKUP_DIR"
        log_write "cleaned up backup directory"
    fi
}

if [ "$FERRIC_INSTALL_MODE" = "uninstall" ]; then
    : # not applicable in uninstall mode
elif [ "$FERRIC_INSTALL_METHOD" = "archive" ]; then
    run_step "Installing configuration" step_install_config
fi
