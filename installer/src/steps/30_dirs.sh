# shellcheck shell=sh

step_create_dirs() {
    if [ "$FERRIC_INSTALL_METHOD" != "archive" ]; then
        step_skip "package manager handles directory layout"
        return 0
    fi

    # Create directories (idempotent, since mkdir -p is safe to call repeatedly).
    # Directories created:
    #   /etc/ferric            configuration
    #   /var/log/ferric        logs (owned by ferric:ferric, mode 0750)
    #   /var/lib/ferric        runtime data (owned by ferric:ferric, mode 0750)
    #   /var/www/ferric        web root
    #   /run/ferric            PID files, sockets
    for _dir in /etc/ferric /var/log/ferric /var/lib/ferric /var/www/ferric /run/ferric; do
        if [ ! -d "$_dir" ]; then
            mkdir -p "$_dir"
            log_write "created directory $_dir"
        else
            log_write "directory $_dir already exists"
        fi
    done

    # Apply ownership.
    # Log and data dirs are owned by the ferric user so the server can write
    # logs and PID files without root.
    if id -u ferric >/dev/null 2>&1; then
        chown ferric:ferric /var/log/ferric /var/lib/ferric /run/ferric
        chmod 0750 /var/log/ferric /var/lib/ferric /run/ferric
        log_write "set ownership on /var/log/ferric, /var/lib/ferric and /run/ferric"
    else
        log_write "warning: ferric user not found, skipping chown"
    fi

    # Web root is owned by root so only root (or the installer) can modify it.
    # The ferric user reads from it but never writes.
    chown root:root /var/www/ferric
    chmod 0755 /var/www/ferric
    log_write "set ownership on /var/www/ferric"
}

if [ "$FERRIC_INSTALL_MODE" = "uninstall" ]; then
    : # not applicable in uninstall mode
elif [ "$FERRIC_INSTALL_METHOD" = "archive" ]; then
    run_step "Creating directory layout" step_create_dirs
fi
