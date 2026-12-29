# shellcheck shell=sh

step_uninstall() {
    if [ "$FERRIC_INSTALL_MODE" != "uninstall" ]; then
        step_skip "not an uninstall operation"
        return 0
    fi

    # Detect how Ferric was installed, so to uninstall it correctly.
    FERRIC_WAS_INSTALLED_BY_INSTALLER=0
    FERRIC_WAS_INSTALLED_BY_PACKAGE=0

    if [ -f /etc/.ferric-installer.version ]; then
        FERRIC_WAS_INSTALLED_BY_INSTALLER=1
        log_write "uninstall: detected installer-managed installation"
    elif dpkg -l ferric3 >/dev/null 2>&1; then
        FERRIC_WAS_INSTALLED_BY_PACKAGE=1
        FERRIC_INSTALL_METHOD="debian"
        log_write "uninstall: detected Debian package installation"
    elif rpm -q ferric3 >/dev/null 2>&1; then
        FERRIC_WAS_INSTALLED_BY_PACKAGE=1
        FERRIC_INSTALL_METHOD="rhel"
        log_write "uninstall: detected RPM package installation"
    elif [ -x /usr/sbin/ferric ]; then
        # Binary-only install detected, so treat as installer-managed for removal.
        FERRIC_WAS_INSTALLED_BY_INSTALLER=1
        log_write "uninstall: detected binary-only installation"
    fi

    log_write "stopping Ferric service"

    if [ "$FERRIC_HAS_SYSTEMD" = 1 ]; then
        log_write "stopping via systemctl"
        systemctl stop ferric 2>/dev/null || true
        systemctl disable ferric 2>/dev/null || true
        rm -f /usr/lib/systemd/system/ferric.service
        log_write "removed systemd unit file"
        systemctl daemon-reload 2>/dev/null || true

    elif [ "$FERRIC_HAS_OPENRC" = 1 ]; then
        log_write "stopping via OpenRC"
        rc-service ferric stop 2>/dev/null || true
        rc-update del ferric default 2>/dev/null || true
        rm -f /etc/init.d/ferric
        log_write "removed OpenRC init script"

    elif [ -f /etc/init.d/ferric ]; then
        log_write "stopping via init script"
        /etc/init.d/ferric stop 2>/dev/null || true
        case "$FERRIC_DISTRO" in
            debian|ubuntu|devuan|mx|pop|elementary|linuxmint)
                log_write "disabling via update-rc.d"
                update-rc.d -f ferric remove 2>/dev/null || true
                ;;
            rhel|fedora|centos|rocky|almalinux|amzn|oracle|scientific|sles|opensuse)
                log_write "disabling via chkconfig"
                chkconfig --del ferric 2>/dev/null || true
                ;;
            alpine)
                log_write "disabling via rc-update"
                rc-update del ferric default 2>/dev/null || true
                ;;
            arch)
                log_write "disabling via rc-update"
                rc-update del ferric default 2>/dev/null || true
                ;;
            freebsd)
                log_write "disabling via /etc/rc.d/"
                rm -f /etc/rc.d/ferric 2>/dev/null || true
                ;;
        esac
        rm -f /etc/init.d/ferric
        log_write "removed init script"
    fi

    if [ "$FERRIC_WAS_INSTALLED_BY_INSTALLER" = 1 ]; then
        log_write "removing binaries from /usr/sbin/"
        for _bin in ferric ferric-fmt ferric-kdl2ferric ferric-passwd ferric-precompress ferric-serve; do
            rm -f "/usr/sbin/$_bin" 2>/dev/null || true
            log_write "removed /usr/sbin/$_bin"
        done
    elif [ "$FERRIC_WAS_INSTALLED_BY_PACKAGE" = 1 ]; then
        log_write "package manager will handle binary removal"
        case "$FERRIC_INSTALL_METHOD" in
            debian)
                log_write "purging ferric3 via apt"
                DEBIAN_FRONTEND=noninteractive apt purge -y ferric3 2>/dev/null || true
                ;;
            rhel)
                log_write "purging ferric3 via yum/dnf"
                if command -v dnf >/dev/null 2>&1; then
                    dnf remove -y ferric3 2>/dev/null || true
                else
                    yum remove -y ferric3 2>/dev/null || true
                fi
                ;;
        esac
    fi

    if [ "$FERRIC_WAS_INSTALLED_BY_INSTALLER" = 1 ]; then
        log_write "removing configuration and data directories"

        # Remove main directories
        rm -rf /etc/ferric
        log_write "removed /etc/ferric"

        rm -rf /var/log/ferric
        log_write "removed /var/log/ferric"

        rm -rf /var/lib/ferric
        log_write "removed /var/lib/ferric"

        rm -rf /var/www/ferric
        log_write "removed /var/www/ferric"

        rm -rf /run/ferric
        log_write "removed /run/ferric"

        # Remove installer metadata
        rm -f /etc/.ferric-installer.version
        rm -f /etc/.ferric-installer.prop
        rm -f /etc/.ferric-installer-channel
        log_write "removed installer metadata"
    fi

    if [ "$FERRIC_WAS_INSTALLED_BY_INSTALLER" = 1 ]; then
        ui_spinner_pause
        if ask_choice FERRIC_REMOVE_USER \
            "Remove the ferric system user and group?" \
            "yes" "no"; then
            log_write "user chose: $FERRIC_REMOVE_USER"
        else
            log_write "user declined to remove ferric user/group"
        fi
        ui_spinner_resume

        if [ "${FERRIC_REMOVE_USER:-no}" = "yes" ]; then
            log_write "removing ferric user and group"
            userdel -r ferric 2>/dev/null || true
            groupdel ferric 2>/dev/null || true
            log_write "removed ferric user and group"
        fi
    fi

    log_write "uninstall complete"
}

if [ "$FERRIC_INSTALL_MODE" = "uninstall" ]; then
    run_step "Uninstalling Ferric" step_uninstall
fi
