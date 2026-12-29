# shellcheck shell=sh

step_verify() {
    log_write "verifying ferric binary"
    if [ -x /usr/sbin/ferric ]; then
        log_write "ferric binary exists and is executable"
    else
        log_write "warning: /usr/sbin/ferric does not exist or is not executable"
    fi

    if /usr/sbin/ferric --version >/dev/null 2>&1; then
        _version=$(/usr/sbin/ferric --version 2>/dev/null | head -1)
        log_write "ferric version: $_version"
    else
        log_write "warning: ferric --version failed"
    fi

    if [ "$FERRIC_INSTALL_METHOD" = "archive" ]; then
        if [ -f /etc/ferric/ferric.conf ]; then
            log_write "configuration file exists: /etc/ferric/ferric.conf"
            if /usr/sbin/ferric validate -c /etc/ferric/ferric.conf >/dev/null 2>&1; then
                log_write "configuration validation passed"
            else
                log_write "warning: configuration validation failed"
            fi
        else
            log_write "warning: configuration file not found"
        fi
    fi

    log_write "checking service status"

    if [ "$FERRIC_HAS_SYSTEMD" = 1 ]; then
        if systemctl is-active --quiet ferric 2>/dev/null; then
            log_write "systemd service is active"
        else
            log_write "systemd service is NOT active (may be started manually)"
        fi
    elif [ -f /etc/init.d/ferric ]; then
        if /etc/init.d/ferric status >/dev/null 2>&1; then
            log_write "init script reports service is running"
        else
            log_write "init script reports service is NOT running"
        fi
    else
        log_write "warning: no service manager detected"
    fi

    log_write "checking port 80"
    if command -v ss >/dev/null 2>&1; then
        _port_check=$(ss -tlnp 2>/dev/null | grep -c ':80 ' || echo "0")
        if [ "$_port_check" -gt 0 ]; then
            log_write "port 80 is listening"
        else
            log_write "warning: port 80 is NOT listening"
        fi
    elif command -v netstat >/dev/null 2>&1; then
        _port_check=$(netstat -tlnp 2>/dev/null | grep -c ':80 ' || echo "0")
        if [ "$_port_check" -gt 0 ]; then
            log_write "port 80 is listening"
        else
            log_write "warning: port 80 is NOT listening"
        fi
    else
        log_write "warning: neither ss nor netstat available for port check"
    fi

    log_write "checking HTTP response"
    if command -v curl >/dev/null 2>&1; then
        if curl -s --max-time 5 http://localhost/ >/dev/null 2>&1; then
            log_write "HTTP check passed (curl)"
        else
            log_write "warning: HTTP check failed (curl)"
        fi
    elif command -v wget >/dev/null 2>&1; then
        if wget -q --timeout=5 -O /dev/null http://localhost/ 2>/dev/null; then
            log_write "HTTP check passed (wget)"
        else
            log_write "warning: HTTP check failed (wget)"
        fi
    else
        log_write "warning: neither curl nor wget available for HTTP check"
    fi

    if [ "$FERRIC_INSTALL_METHOD" = "debian" ] || [ "$FERRIC_INSTALL_METHOD" = "rhel" ]; then
        if [ "$FERRIC_INSTALL_METHOD" = "debian" ]; then
            if dpkg -l ferric3 >/dev/null 2>&1; then
                _pkg_version=$(dpkg -s ferric3 2>/dev/null | awk '/^Version:/{print $2}')
                log_write "Debian package ferric3 is installed (version: $_pkg_version)"
            else
                log_write "warning: Debian package ferric3 is NOT installed"
            fi
        elif [ "$FERRIC_INSTALL_METHOD" = "rhel" ]; then
            if rpm -q ferric3 >/dev/null 2>&1; then
                _pkg_version=$(rpm -q --queryformat '%{VERSION}' ferric3 2>/dev/null)
                log_write "RPM package ferric3 is installed (version: $_pkg_version)"
            else
                log_write "warning: RPM package ferric3 is NOT installed"
            fi
        fi
    fi

    log_write "=== verification complete ==="
}

if [ "$FERRIC_INSTALL_MODE" != "uninstall" ]; then
    run_step "Verifying installation" step_verify
fi
