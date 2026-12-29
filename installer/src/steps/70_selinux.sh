# shellcheck shell=sh

step_configure_selinux() {
    if [ "$FERRIC_INSTALL_METHOD" != "archive" ]; then
        step_skip "package manager handles SELinux configuration"
        return 0
    fi

    if ! type selinuxenabled >/dev/null 2>&1; then
        log_write "SELinux tools not found, skipping SELinux configuration"
        return 0
    fi

    if ! selinuxenabled; then
        log_write "SELinux is not enabled, skipping SELinux configuration"
        return 0
    fi

    log_write "SELinux is enabled, configuring contexts and booleans"

    if type setsebool >/dev/null 2>&1; then
        log_write "setting httpd_can_network_connect boolean"
        if ! setsebool -P httpd_can_network_connect on; then
            log_write "warning: failed to set httpd_can_network_connect boolean"
        fi
    else
        log_write "warning: setsebool not available, skipping boolean configuration"
    fi

    if type semanage >/dev/null 2>&1; then
        log_write "configuring SELinux file contexts"

        # Ferric binary executable
        if ! semanage fcontext -a -t httpd_exec_t "/usr/sbin/ferric" 2>/dev/null; then
            semanage fcontext -m -t httpd_exec_t "/usr/sbin/ferric" 2>/dev/null || true
        fi

        # Configuration file
        if ! semanage fcontext -a -t httpd_config_t "/etc/ferric/ferric.conf" 2>/dev/null; then
            semanage fcontext -m -t httpd_config_t "/etc/ferric/ferric.conf" 2>/dev/null || true
        fi

        # Web root (content)
        if ! semanage fcontext -a -t httpd_sys_content_t "/var/www/ferric(/.*)?" 2>/dev/null; then
            semanage fcontext -m -t httpd_sys_content_t "/var/www/ferric(/.*)?" 2>/dev/null || true
        fi

        # Log directory
        if ! semanage fcontext -a -t httpd_log_t "/var/log/ferric(/.*)?" 2>/dev/null; then
            semanage fcontext -m -t httpd_log_t "/var/log/ferric(/.*)?" 2>/dev/null || true
        fi

        # Runtime data directory
        if ! semanage fcontext -a -t httpd_var_lib_t "/var/lib/ferric(/.*)?" 2>/dev/null; then
            semanage fcontext -m -t httpd_var_lib_t "/var/lib/ferric(/.*)?" 2>/dev/null || true
        fi

        # PID/runtime directory
        if ! semanage fcontext -a -t httpd_var_run_t "/run/ferric(/.*)?" 2>/dev/null; then
            semanage fcontext -m -t httpd_var_run_t "/run/ferric(/.*)?" 2>/dev/null || true
        fi

        log_write "file contexts configured"
    else
        log_write "warning: semanage not available, skipping file context configuration"
    fi

    if type restorecon >/dev/null 2>&1; then
        log_write "restoring SELinux contexts"
        if ! restorecon -r /usr/sbin/ferric \
            /usr/sbin/ferric-fmt \
            /usr/sbin/ferric-kdl2ferric \
            /usr/sbin/ferric-passwd \
            /usr/sbin/ferric-precompress \
            /usr/sbin/ferric-serve \
            /etc/ferric/ferric.conf \
            /var/www/ferric \
            /var/log/ferric \
            /var/lib/ferric \
            /run/ferric 2>/dev/null; then
            log_write "warning: restorecon failed"
        fi
    else
        log_write "warning: restorecon not available, skipping context restoration"
    fi

    if type semanage >/dev/null 2>&1; then
        log_write "checking QUIC port configuration"

        if ! semanage port -l | grep -q "http_port_t.*udp.*80"; then
            if ! semanage port -a -t http_port_t -p udp 80 2>/dev/null; then
                semanage port -a -t http_port_t -p udp 80 2>/dev/null || true
            fi
        fi

        if ! semanage port -l | grep -q "http_port_t.*udp.*443"; then
            if ! semanage port -a -t http_port_t -p udp 443 2>/dev/null; then
                semanage port -a -t http_port_t -p udp 443 2>/dev/null || true
            fi
        fi
    fi

    log_write "SELinux configuration complete"
}

if [ "$FERRIC_INSTALL_MODE" = "uninstall" ]; then
    : # not applicable in uninstall mode
elif [ "$FERRIC_INSTALL_METHOD" = "archive" ]; then
    run_step "Configuring SELinux" step_configure_selinux
fi
