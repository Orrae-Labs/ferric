# shellcheck shell=sh

step_install_service() {
    if [ "$FERRIC_INSTALL_METHOD" != "archive" ]; then
        step_skip "package manager handles service setup"
        return 0
    fi

    _enable_default="yes"
    if [ "$FERRIC_UI_STDIN" != 1 ]; then
        FERRIC_ENABLE_SERVICE="$_enable_default"
        log_write "non-interactive mode: defaulting to enable=$FERRIC_ENABLE_SERVICE"
    else
        ui_spinner_pause
        if ask_choice FERRIC_ENABLE_SERVICE \
            "Enable and start the Ferric service now?" \
            "yes" "no"; then
            log_write "user chose to enable service: $FERRIC_ENABLE_SERVICE"
        else
            log_write "user declined to enable service"
        fi
        ui_spinner_resume
    fi

    if [ "$FERRIC_HAS_SYSTEMD" = 1 ]; then
        _unit_content=$(cat <<'UNIT_EOF'
[Unit]
Description=Ferric web server
After=network.target

[Service]
Type=notify
User=ferric
ExecStart=/usr/sbin/ferric run -c /etc/ferric/ferric.conf
ExecReload=/bin/kill -HUP $MAINPID
KillMode=mixed
RuntimeDirectory=ferric
Restart=on-failure
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
UNIT_EOF
)

        _unit_dst="/usr/lib/systemd/system/ferric.service"
        log_write "writing systemd unit file to $_unit_dst"
        printf '%s\n' "$_unit_content" > "$_unit_dst"
        chmod 0644 "$_unit_dst"
        log_write "installed systemd unit (mode 0644)"

        # Reload systemd to pick up the new unit.
        log_write "running systemctl daemon-reload"
        if ! systemctl daemon-reload; then
            log_write "warning: systemctl daemon-reload failed"
        fi

        if [ "${FERRIC_ENABLE_SERVICE:-no}" = "yes" ]; then
            log_write "enabling and starting ferric service"
            if ! systemctl enable --now ferric; then
                log_write "warning: systemctl enable --now ferric failed"
                # Try enable and start separately for better diagnostics.
                if ! systemctl enable ferric; then
                    log_write "warning: systemctl enable ferric failed"
                fi
                if ! systemctl start ferric; then
                    log_write "warning: systemctl start ferric failed"
                fi
            fi
        else
            log_write "skipping service enable/start per user choice"
        fi
    elif [ "$FERRIC_HAS_OPENRC" -eq 1 ]; then
        # Even though OpenRC uses init scripts in /etc/init.d,
        # it would need to be invoked via /sbin/openrc-run, not a regular shell
        # like sysv init, so to be able to be "installed" on OpenRC.
        _init_content=$(cat <<'INIT_EOF'
#!/sbin/openrc-run

name=$RC_SVCNAME
command="/usr/sbin/ferric"
command_args="run -c /etc/ferric/ferric.conf"
command_user="ferric"
command_background="yes"
# Only root may write to this directory, because root sends signals to the process in the file.
pidfile="/run/$RC_SVCNAME.pid"
# Ferric ends by itself after its shutdown_timeout.
retry="TERM/90/KILL/5"
# The start fails if Ferric does not run any more after a second.
start_stop_daemon_args="--capabilities ^cap_net_bind_service --wait 1000"
extra_started_commands="reload reopen"

depend() {
    need net
}

start_pre() {
    checkpath --directory --owner $command_user:$command_user --mode 0775 \
        /run/$RC_SVCNAME /var/log/$RC_SVCNAME
}

reload() {
    ebegin "Reloading ${RC_SVCNAME}"
    start-stop-daemon --signal HUP --pidfile "${pidfile}"
    eend $?
}

reopen() {
    ebegin "Reopening the log files of ${RC_SVCNAME}"
    start-stop-daemon --signal USR1 --pidfile "${pidfile}"
    eend $?
}

INIT_EOF
)

        _init_dst="/etc/init.d/ferric"
        log_write "writing OpenRC init script to $_init_dst"
        printf '%s\n' "$_init_content" > "$_init_dst"
        chmod 0755 "$_init_dst"
        log_write "installed init script (mode 0755)"

        log_write "enabling init script via rc-update"
        if ! rc-update add ferric default; then
            log_write "warning: rc-update add ferric default failed"
        fi

        if [ "${FERRIC_ENABLE_SERVICE:-no}" = "yes" ]; then
            log_write "starting ferric via init script"
            if ! rc-service ferric start; then
                log_write "warning: rc-service ferric start failed"
                log_write "you can start the service manually with: /etc/init.d/ferric start"
            fi
        else
            log_write "skipping service start per user choice"
        fi
    else
        _init_content=$(cat <<'INIT_EOF'
#!/bin/sh
### BEGIN INIT INFO
# Provides:          ferric
# Required-Start:    $network $syslog
# Required-Stop:     $network $syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Description:       Ferric web server
### END INIT INFO

NAME=ferric
DAEMON=/usr/sbin/ferric
PIDFILE=/run/ferric/${NAME}.pid
RUNTIME_DIR=/run/ferric
CONF=/etc/ferric/${NAME}.conf
USER=ferric

# $USER can write to the PID file, so a signal only goes to a Ferric process of $USER.
signal_ferric() {
    start-stop-daemon --stop --pidfile $PIDFILE --user $USER --exec $DAEMON "$@"
}

case "$1" in
    start)
        mkdir -p $RUNTIME_DIR || true
        chown $USER $RUNTIME_DIR || true
        # $USER needs this for ports below 1024.
        setcap 'cap_net_bind_service=+ep' $DAEMON >/dev/null 2>&1 || true
        start-stop-daemon --start --chuid $USER --user $USER --exec $DAEMON \
            --pidfile $PIDFILE -- daemon -c $CONF --pid-file $PIDFILE
        ;;
    stop)
        signal_ferric --retry TERM/90/KILL/5
        rm -f $PIDFILE
        ;;
    reload)
        signal_ferric --signal HUP
        ;;
    reopen)
        signal_ferric --signal USR1
        ;;
    restart)
        $0 stop
        $0 start
        ;;
    status)
        if [ -f $PIDFILE ] && kill -0 $(cat $PIDFILE) 2>/dev/null; then
            echo "$NAME is running"
            exit 0
        fi
        echo "$NAME is not running"
        exit 1
        ;;
    *)
        echo "Usage: $0 {start|stop|reload|reopen|restart|status}"
        exit 1
        ;;
esac
exit 0
INIT_EOF
)

        _init_dst="/etc/init.d/ferric"
        log_write "writing SysV init script to $_init_dst"
        printf '%s\n' "$_init_content" > "$_init_dst"
        chmod 0755 "$_init_dst"
        log_write "installed init script (mode 0755)"

        # Enable the init script per distro (there are different commands).
        case "$FERRIC_DISTRO" in
            debian|ubuntu|devuan|mx|pop|elementary|linuxmint)\
                if ! type setcap >/dev/null 2>&1; then
                    log_write "setcap not found, installing via apt"
                    if ! apt-get install -y libcap2-bin; then
                        log_write "warning: apt-get install libcap2-bin failed"
                    fi
                fi
                log_write "enabling init script via update-rc.d"
                if ! update-rc.d ferric defaults; then
                    log_write "warning: update-rc.d ferric defaults failed"
                fi
                ;;
            rhel|fedora|centos|rocky|almalinux|amzn|oracle|scientific|sles|opensuse)
                if ! type setcap >/dev/null 2>&1; then
                    log_write "setcap not found, installing via yum"
                    if ! yum install -y libcap; then
                        log_write "warning: yum install libcap failed"
                    fi
                fi
                log_write "enabling init script via chkconfig"
                if ! chkconfig --add ferric; then
                    log_write "warning: chkconfig --add ferric failed, trying chkconfig --level"
                    chkconfig --level 35 ferric on 2>/dev/null || true
                fi
                ;;
            alpine)
                if ! type setcap >/dev/null 2>&1; then
                    log_write "setcap not found, installing via apk"
                    if ! apk add --no-cache libcap; then
                        log_write "warning: apk add libcap failed"
                    fi
                fi
                log_write "enabling init script via rc-update"
                if ! rc-update add ferric default; then
                    log_write "warning: rc-update add ferric default failed"
                fi
                ;;
            arch)
                if ! type setcap >/dev/null 2>&1; then
                    log_write "setcap not found, installing via pacman"
                    if ! pacman -S --noconfirm libcap; then
                        log_write "warning: pacman -S libcap failed"
                    fi
                fi
                log_write "enabling init script via rc-update"
                if ! rc-update add ferric default; then
                    log_write "warning: rc-update add ferric default failed"
                fi
                ;;
            freebsd)
                # Setcap is Linux-specific, so we don't need it on FreeBSD.
                log_write "enabling init script via rc.d (FreeBSD)"
                if [ ! -d /etc/rc.d ]; then
                    mkdir -p /etc/rc.d
                fi
                if [ ! -f /etc/rc.d/ferric ]; then
                    cp "$_init_dst" /etc/rc.d/ferric
                fi
                chmod 0755 /etc/rc.d/ferric
                log_write "enabled via /etc/rc.d/ferric"
                ;;
            *)
                log_write "warning: unknown distro $FERRIC_DISTRO, cannot enable init script automatically"
                log_write "please run the appropriate command to enable the service manually"
                ;;
        esac

        if [ "${FERRIC_ENABLE_SERVICE:-no}" = "yes" ]; then
            log_write "starting ferric via init script"
            if ! /etc/init.d/ferric start; then
                log_write "warning: /etc/init.d/ferric start failed"
                log_write "you can start the service manually with: /etc/init.d/ferric start"
            fi
        else
            log_write "skipping service start per user choice"
        fi
    fi
}

if [ "$FERRIC_INSTALL_MODE" = "uninstall" ]; then
    : # not applicable in uninstall mode
elif [ "$FERRIC_INSTALL_METHOD" = "archive" ]; then
    run_step "Installing service configuration" step_install_service
fi
