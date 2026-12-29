# shellcheck shell=sh

step_create_user() {
    if [ "$FERRIC_INSTALL_METHOD" != "archive" ]; then
        step_skip "package manager handles user creation"
        return 0
    fi

    _has_groupadd=0
    _has_useradd=0
    _has_addgroup=0
    _has_adduser=0

    command -v groupadd >/dev/null 2>&1 && _has_groupadd=1
    command -v useradd >/dev/null 2>&1 && _has_useradd=1
    command -v addgroup >/dev/null 2>&1 && _has_addgroup=1
    command -v adduser >/dev/null 2>&1 && _has_adduser=1
.
    if ! getent group ferric >/dev/null 2>&1; then
        log_write "creating group ferric"
        if [ "$_has_groupadd" = 1 ]; then
            groupadd -r ferric || {
                log_write "groupadd failed, trying addgroup"
                if [ "$_has_addgroup" = 1 ]; then
                    addgroup -S ferric
                else
                    log_write "error: neither groupadd nor addgroup available"
                    return 1
                fi
            }
        elif [ "$_has_addgroup" = 1 ]; then
            addgroup -S ferric || {
                log_write "error: addgroup -S ferric failed"
                return 1
            }
        else
            log_write "error: neither groupadd nor addgroup available"
            return 1
        fi
    else
        log_write "group ferric already exists"
    fi

    if ! id -u ferric >/dev/null 2>&1; then
        log_write "creating user ferric"
        if [ "$_has_useradd" = 1 ]; then
            useradd -r -g ferric -d /var/lib/ferric -m \
                -s /usr/sbin/nologin ferric || {
                log_write "useradd failed, trying adduser"
                if [ "$_has_adduser" = 1 ]; then
                    adduser -S -G ferric -D -H \
                        -h /var/lib/ferric -s /sbin/nologin ferric
                else
                    log_write "error: neither useradd nor adduser available"
                    return 1
                fi
            }
        elif [ "$_has_adduser" = 1 ]; then
            adduser -S -G ferric -D -H \
                -h /var/lib/ferric -s /sbin/nologin ferric || {
                log_write "error: adduser failed"
                return 1
            }
        else
            log_write "error: neither useradd nor adduser available"
            return 1
        fi
        log_write "created user ferric (uid=$(id -u ferric))"
    else
        log_write "user ferric already exists (uid=$(id -u ferric))"

        _user_gid=$(id -g ferric)
        _group_gid=$(getent group ferric | cut -d: -f3)
        if [ "$_user_gid" != "$_group_gid" ]; then
            log_write "updating ferric user's primary group to ferric"
            if [ "$_has_useradd" = 1 ]; then
                usermod -g ferric ferric
            elif [ "$_has_adduser" = 1 ]; then
                log_write "warning: cannot update group with adduser, skipping"
            else
                log_write "warning: cannot update group, no usermod available"
            fi
        fi
    fi
}

if [ "$FERRIC_INSTALL_MODE" = "uninstall" ]; then
    : # not applicable in uninstall mode
elif [ "$FERRIC_INSTALL_METHOD" = "archive" ]; then
    run_step "Creating ferric system user" step_create_user
fi
