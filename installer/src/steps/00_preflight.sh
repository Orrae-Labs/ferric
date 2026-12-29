# shellcheck shell=sh

# Exported variables:
#   FERRIC_DISTRO            distro name (debian, rhel, alpine, freebsd, unknown)
#   FERRIC_DISTRO_VERSION    distro version or codename
#   FERRIC_DISTRO_CODENAME   distro codename or version
#   FERRIC_ARCH              normalized architecture (x86_64, aarch64, armv7, …)
#   FERRIC_LIBC              libc variant for Linux (gnu, musl, or empty)
#   FERRIC_TARGET_TRIPLE     full triple used in download URLs
#   FERRIC_HAS_SYSTEMD       1 if systemd is active, 0 otherwise
#   FERRIC_HAS_OPENRC        1 if OpenRC is active, 0 otherwise
#   FERRIC_INSTALL_METHOD    archive, debian, rhel, alpine, freebsd
#   FERRIC_INSTALL_MODE      install, update, uninstall
#   FERRIC_INSTALL_LTS       1 if LTS channel is requested
#   FERRIC_ARCHIVE_PATH      path to downloaded or local archive (archive mode)

step_preflight() {
    # The installer might not work if it isn't run as root!
    if [ "$(id -u)" != "0" ]; then
        log_write "error: this installer must be run as root"
        printf '%sError: the installer must be run as root (or with sudo).%s\n' \
            "$(printf '\033[1m')" "$(printf '\033[0m')" >&2
        return 1
    fi
    log_write "root check passed"

    # Detect the distro family, for example to determine the system package manager.
    FERRIC_DISTRO="unknown"
    FERRIC_DISTRO_VERSION=""
    FERRIC_DISTRO_CODENAME=""

    # Try /etc/os-release first (systemd-based distros, modern distros).
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1090
        . /etc/os-release
        case "${ID:-}" in
            debian|ubuntu|devuan|mx|pop|elementary|linuxmint)
                FERRIC_DISTRO="debian" ;;
            rhel|fedora|centos|rocky|almalinux|amzn|oracle|scientific)
                FERRIC_DISTRO="rhel" ;;
            alpine)
                FERRIC_DISTRO="alpine" ;;
            arch)
                FERRIC_DISTRO="arch" ;;
            freebsd)
                FERRIC_DISTRO="freebsd" ;;
        esac
        FERRIC_DISTRO_VERSION="${VERSION_ID:-${VERSION_CODENAME:-}}"
        FERRIC_DISTRO_CODENAME="${VERSION_CODENAME:-${VERSION_ID:-}}"
    fi

    # Fallback: check /etc/redhat-release.
    if [ "$FERRIC_DISTRO" = "unknown" ] && [ -r /etc/redhat-release ]; then
        if grep -qi 'red hat\|rhel\|enterprise' /etc/redhat-release 2>/dev/null; then
            FERRIC_DISTRO="rhel"
        elif grep -qi 'fedora' /etc/redhat-release 2>/dev/null; then
            FERRIC_DISTRO="fedora"
        elif grep -qi 'centos' /etc/redhat-release 2>/dev/null; then
            FERRIC_DISTRO="centos"
        fi
        FERRIC_DISTRO_VERSION=$(grep -oE '[0-9]+(\.[0-9]+)*' /etc/redhat-release 2>/dev/null | head -1)
        FERRIC_DISTRO_CODENAME="$FERRIC_DISTRO_VERSION"
    fi

    # Fallback: check lsb_release.
    if [ "$FERRIC_DISTRO" = "unknown" ] && command -v lsb_release >/dev/null 2>&1; then
        _lsb_id=$(lsb_release -si 2>/dev/null | tr '[:upper:]' '[:lower:]')
        case "$_lsb_id" in
            debian|ubuntu|devuan) FERRIC_DISTRO="debian" ;;
            redhat|fedora|centos) FERRIC_DISTRO="rhel" ;;
            alpine)               FERRIC_DISTRO="alpine" ;;
            arch)                 FERRIC_DISTRO="arch" ;;
            freebsd)              FERRIC_DISTRO="freebsd" ;;
        esac
        _lsb_rel=$(lsb_release -sr 2>/dev/null)
        _lsb_cdn=$(lsb_release -cs 2>/dev/null)
        [ -n "$_lsb_rel" ] && FERRIC_DISTRO_VERSION="$_lsb_rel"
        [ -n "$_lsb_cdn" ] && FERRIC_DISTRO_CODENAME="$_lsb_cdn"
    fi

    # Fallback check if arch_release exists (Arch Linux).
    if [ "$FERRIC_DISTRO" = "unknown" ] && [ -f /etc/arch-release ]; then
        FERRIC_DISTRO="arch"
    fi

    if [ "$FERRIC_DISTRO" = "unknown" ]; then
        log_write "warning: could not detect distro, defaulting to unknown"
    else
        log_write "detected distro: $FERRIC_DISTRO $FERRIC_DISTRO_VERSION"
    fi

    _uname_arch=$(uname -m 2>/dev/null || echo "unknown")
    case "$_uname_arch" in
        x86_64|amd64)    FERRIC_ARCH="x86_64" ;;
        aarch64|arm64)    FERRIC_ARCH="aarch64" ;;
        armv7l|armv7)     FERRIC_ARCH="armv7" ;;
        armv6l)           FERRIC_ARCH="armv6" ;;
        riscv64)          FERRIC_ARCH="riscv64" ;;
        s390x)            FERRIC_ARCH="s390x" ;;
        ppc64le)          FERRIC_ARCH="powerpc64le" ;;
        ppc64)            FERRIC_ARCH="powerpc64" ;;
        i686|i586|i486|i386) FERRIC_ARCH="i686" ;;
        *)                FERRIC_ARCH="$_uname_arch" ;;
    esac
    log_write "detected architecture: $FERRIC_ARCH (uname: $_uname_arch)"

    FERRIC_LIBC=""
    FERRIC_OS=$(uname -s 2>/dev/null || echo "unknown")
    case "$FERRIC_OS" in
        Linux)
            # Detect glibc version via ldd.
            _glibc_version=""
            if command -v ldd >/dev/null 2>&1; then
                _glibc_version=$(ldd --version 2>&1 | awk '/ldd/{print $NF}' | head -1)
            fi

            # If glibc >= 2.31, use "gnu"; otherwise musl.
            if [ -n "$_glibc_version" ]; then
                if printf '%s\n' "2.31" "$_glibc_version" | sort -V | head -1 | grep -q '^2\.31$'; then
                    FERRIC_LIBC="gnu"
                else
                    FERRIC_LIBC="musl"
                fi
            else
                # Try to detect musl explicitly.
                if command -v musl-gcc >/dev/null 2>&1 || \
                   ldd --version 2>&1 | grep -qi musl; then
                    FERRIC_LIBC="musl"
                else
                    # Default to glibc if we can't determine.
                    FERRIC_LIBC="gnu"
                fi
            fi
            log_write "detected libc: $FERRIC_LIBC (ldd version: $_glibc_version)"
            ;;
        FreeBSD)
            # FreeBSD binaries are built without a libc suffix in the triple.
            FERRIC_LIBC=""
            ;;
        Darwin)
            # macOS binaries are built without a libc suffix.
            FERRIC_LIBC=""
            ;;
    esac

    # The triple format (used by Rust) is: ARCH-unknown-OS-LIBC (libc omitted for non-Linux).
    # Examples:
    #   x86_64-unknown-linux-gnu
    #   x86_64-unknown-linux-musl
    #   aarch64-unknown-freebsd
    #   aarch64-apple-darwin
    if [ -n "$FERRIC_LIBC" ]; then
        FERRIC_TARGET_TRIPLE="${FERRIC_ARCH}-unknown-$(echo $FERRIC_OS | tr '[:upper:]' '[:lower:]')-${FERRIC_LIBC}"
    else
        FERRIC_TARGET_TRIPLE="${FERRIC_ARCH}-unknown-$(echo $FERRIC_OS | tr '[:upper:]' '[:lower:]')"
    fi

    # For FreeBSD, normalize the OS name in the triple.
    case "$FERRIC_OS" in
        FreeBSD) FERRIC_TARGET_TRIPLE="${FERRIC_ARCH}-unknown-freebsd" ;;
        Darwin)  FERRIC_TARGET_TRIPLE="${FERRIC_ARCH}-apple-darwin" ;;
    esac

    log_write "target triple: $FERRIC_TARGET_TRIPLE"

    # systemd is "active" if /run/systemd/system exists. This is the same
    # check used by systemd itself to determine whether it is PID 1.
    if [ -d /run/systemd/system ] 2>/dev/null; then
        FERRIC_HAS_SYSTEMD=1
        FERRIC_HAS_OPENRC=0
        log_write "active init system: systemd"
    elif [ -d /run/openrc ] 2>/dev/null; then
        FERRIC_HAS_SYSTEMD=0
        FERRIC_HAS_OPENRC=1
        log_write "active init system: OpenRC"
    else
        FERRIC_HAS_SYSTEMD=0
        FERRIC_HAS_OPENRC=0
        log_write "active init system: SysV (systemd and OpenRC not active)"
    fi

    FERRIC_EXISTING_INSTALL=0
    FERRIC_EXISTING_METHOD=""

    # Check if installed via this installer.
    if [ -f /etc/.ferric-installer.version ]; then
        FERRIC_EXISTING_INSTALL=1
        FERRIC_EXISTING_METHOD="installer"
        FERRIC_PREVIOUS_VERSION=$(cat /etc/.ferric-installer.version 2>/dev/null || echo "unknown")
        log_write "existing install detected: via installer (version $FERRIC_PREVIOUS_VERSION)"
    fi

    # Check if installed via package manager.
    if [ "$FERRIC_EXISTING_INSTALL" = 0 ]; then
        if command -v dpkg >/dev/null 2>&1 && dpkg -l ferric3 >/dev/null 2>&1; then
            FERRIC_EXISTING_INSTALL=1
            FERRIC_EXISTING_METHOD="debian"
            FERRIC_PREVIOUS_VERSION=$(dpkg -s ferric3 2>/dev/null | awk '/^Version:/{print $2}')
            log_write "existing install detected: via Debian package (version $FERRIC_PREVIOUS_VERSION)"
        elif command -v rpm >/dev/null 2>&1 && rpm -q ferric3 >/dev/null 2>&1; then
            FERRIC_EXISTING_INSTALL=1
            FERRIC_EXISTING_METHOD="rhel"
            FERRIC_PREVIOUS_VERSION=$(rpm -q --queryformat '%{VERSION}' ferric3 2>/dev/null)
            log_write "existing install detected: via RPM package (version $FERRIC_PREVIOUS_VERSION)"
        fi
    fi

    # Check if the binary exists but wasn't detected via package manager.
    if [ "$FERRIC_EXISTING_INSTALL" = 0 ] && [ -x /usr/sbin/ferric ]; then
        FERRIC_EXISTING_INSTALL=1
        FERRIC_EXISTING_METHOD="binary"
        FERRIC_PREVIOUS_VERSION=$(/usr/sbin/ferric --version 2>/dev/null | head -1 || echo "unknown")
        log_write "existing binary detected: /usr/sbin/ferric"
    fi

    if [ "$FERRIC_EXISTING_INSTALL" = 1 ]; then
        # Existing install: offer update or uninstall.
        ui_spinner_pause
        if [ "$FERRIC_EXISTING_METHOD" = "installer" ]; then
            if ask_choice FERRIC_INSTALL_MODE \
                "Ferric is already installed via the installer. What would you like to do?" \
                "update" "uninstall"; then
                log_write "user chose: $FERRIC_INSTALL_MODE"
            fi
        elif [ "$FERRIC_EXISTING_METHOD" = "debian" ] || [ "$FERRIC_EXISTING_METHOD" = "rhel" ]; then
            if ask_choice FERRIC_INSTALL_MODE \
                "Ferric is already installed via the package manager. Manage via package manager?" \
                "update" "uninstall" "skip"; then
                log_write "user chose: $FERRIC_INSTALL_MODE"
                # If they chose to manage via package manager, set the method.
                if [ "${FERRIC_INSTALL_MODE:-}" = "update" ] || \
                   [ "${FERRIC_INSTALL_MODE:-}" = "uninstall" ]; then
                    FERRIC_INSTALL_METHOD="$FERRIC_EXISTING_METHOD"
                    log_write "using existing package method: $FERRIC_INSTALL_METHOD"
                fi
            fi
        else
            # Binary install: offer to replace or skip.
            if ask_choice FERRIC_INSTALL_MODE \
                "A Ferric binary was detected. What would you like to do?" \
                "update" "skip"; then
                log_write "user chose: $FERRIC_INSTALL_MODE"
            fi
        fi
        ui_spinner_resume

        # If the user chose to skip, we still need a method for the remaining
        # steps (like the service management). Default to the existing method.
        if [ "${FERRIC_INSTALL_MODE:-skip}" = "skip" ]; then
            FERRIC_INSTALL_METHOD="skip"
            log_write "user chose to skip; FERRIC_INSTALL_METHOD=skip"
            return 0
        fi

        # If they chose update/uninstall for a package-based install, we can
        # short-circuit: set the method and skip the rest of preflight.
        if [ "$FERRIC_EXISTING_METHOD" = "debian" ] || \
           [ "$FERRIC_EXISTING_METHOD" = "rhel" ]; then
            FERRIC_INSTALL_METHOD="$FERRIC_EXISTING_METHOD"
            log_write "using existing package method: $FERRIC_INSTALL_METHOD"
            return 0
        fi
    fi

    # Fresh install: only ask for method if we haven't already set it.
    if [ -z "${FERRIC_INSTALL_METHOD:-}" ]; then
        AVAILABLE_METHODS="archive"
        if [ "$FERRIC_DISTRO" = "debian" ] || \
           [ "$FERRIC_DISTRO" = "rhel" ]; then
            AVAILABLE_METHODS="$AVAILABLE_METHODS $FERRIC_DISTRO"
        fi
        ui_spinner_pause
        if ask_choice FERRIC_INSTALL_METHOD \
            "Choose your install method" \
            $AVAILABLE_METHODS; then
            log_write "user chose install method: $FERRIC_INSTALL_METHOD"
        fi
        ui_spinner_resume

        FERRIC_INSTALL_MODE="install"
    else
        # Existing installer-managed install (update/uninstall chosen).
        if [ "${FERRIC_INSTALL_MODE:-}" = "uninstall" ]; then
            # For uninstall, set method so archive-specific steps skip.
            FERRIC_INSTALL_METHOD="uninstall"
            log_write "uninstall mode: skipping rest of preflight"
            return 0
        else
            # Update: default to archive method so the archive-specific steps run.
            FERRIC_INSTALL_METHOD="archive"
            log_write "update mode: defaulting to archive method for existing $FERRIC_EXISTING_METHOD install"
        fi
    fi

    if [ "$FERRIC_INSTALL_METHOD" = "archive" ]; then
        if [ -z "${FERRIC_VERSION:-}" ]; then
            # These lines would be uncommented, once the LTS channel is available.

            #ui_spinner_pause
            #if ask_choice FERRIC_INSTALL_CHANNEL \
            #    "Which release channel?" \
            #    "stable" "lts"; then
            #    log_write "user chose channel: $FERRIC_INSTALL_CHANNEL"
            #fi
            #ui_spinner_resume

            #case "${FERRIC_INSTALL_CHANNEL:-stable}" in
            #    lts) FERRIC_INSTALL_LTS=1 ;;
            #    *)   FERRIC_INSTALL_LTS=0 ;;
            #esac

            FERRIC_INSTALL_LTS=0
        else
            log_write "using user-specified version: $FERRIC_VERSION"
            FERRIC_INSTALL_LTS=0
        fi
    fi

    # Package manager setup (repo + install) is handled by 15_package_install.sh.

    log_write "preflight complete: method=$FERRIC_INSTALL_METHOD"
}

run_step "Running preflight checks" step_preflight
