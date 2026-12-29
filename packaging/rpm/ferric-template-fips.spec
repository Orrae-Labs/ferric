Name:           ferric3-fips
Version:        $VERSION
Release:        1%{?dist}
Summary:        A fast, modern web server built for production debugging (with FIPS-certified cryptography).

License:        MIT
URL:            https://ferron.sh

Requires:       glibc >= 2.31
Requires:       ca-certificates
Requires(post): systemd
Requires(pre):  shadow-utils
Requires(postun): systemd
Conflicts:      ferric
Conflicts:      ferric-lts
Conflicts:      ferric3

Provides:       webserver

%description
A fast, modern web server built for production debugging.

%global debug_package %{nil}

%prep

%build
# No build commands necessary, since binaries are precompiled

%install
mkdir -p %{buildroot}/usr/sbin
mkdir -p %{buildroot}/usr/lib/systemd/system
mkdir -p %{buildroot}/usr/share/ferric/wwwroot
mkdir -p %{buildroot}/var/log/ferric
mkdir -p %{buildroot}/var/lib/ferric
mkdir -p %{buildroot}/run/ferric
mkdir -p %{buildroot}/etc/ferric

install -m 0755 data/usr/sbin/ferric %{buildroot}/usr/sbin/ferric
install -m 0755 data/usr/sbin/ferric-fmt %{buildroot}/usr/sbin/ferric-fmt
install -m 0755 data/usr/sbin/ferric-kdl2ferric %{buildroot}/usr/sbin/ferric-kdl2ferric
install -m 0755 data/usr/sbin/ferric-passwd %{buildroot}/usr/sbin/ferric-passwd
install -m 0755 data/usr/sbin/ferric-precompress %{buildroot}/usr/sbin/ferric-precompress
install -m 0755 data/usr/sbin/ferric-serve %{buildroot}/usr/sbin/ferric-serve

install -m 0644 data/etc/ferric/ferric.conf %{buildroot}/etc/ferric/ferric.conf

install -m 0644 data/usr/lib/systemd/system/ferric.service %{buildroot}/usr/lib/systemd/system/ferric.service

cp -r data/usr/share/ferric/wwwroot %{buildroot}/usr/share/ferric/

%pre
if ! id ferric &>/dev/null; then
    useradd -r -d /var/lib/ferric -s /sbin/nologin ferric
fi

%post
if [ $1 -eq 1 ]; then
    # Initial installation
    mkdir -p /var/www/ferric
    if [ ! -e /var/www/ferric/index.html ]; then
        cp -r /usr/share/ferric/wwwroot/* /var/www/ferric/
    fi

    chown -R ferric:ferric /var/log/ferric /var/lib/ferric /var/www/ferric /run/ferric
    find /var/www/ferric -type f -exec chmod 644 {} \;
    find /var/www/ferric -type d -exec chmod 755 {} \;
    find /var/log/ferric -type f -exec chmod 644 {} \;
    find /var/log/ferric -type d -exec chmod 755 {} \;
    find /run/ferric -type f -exec chmod 644 {} \;
    find /run/ferric -type d -exec chmod 755 {} \;

    if type selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
        if type setsebool >/dev/null 2>&1; then
            # ACME and reverse proxy (taken from Caddy's RPM spec)
            setsebool -P httpd_can_network_connect on
        fi

        if type semanage >/dev/null 2>&1; then
            semanage fcontext -a -t httpd_exec_t "/usr/sbin/ferric" 2>/dev/null || semanage fcontext -m -t httpd_exec_t "/usr/sbin/ferric" 2>/dev/null || semanage fcontext -a -t httpd_exec_t "/usr/bin/ferric" 2>/dev/null || semanage fcontext -m -t httpd_exec_t "/usr/bin/ferric" || :
            semanage fcontext -a -t httpd_config_t "/etc/ferric/ferric.conf" 2>/dev/null || semanage fcontext -m -t httpd_config_t "/etc/ferric/ferric.conf" || :
            semanage fcontext -a -t httpd_sys_content_t "/var/www/ferric(/.*)?" 2>/dev/null || semanage fcontext -m -t httpd_sys_content_t "/var/www/ferric(/.*)?" || :
            semanage fcontext -a -t httpd_log_t "/var/log/ferric(/.*)?" 2>/dev/null || semanage fcontext -m -t httpd_log_t "/var/log/ferric(/.*)?" || :
            semanage fcontext -a -t httpd_var_lib_t "/var/lib/ferric(/.*)?" 2>/dev/null || semanage fcontext -m -t httpd_var_lib_t "/var/lib/ferric(/.*)?" || :
            semanage fcontext -a -t httpd_var_run_t "/run/ferric(/.*)?" 2>/dev/null || semanage fcontext -m -t httpd_var_run_t "/run/ferric(/.*)?" || :
        fi

        if type restorecon >/dev/null 2>&1; then
            restorecon -r /usr/sbin/ferric{,-*} /etc/ferric/ferric.conf /var/www/ferric /var/log/ferric /var/lib/ferric || :
        fi

        if type semanage >/dev/null 2>&1; then
            # QUIC (taken from Caddy's RPM spec)
            semanage port -a -t http_port_t -p udp 80 2>/dev/null || semanage port -m -t http_port_t -p udp 80 || :
            semanage port -a -t http_port_t -p udp 443 2>/dev/null || semanage port -m -t http_port_t -p udp 443 || :
        fi
    fi
fi

# systemd macros aren't used, so that the RPM package can be built on Debian-based systems
if [ $1 -eq 1 ] && [ -x "/usr/lib/systemd/systemd-update-helper" ]; then
    # Initial installation
    /usr/lib/systemd/systemd-update-helper install-system-units ferric.service || :
fi

%preun
if [ $1 -eq 0 ] && [ -x "/usr/lib/systemd/systemd-update-helper" ]; then
    # Package removal, not upgrade
    /usr/lib/systemd/systemd-update-helper remove-system-units ferric.service || :
fi

%postun
if [ $1 -eq 0 ]; then
    if type selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
        if type setsebool >/dev/null 2>&1; then
            # ACME and reverse proxy (taken from Caddy's RPM spec)
            setsebool -P httpd_can_network_connect off
        fi

        if type semanage >/dev/null 2>&1; then
            semanage fcontext -d "/usr/sbin/ferric" 2>/dev/null || semanage fcontext -d "/usr/bin/ferric" || :
            semanage fcontext -d "/etc/ferric/ferric.conf" || :
            semanage fcontext -d "/var/www/ferric(/.*)?" || :
            semanage fcontext -d "/var/log/ferric(/.*)?" || :
            semanage fcontext -d "/var/lib/ferric(/.*)?" || :
            semanage fcontext -d "/run/ferric(/.*)?" || :
        fi

        if type restorecon >/dev/null 2>&1; then
            restorecon -r /usr/sbin/ferric{,-*} /etc/ferric/ferric.conf /var/www/ferric /var/log/ferric /var/lib/ferric /run/ferric || :
        fi

        if type semanage >/dev/null 2>&1; then
            # QUIC (taken from Caddy's RPM spec)
            semanage port -d -t http_port_t -p udp 80 || :
            semanage port -d -t http_port_t -p udp 443 || :
        fi
    fi
fi

%files
%defattr(-,root,root,-)
/usr/sbin/ferric
/usr/sbin/ferric-fmt
/usr/sbin/ferric-kdl2ferric
/usr/sbin/ferric-passwd
/usr/sbin/ferric-precompress
/usr/sbin/ferric-serve
/usr/lib/systemd/system/ferric.service
/usr/share/ferric/wwwroot
%dir /var/log/ferric
%dir /var/lib/ferric
%dir /run/ferric
%ghost /var/www/ferric
%config(noreplace) /etc/ferric/ferric.conf
