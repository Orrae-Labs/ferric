# An emulated machine with a kernel of its own, for `cargo xtask ipv6` and `cargo xtask kernel-tls`
FROM debian:trixie-slim
# The kernel of the release cannot replace the keys of a TLS connection
RUN echo "deb http://deb.debian.org/debian trixie-backports main" \
        > /etc/apt/sources.list.d/backports.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        busybox-static cpio kmod qemu-system-x86 xz-utils \
    && apt-get install -y --no-install-recommends --target-release trixie-backports \
        linux-image-cloud-amd64 \
    && rm -rf /var/lib/apt/lists/*
# Only the modules for TLS, which the machine can load as they are
RUN cd /lib/modules/* \
    && find kernel -type f \
        -not -path "*/crypto/*" -not -path "kernel/net/tls/*" -not -path "kernel/lib/*" -delete \
    && find kernel -name "*.xz" -exec unxz {} + \
    && depmod "$(basename "$PWD")"
