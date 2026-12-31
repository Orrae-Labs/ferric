# An emulated machine with a kernel of its own, for `cargo xtask ipv6`
FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        busybox-static cpio linux-image-cloud-amd64 qemu-system-x86 \
    && rm -rf /var/lib/apt/lists/*
