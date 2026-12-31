FROM python:3.12-slim-trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends qemu-system-x86 seabios systemd systemd-sysv openssh-server kmod cpio iproute2 unzip acl procps zstd && cd /tmp && apt-get download $(apt-cache depends linux-image-cloud-amd64 | awk '/Depends: linux-image-[0-9]/{print $2;exit}') && dpkg-deb -x linux-image-*.deb / && depmod $(ls /lib/modules | head -1)
ENTRYPOINT ["bash","/lab/boot.sh"]
