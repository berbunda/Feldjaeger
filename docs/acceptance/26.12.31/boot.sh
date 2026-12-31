set -eu
cd /
echo '70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e  /lab/26.12.22.zip
0bbcb82064445b3bac014f36769a5edb0450572648663980b37348c4ecd2b6dd  /lab/26.12.31.zip' | sha256sum -c -
mkdir -p root/.ssh opt/fj/conf.d usr/local/bin var/log/journal
chmod 700 root/.ssh
ssh-keygen -q -t ed25519 -N '' -f /tmp/fixture
cp /tmp/fixture.pub root/.ssh/authorized_keys
cp /tmp/fixture /lab/identity
ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/lab_key
echo "[127.0.0.1]:22266 $(cat /etc/ssh/lab_key.pub)" >/lab/known_hosts
echo feldjaeger-fixture >/etc/hostname
echo 127.0.0.1 localhost feldjaeger-fixture >/etc/hosts
echo 'feldjaeger-systemd-fixture-v2' >/opt/fj/marker
for v in 26.12.22 26.12.31; do unzip -p /lab/$v.zip xray >/opt/fj/$v; chmod 755 /opt/fj/$v; done
cp /opt/fj/26.12.22 /usr/local/bin/xray
printf '%s' '{"outbounds":[{"protocol":"freedom","tag":"direct","settings":{"finalRules":[{"action":"allow"}],"future":null}}]}' >/opt/fj/config.json
cp /opt/fj/config.json /opt/fj/conf.d/10.json
echo '{"log":{"loglevel":"warning"}}' >/opt/fj/conf.d/20.json
cat >/etc/systemd/system/fj.target <<'EOF'
[Unit]
Description=Feldjaeger isolated lab
DefaultDependencies=no
Wants=fj-ssh.service
EOF
cat >/etc/systemd/system/fj-ssh.service <<'EOF'
[Unit]
Description=SSH fixture
DefaultDependencies=no
[Service]
ExecStartPre=/bin/mkdir -p /run/sshd
ExecStart=/usr/sbin/sshd -D -e -o HostKey=/etc/ssh/lab_key -o PasswordAuthentication=no -o PermitRootLogin=prohibit-password -o UsePAM=yes
StandardError=tty
EOF
for mode in single multi;do
 args='-c /opt/fj/config.json'
 if [ "$mode" = multi ];then args='-confdir /opt/fj/conf.d';fi
 cat >/etc/systemd/system/fj-$mode.service <<EOF
[Unit]
Description=Xray fixture $mode
DefaultDependencies=no
[Service]
ExecStart=/usr/local/bin/xray run $args
EOF
done
cat >/init <<'EOF'
#!/bin/sh
chmod 0755 /
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /run
mkdir -p /dev/pts /sys/fs/cgroup
mount -t devpts devpts /dev/pts
mount -t cgroup2 none /sys/fs/cgroup
modprobe virtio_pci
modprobe virtio_net
modprobe virtio_rng
ip link set lo up
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
ip route add default via 10.0.2.2
exec /lib/systemd/systemd --unit=fj.target
EOF
chmod +x /init
K=$(ls /lib/modules |head -1)
{ echo usr; echo usr/local;echo usr/local/bin;echo usr/share;echo var;echo var/log;echo var/lib;echo var/lib/systemd;echo init; echo proc; echo sys; echo dev; echo run;echo tmp;find bin lib lib64 sbin root etc opt var/empty var/log usr/bin usr/sbin usr/lib usr/lib64 usr/local/bin/xray usr/share/pam -xdev \( -name qemu -o -name python3.13 -o -name x86_64-linux-gnu-without \) -prune -o -print; } 2>/dev/null | cpio -o -H newc >/tmp/lab.img
exec qemu-system-x86_64 -no-reboot -nodefaults -display none -serial stdio -m 2200 -cpu max -smp 2 -kernel /boot/vmlinuz-$K -initrd /tmp/lab.img -append 'console=ttyS0 panic=2 quiet net.ifnames=0 systemd.log_target=console systemd.show_status=yes' -device virtio-rng-pci -device virtio-net-pci,netdev=n -netdev user,id=n,restrict=on,hostfwd=tcp:0.0.0.0:22266-:22
