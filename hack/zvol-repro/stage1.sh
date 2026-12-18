#!/bin/bash
# First boot: packages, an optional pinned kernel (the exact debs of a published build), then reboot.
set -eux
exec > >(tee -a /var/log/stage1.log /dev/ttyS0) 2>&1
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq fio zfsutils-linux
K=$(cat /etc/repro-kernel)
if [ "$K" != "default" ] && [ "$(uname -r)" != "$K-generic" ]; then
  V=$K.${K##*-}
  cd /root
  for f in linux/linux-image-unsigned-$K-generic linux/linux-modules-$K-generic linux-main-signed/linux-main-modules-zfs-$K-generic; do
    curl -fsSLO "https://archive.ubuntu.com/ubuntu/pool/main/l/${f%%/*}/${f##*/}_${V}_amd64.deb"
  done
  apt-get install -y -qq ./linux-modules-$K-generic_${V}_amd64.deb ./linux-image-unsigned-$K-generic_${V}_amd64.deb ./linux-main-modules-zfs-$K-generic_${V}_amd64.deb
  echo 'GRUB_DEFAULT=saved' > /etc/default/grub.d/99-repro.cfg
  update-grub
  grub-set-default "Advanced options for Ubuntu>Ubuntu, with Linux $K-generic"
fi
cat > /etc/systemd/system/repro.service <<UNIT
[Unit]
Description=zvol rehearsal
After=multi-user.target
[Service]
Type=simple
Environment=DURATION=$(cat /etc/repro-duration)
ExecStart=/root/guest.sh
UNIT
touch /root/stage1.done
echo "stage1 done, rebooting"
systemctl enable /etc/systemd/system/repro.service 2>/dev/null || ln -s /etc/systemd/system/repro.service /etc/systemd/system/multi-user.target.wants/repro.service
sync
reboot
