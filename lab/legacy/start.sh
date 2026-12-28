#!/bin/sh
# FTP (21) et Telnet (23, lancé par inetd) en arrière-plan, SSH (22) au premier plan.
/usr/sbin/vsftpd &
grep -q '^telnet' /etc/inetd.conf 2>/dev/null || \
  echo "telnet stream tcp nowait root /usr/sbin/telnetd telnetd" >> /etc/inetd.conf
/usr/sbin/inetutils-inetd
exec /usr/sbin/sshd -D -e
