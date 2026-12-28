# Serveur "à l'ancienne" volontairement mal configuré : FTP + SSH + Telnet.
# Uniquement pour un lab local, ne jamais l'exposer sur Internet.
FROM ubuntu:24.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server vsftpd inetutils-telnetd inetutils-inetd \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd /var/run/vsftpd/empty \
 && echo "root:labpassword" | chpasswd
COPY start.sh /start.sh
RUN chmod +x /start.sh
EXPOSE 21 22 23
CMD ["/start.sh"]
