FROM alpine:3.19

RUN apk add --no-cache \
      bash bind-tools curl iproute2 iptables iptables-legacy netcat-openbsd openssh-server tcpdump \
    && adduser -D -s /bin/ash jumpop \
    && echo 'jumpop:JumpPass123!' | chpasswd \
    && ssh-keygen -A \
    && mkdir -p /run/sshd \
    && printf '%s\n' \
         'PasswordAuthentication yes' \
         'PermitRootLogin no' \
         'AllowUsers jumpop' \
         'AllowTcpForwarding yes' \
         'GatewayPorts no' \
         'UseDNS no' \
         'PrintMotd no' \
         'X11Forwarding no' \
         'ClientAliveInterval 60' \
       >> /etc/ssh/sshd_config

COPY entrypoint.sh /usr/local/bin/lab-entrypoint.sh
RUN chmod +x /usr/local/bin/lab-entrypoint.sh

EXPOSE 22

ENTRYPOINT ["/usr/local/bin/lab-entrypoint.sh"]
