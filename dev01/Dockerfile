FROM minio/mc:latest AS mcbin

FROM alpine:3.20

RUN apk add --no-cache \
      bash bind-tools curl djvulibre git iproute2 iputils jq lftp mariadb-client \
      netcat-openbsd nmap openldap-clients openssh openssh-server python3 \
      py3-beautifulsoup4 py3-requests sshpass tcpdump vim wget \
    && adduser -D -s /bin/bash analyst \
    && echo 'analyst:Analyst123!' | chpasswd \
    && ssh-keygen -A \
    && mkdir -p /run/sshd /home/analyst/tools \
    && printf '%s\n' \
         'PasswordAuthentication yes' \
         'PermitRootLogin no' \
         'AllowUsers analyst' \
         'AllowTcpForwarding yes' \
         'UseDNS no' \
         'PrintMotd no' \
       >> /etc/ssh/sshd_config \
    && chown -R analyst:analyst /home/analyst

COPY --from=mcbin /usr/bin/mc /usr/local/bin/mc
COPY entrypoint.sh /usr/local/bin/lab-entrypoint.sh
RUN chmod +x /usr/local/bin/lab-entrypoint.sh /usr/local/bin/mc

EXPOSE 22

ENTRYPOINT ["/usr/local/bin/lab-entrypoint.sh"]
