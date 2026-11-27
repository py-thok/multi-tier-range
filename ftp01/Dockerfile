FROM debian:buster-slim

LABEL org.opencontainers.image.title="multi-tier-range ftp01" \
      org.opencontainers.image.description="ProFTPD 1.3.5a with mod_copy (CVE-2015-3306 lab)"

# Debian 10 已归档；archive.debian.org 在当前网络下更稳定。
RUN printf 'deb http://archive.debian.org/debian buster main\ndeb http://archive.debian.org/debian-security buster/updates main\n' > /etc/apt/sources.list \
    && echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99archive \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
         build-essential ca-certificates wget \
    && rm -rf /var/lib/apt/lists/*

# CVE-2015-3306 影响 1.3.5 系列；GitHub 仓库没有 v1.3.5 标签，使用 v1.3.5a。
RUN wget -q https://github.com/proftpd/proftpd/archive/refs/tags/v1.3.5a.tar.gz -O /tmp/proftpd.tar.gz \
    && tar -xzf /tmp/proftpd.tar.gz -C /tmp \
    && cd /tmp/proftpd-1.3.5a \
    && ./configure \
         --prefix=/usr/local/proftpd \
         --sysconfdir=/etc/proftpd \
         --localstatedir=/var \
         --disable-openssl \
         --with-modules=mod_copy \
    && make -j"$(nproc)" \
    && make install \
    && rm -rf /tmp/*

RUN (getent passwd ftp >/dev/null || useradd -r -d /var/ftp -s /usr/sbin/nologin ftp) \
    && (getent passwd ftpop >/dev/null || useradd -r -u 1001 -d /home/ftpop -s /bin/false ftpop) \
    && mkdir -p /var/ftp/pub /var/log/proftpd /home/ftpop \
    && chown -R ftp:ftp /var/ftp \
    && chmod 0775 /var/ftp \
    && chown 1001:1001 /home/ftpop \
    && printf 'FtpPass123!\nFtpPass123!\n' | /usr/local/proftpd/bin/ftpasswd \
         --passwd --stdin --file=/etc/proftpd/ftpd.passwd \
         --name=ftpop --uid=1001 --gid=1001 --home=/home/ftpop --shell=/bin/false \
    && ln -sf /usr/local/proftpd/sbin/proftpd /usr/local/sbin/proftpd

COPY proftpd.conf /etc/proftpd/proftpd.conf

EXPOSE 21

CMD ["/usr/local/proftpd/sbin/proftpd", "--nodaemon", "-c", "/etc/proftpd/proftpd.conf"]
