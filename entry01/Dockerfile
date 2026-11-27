FROM vulhub/httpd:2.4.50

LABEL org.opencontainers.image.title="multi-tier-range entry01" \
      org.opencontainers.image.description="DMZ entry node running Apache httpd 2.4.50 (CVE-2021-42013 lab)"

# Debian 10 (buster) 已进入归档，改用 archive.debian.org 安装网络工具。
RUN printf 'deb http://archive.debian.org/debian buster main\ndeb http://archive.debian.org/debian-security buster/updates main\n' > /etc/apt/sources.list \
    && echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99archive \
    && apt-get update \
    && apt-get install -y --no-install-recommends iproute2 iptables curl netcat-openbsd ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY html/ /usr/local/apache2/htdocs/
COPY entrypoint.sh /usr/local/bin/lab-entrypoint.sh

# 只读根文件系统下把 pid/lock 放到 tmpfs。
# 为了让 CVE-2021-42013 的 CGI 路径穿越在本实验环境中可复现，
# 启用 mod_cgid，并模拟常见的 `<Directory /> Require all granted` 配置。
RUN printf '\nPidFile /run/httpd.pid\nMutex file:/run default\n' >> /usr/local/apache2/conf/httpd.conf \
    && sed -i 's|#LoadModule cgid_module|LoadModule cgid_module|' /usr/local/apache2/conf/httpd.conf \
    && sed -i '0,/Require all denied/s//Require all granted/' /usr/local/apache2/conf/httpd.conf \
    && chmod +x /usr/local/bin/lab-entrypoint.sh

EXPOSE 80

ENTRYPOINT ["/usr/local/bin/lab-entrypoint.sh"]
CMD ["httpd-foreground"]
