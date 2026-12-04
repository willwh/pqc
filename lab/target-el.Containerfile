# SPDX-License-Identifier: Apache-2.0
# Lab target: Enterprise Linux (AlmaLinux / Rocky / RHEL UBI) + systemd + sshd +
# Apache (httpd + mod_ssl) or nginx serving a self-signed HTTPS site.
ARG BASE=docker.io/library/almalinux:10
FROM ${BASE}
ARG SERVER=httpd
RUN dnf -y install systemd python3 openssl sudo openssh-server ${SERVER} \
      $( [ "${SERVER}" = httpd ] && echo mod_ssl ) \
 && dnf clean all
# Same paths mod_ssl's ssl.conf expects; nginx uses them too.
RUN openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=pqc-lab \
      -keyout /etc/pki/tls/private/localhost.key -out /etc/pki/tls/certs/localhost.crt \
 && if [ "${SERVER}" = nginx ]; then \
      printf 'server {\n  listen 443 ssl default_server;\n  ssl_certificate /etc/pki/tls/certs/localhost.crt;\n  ssl_certificate_key /etc/pki/tls/private/localhost.key;\n  root /usr/share/nginx/html;\n}\n' \
        > /etc/nginx/conf.d/default-ssl.conf; \
    fi
COPY target-sshd.conf /etc/ssh/sshd_config.d/00-pqc-lab.conf
RUN useradd -m ansible \
 && echo 'ansible ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/ansible \
 && systemctl enable sshd ${SERVER}
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
