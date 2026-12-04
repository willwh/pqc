# SPDX-License-Identifier: Apache-2.0
# Lab target: Debian/Ubuntu + systemd + sshd + Apache or nginx serving a
# self-signed HTTPS site. Ansible connects as "ansible" (passwordless sudo) with
# the key the control container puts in the shared /keys volume.
ARG BASE=docker.io/library/ubuntu:26.04
FROM ${BASE}
ARG SERVER=apache2
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd systemd-sysv python3 openssl ssl-cert ca-certificates sudo openssh-server ${SERVER} \
 && rm -rf /var/lib/apt/lists/*
RUN if [ "${SERVER}" = apache2 ]; then \
      a2enmod ssl && a2ensite default-ssl; \
    else \
      printf 'server {\n  listen 443 ssl default_server;\n  ssl_certificate /etc/ssl/certs/ssl-cert-snakeoil.pem;\n  ssl_certificate_key /etc/ssl/private/ssl-cert-snakeoil.key;\n  root /var/www/html;\n}\n' \
        > /etc/nginx/sites-enabled/default-ssl; \
    fi
COPY target-sshd.conf /etc/ssh/sshd_config.d/00-pqc-lab.conf
RUN useradd -m -s /bin/bash ansible \
 && echo 'ansible ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/ansible \
 && systemctl enable ssh ${SERVER}
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
