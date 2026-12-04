# SPDX-License-Identifier: Apache-2.0
# Lab control node: ansible-core + ssh client. The repo is mounted at /pqc.
FROM docker.io/library/python:3.13-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir 'ansible-core>=2.17'
COPY --chmod=0755 control-entrypoint.sh /usr/local/bin/control-entrypoint.sh
ENV ANSIBLE_HOST_KEY_CHECKING=False ANSIBLE_FORCE_COLOR=1
WORKDIR /pqc
ENTRYPOINT ["/usr/local/bin/control-entrypoint.sh"]
CMD ["sleep", "infinity"]
