#!/bin/sh
# Create the lab SSH key once and publish the public half to the shared volume,
# where the targets' sshd reads it.
set -e
if [ ! -f /keys/id_ed25519 ]; then
  ssh-keygen -q -t ed25519 -N '' -C pqc-lab -f /keys/id_ed25519
fi
cp /keys/id_ed25519.pub /keys/authorized_keys
chmod 0644 /keys/authorized_keys
exec "$@"
