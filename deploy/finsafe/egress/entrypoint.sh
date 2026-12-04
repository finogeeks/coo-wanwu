#!/bin/sh
# Apply fail-closed egress, then the original AIO entrypoint.
set -eu
/opt/finsafe/egress/enforce-egress.sh
exec /opt/gem/run.sh "$@"
