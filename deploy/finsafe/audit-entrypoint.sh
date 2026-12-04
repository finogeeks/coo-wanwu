#!/bin/sh
# Audit-page daemon only. Sandbox execution stays in wga-sandbox.
# security-events.sqlite is created beside the state DB on /var/lib/finsafe.
set -eu

token="${FINSAFE_AUDIT_BEARER_TOKEN:?Set FINSAFE_AUDIT_BEARER_TOKEN}"
case "$token" in
  *[!A-Za-z0-9._:-]*)
    echo "FINSAFE_AUDIT_BEARER_TOKEN contains a character the audit API will reject" >&2
    exit 1
    ;;
esac
if [ "${#token}" -lt 8 ]; then
  echo "FINSAFE_AUDIT_BEARER_TOKEN must be at least 8 characters" >&2
  exit 1
fi

mkdir -p /var/lib/finsafe/state /var/lib/finsafe/sessions /var/lib/finsafe/logs
cat > /tmp/finsafe-audit-daemon.yaml <<EOF
schema_version: 1
server:
  bind: "0.0.0.0:8080"
auth:
  bearer_token: "wanwu-audit-execution-unused"
  user_id: "wanwu"
  tenant_id: "wanwu"
storage:
  runtime_root: "/var/lib/finsafe"
  store_path: "/var/lib/finsafe/state/finsafe-server.db"
executor:
  mock_cells: true
sessions:
  container_workspace_template: ""
resident:
  max_brokers: 0
  idle_ttl_secs: 600
  idle_sweeper_interval_secs: 30
audit:
  ui_dir: /opt/finsafe/audit
  principals:
    - bearer_token: "${token}"
      user_id: "wanwu"
      tenant_id: "wanwu"
EOF

exec /usr/local/bin/finsafe-server-http --config /tmp/finsafe-audit-daemon.yaml
