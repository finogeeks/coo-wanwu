#!/bin/sh
# Fail-closed container egress: only uid finsafe-proxy may originate outbound
# traffic. Brokers and tool shells must use HTTP_PROXY=127.0.0.1:60090.
# Run as root from the sandbox entrypoint, before supervisord.
set -eu

proxy_user=finsafe-proxy
proxy_uid=61900
runtime_dir=/run/finsafe-egress
host_key=/var/lib/finsafe-egress-secret/egress-ca.key
runtime_key=$runtime_dir/egress-ca.key
audit_dir=/var/lib/finsafe-proxy-audit

[ "$(id -u)" = 0 ] || { echo 'enforce-egress: must run as root' >&2; exit 1; }

if ! command -v iptables >/dev/null 2>&1; then
  echo 'enforce-egress: installing iptables' >&2
  apt-get update
  apt-get install -y --no-install-recommends iptables
fi
command -v iptables >/dev/null 2>&1 || { echo 'enforce-egress: iptables missing' >&2; exit 1; }

if ! getent passwd "$proxy_user" >/dev/null; then
  useradd --system --no-create-home --uid "$proxy_uid" --shell /usr/sbin/nologin "$proxy_user"
fi
proxy_uid=$(id -u "$proxy_user")

mkdir -p "$runtime_dir" "$audit_dir"
chown "$proxy_user:$proxy_user" "$runtime_dir" "$audit_dir"
chmod 750 "$runtime_dir"
chmod 770 "$audit_dir"
if [ -e "$audit_dir/opencode.jsonl" ]; then
  chown "$proxy_user:$proxy_user" "$audit_dir/opencode.jsonl"
  chmod 660 "$audit_dir/opencode.jsonl"
fi
if [ -f "$host_key" ]; then
  cp "$host_key" "$runtime_key"
  chown "$proxy_user:$proxy_user" "$runtime_key"
  chmod 600 "$runtime_key"
fi

apply_filter() {
  cmd=$1
  reject=$2
  chain=FINSAFE_EGRESS
  "$cmd" -t filter -N "$chain" 2>/dev/null || "$cmd" -t filter -F "$chain"
  while "$cmd" -t filter -C OUTPUT -j "$chain" 2>/dev/null; do
    "$cmd" -t filter -D OUTPUT -j "$chain"
  done
  "$cmd" -t filter -I OUTPUT 1 -j "$chain"
  "$cmd" -t filter -A "$chain" -o lo -j ACCEPT
  "$cmd" -t filter -A "$chain" -m owner --uid-owner "$proxy_uid" -j ACCEPT
  "$cmd" -t filter -A "$chain" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  # Only FinSAFE self-confine process trees must go through the proxy. AIO,
  # nginx, and MCP keep the container's default outbound path.
  confine_root=finsafe.slice/finsafe-wanwu.slice/finsafe-wanwu-delegate.service/finsafe.slice
  "$cmd" -t filter -A "$chain" -m cgroup --path "$confine_root" -j REJECT --reject-with "$reject"
}

apply_filter iptables icmp-port-unreachable
if command -v ip6tables >/dev/null 2>&1; then
  apply_filter ip6tables icmp6-port-unreachable || true
fi
