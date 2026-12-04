#!/bin/sh
# Fail-closed container egress: only uid finsafe-proxy may originate outbound
# traffic. Brokers and tool shells must use HTTP_PROXY=http://egress.finsafe.internal:60090
# (hosts alias to 127.0.0.1). OpenCode's Bun/ai-sdk ignores HTTP_PROXY, so root
# TCP 80/443 from the self-confine cgroup is redirected through the SNI
# forwarder into the same proxy. OpenCode seccomp kills capset, so tool shells
# cannot drop to finsafe-tool; noproxy still cannot skip audit. Direct
# non-80/443 stays cgroup REJECT. Run as root from the sandbox entrypoint.
set -eu

proxy_user=finsafe-proxy
proxy_uid=61900
tool_user=finsafe-tool
tool_uid=61902
runtime_dir=/run/finsafe-egress
host_key=/var/lib/finsafe-egress-secret/egress-ca.key
runtime_key=$runtime_dir/egress-ca.key
audit_dir=/var/lib/finsafe-proxy-audit
sni_forward=/opt/finsafe/egress/sni-forward.py
confine_root=finsafe.slice/finsafe-wanwu.slice/finsafe-wanwu-delegate.service/finsafe.slice

[ "$(id -u)" = 0 ] || { echo 'enforce-egress: must run as root' >&2; exit 1; }

if ! command -v iptables >/dev/null 2>&1; then
  echo 'enforce-egress: installing iptables' >&2
  apt-get update
  apt-get install -y --no-install-recommends iptables
fi
command -v iptables >/dev/null 2>&1 || { echo 'enforce-egress: iptables missing' >&2; exit 1; }

command -v python3 >/dev/null 2>&1 || { echo 'enforce-egress: python3 missing' >&2; exit 1; }

if ! getent passwd "$proxy_user" >/dev/null; then
  useradd --system --no-create-home --uid "$proxy_uid" --shell /usr/sbin/nologin "$proxy_user"
fi
proxy_uid=$(id -u "$proxy_user")

if ! getent passwd "$tool_user" >/dev/null; then
  useradd --system --uid "$tool_uid" --home-dir /home/root --shell /bin/bash "$tool_user"
fi
tool_uid=$(id -u "$tool_user")

if ! grep -q '[[:space:]]egress\.finsafe\.internal' /etc/hosts; then
  echo '127.0.0.1 egress.finsafe.internal' >> /etc/hosts
fi
if ! grep -q '^precedence ::ffff:0:0/96' /etc/gai.conf 2>/dev/null; then
  echo 'precedence ::ffff:0:0/96  100' >> /etc/gai.conf
fi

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

if [ -d /home/root/workspace ]; then
  chgrp -R "$tool_user" /home/root/workspace 2>/dev/null || true
  chmod -R g+rwX /home/root/workspace 2>/dev/null || true
fi

apply_filter() {
  cmd=$1
  jump=$2
  chain=FINSAFE_EGRESS
  "$cmd" -t filter -N "$chain" 2>/dev/null || "$cmd" -t filter -F "$chain"
  while "$cmd" -t filter -C OUTPUT -j "$chain" 2>/dev/null; do
    "$cmd" -t filter -D OUTPUT -j "$chain"
  done
  "$cmd" -t filter -I OUTPUT 1 -j "$chain"
  "$cmd" -t filter -A "$chain" -o lo -j ACCEPT
  # REDIRECT in nat OUTPUT keeps the original out-iface; dest is rewritten to
  # loopback and would miss -o lo, then hit cgroup REJECT.
  if [ "$cmd" = iptables ]; then
    "$cmd" -t filter -A "$chain" -d 127.0.0.0/8 -j ACCEPT
    # OpenCode LLM is http://bff-service:6668, not :443. Keep compose IPs open.
    "$cmd" -t filter -A "$chain" -d 172.16.0.0/12 -j ACCEPT
  else
    "$cmd" -t filter -A "$chain" -d ::1/128 -j ACCEPT || true
  fi
  "$cmd" -t filter -A "$chain" -m owner --uid-owner "$proxy_uid" -j ACCEPT
  "$cmd" -t filter -A "$chain" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  # Only FinSAFE self-confine process trees must go through the proxy. AIO,
  # nginx, and MCP keep the container's default outbound path.
  # IPv4 REJECT; IPv6 DROP so Happy Eyeballs can fall back to redirected IPv4.
  if [ "$jump" = DROP ]; then
    "$cmd" -t filter -A "$chain" -m cgroup --path "$confine_root" -j DROP
  else
    "$cmd" -t filter -A "$chain" -m cgroup --path "$confine_root" -j REJECT --reject-with "$jump"
  fi
}

apply_filter iptables icmp-port-unreachable
if command -v ip6tables >/dev/null 2>&1; then
  apply_filter ip6tables DROP || true
fi

apply_redirect() {
  cmd=$1
  chain=FINSAFE_REDIR
  "$cmd" -t nat -N "$chain" 2>/dev/null || "$cmd" -t nat -F "$chain"
  while "$cmd" -t nat -C OUTPUT -j "$chain" 2>/dev/null; do
    "$cmd" -t nat -D OUTPUT -j "$chain"
  done
  "$cmd" -t nat -I OUTPUT 1 -j "$chain"
  "$cmd" -t nat -A "$chain" -m owner --uid-owner "$proxy_uid" -j RETURN
  "$cmd" -t nat -A "$chain" -m owner --uid-owner "$tool_uid" -j RETURN
  "$cmd" -t nat -A "$chain" -o lo -j RETURN
  "$cmd" -t nat -A "$chain" -p tcp --dport 60090 -j RETURN
  "$cmd" -t nat -A "$chain" -p tcp --dport 18765 -j RETURN
  "$cmd" -t nat -A "$chain" -m cgroup --path "$confine_root" -p tcp --dport 443 -j REDIRECT --to-ports 18765
  "$cmd" -t nat -A "$chain" -m cgroup --path "$confine_root" -p tcp --dport 80 -j REDIRECT --to-ports 18765
}

apply_redirect iptables
if command -v ip6tables >/dev/null 2>&1; then
  apply_redirect ip6tables 2>/dev/null || true
fi

if [ -w /proc/sys/net/ipv6/conf/all/disable_ipv6 ]; then
  echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6
  echo 1 > /proc/sys/net/ipv6/conf/default/disable_ipv6 || true
fi

if [ -f "$sni_forward" ]; then
  fuser -k 18765/tcp >/dev/null 2>&1 || true
  python3 "$sni_forward" >>/var/log/gem/sni-forward.log 2>&1 &
fi
