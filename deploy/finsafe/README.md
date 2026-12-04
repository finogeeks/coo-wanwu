# FinSafe Agent 沙箱部署

通过派生镜像和 Supervisor 配置包裹两个执行端，不修改万悟或 Eino 的业务源码：

```text
Supervisor → FinSafe self-confine → OpenCode :4096 → 工具子进程（SHELL 走出口代理）
Supervisor → FinSafe self-confine → eino-agent :4097
Supervisor → finsafe proxy-serve :60090（出口检查与审计）
```

保留原镜像入口 `/opt/gem/run.sh`、端口、HTTP 协议和技能挂载。
两个执行端分别使用策略和 cgroup；禁止无保护 fallback，Eino 原有命令及 Skill
变量保护继续开启。策略允许任务工作区、缓存和临时目录写入，程序和技能路径只读。

## 运行要求与启用

需要原生 Linux x86_64、rootful Docker、cgroup v2、Landlock、seccomp，以及
可委派的 cpu/memory/pids 控制器。本配置固定官方 FinSafe 0.11.19 Linux x64
完整发行包并校验 SHA-256；没有提供 ARM64 或 rootless 部署方案。
v0.11.88 还没有公开全平台发行。在那之前不要用这个 Dockerfile 覆盖 236 上
正在使用的沙箱基础镜像。236 把未发布的 Linux `finsafe` 二进制和 supervisor
配置放在宿主机 `/opt/wanwu/wanwu-deploy/finsafe-runtime/`，由该主机自己的
`docker-compose.finsafe.yaml` 只读挂载。不要把本仓库的 compose 整文件覆盖到
那台主机：仓库使用命名卷 `wanwu_finsafe_proxy_audit`，236 把同一路径绑到
宿主机 `/var/lib/finsafe-proxy-audit`，供 bff 读取。

出口检查 CA 由 `deploy/finsafe/egress/prepare-ca.sh <public-dir> <secret-dir>`
生成。公钥目录挂到 `/opt/finsafe/egress-ca`（`FINSAFE_EGRESS_CA_DIR`），私钥
目录挂到 `/var/lib/finsafe-egress-secret`（`FINSAFE_EGRESS_SECRET_DIR`）。私钥
不要提交。

使用 [8GB 主平台部署说明](../low-memory/README.md) 准备共同父 cgroup、构建镜像
并启动服务。该配置同时约束 AIO 和 FinSafe 进程树的合计内存；仅设置 Docker
`mem_limit` 会漏算被 FinSafe 移到其他 scope 的进程。

- `Dockerfile`：安装 FinSafe，覆盖两个 Supervisor 启动项，保留原入口。
- `opencode.conf` / `eino-agent.conf`：通过 `self-confine` 启动对应运行时。
- `opencode.yaml` / `eino-agent.yaml`：独立文件系统和资源策略；二者都是
  `network: host`，这样 4096/4097 仍在容器网络里。
- `egress-proxy.conf` / `egress/`：常驻 `proxy-serve` 和工具 SHELL 包装。
- `docker-compose.finsafe.yaml`：派生镜像、策略/CA/代理挂载及组合健康检查。

健康检查探测 4096、4097、AIO 8080 和出口代理 60090。启用后还应检查实际 server PID 的
`/proc/<pid>/status` 中 `NoNewPrivs=1`、`Seccomp=2`，其 cgroup 位于
`finsafe.slice/wrapper-self-confine-*`，并在界面运行实际模型任务。
Supervisor 日志位于 `/var/log/gem/opencode.log`、`eino-agent.log`、
`finsafe-egress-proxy.log`。缺少控制器或策略初始化失败时修复部署条件，
不要启用 fallback 或 audit 启动模式。

## 模型与保护范围

模型仍由万悟按任务下发；DeepSeek 使用官方地址 `https://api.deepseek.com/v1`
及实际导入的模型名，key 保存在平台配置中，不写入镜像或 Git。
OpenCode 的 HOME/XDG 固定到 `/home/root`；原 `/root` 登录状态不会自动迁移。

本次保护 OpenCode、Eino 及各自直接派生的进程树。`agent-service`、BFF、独立
AIO shell/file API、远程 MCP 不在包装范围内；跨 HTTP 调用不会继承进程约束。
Eino 和工具 SHELL 经 `HTTP_PROXY=http://egress.finsafe.internal:60090`
走 FinSAFE 出口代理。OpenCode 进程**不要**设 `HTTP_PROXY`：Bun 会忽略
`NO_PROXY` 把 loopback 也打到代理（`ip_literal_denied`）。OpenCode 的
80/443 由 iptables REDIRECT → SNI CONNECT 转发 → 同一代理。工具 SHELL 注入 `HTTP_PROXY`，但**不** `setpriv` 降权：OpenCode 的 seccomp
会杀 `capset`，连 `echo` 都会变成 `ChildProcess.kill`。工具保持 OpenCode uid，
80/443 仍被 REDIRECT 进代理，`--noproxy` 不能无审计出网。非 80/443 直连仍
cgroup REJECT。`finsafe-tool`（61902）仍由入口脚本创建，给能降权的路径用。
容器入口拒绝 self-confine cgroup 的直连公网，只放行 `finsafe-proxy` 用户；
Docker 内网 `172.16.0.0/12`（`http://bff-service:6668` 模型回调）保持直连。
AIO / nginx / MCP 仍走容器默认出站。这不是 Docker host networking，也不是进程私有 netns；
4096/4097 仍可从其他容器访问。沙箱需要 `NET_ADMIN` 来写这些规则，不加
`privileged`。共享工作区、`/proc` 和服务额度不提供会话间强隔离。

任务 `.env` 保持可用，因此关闭默认敏感文件名过滤；策略中的 `deny_read_paths`
不代表已验收所有敏感读取拒绝语义。不要在共享沙箱中存放其他用户的秘密。
单运行时策略上限 4G、512 个进程、2 CPU，是整个服务的上限；8GB 配置再由共同
父组将两个运行时及 AIO 合计限制为 1536MiB，不是逐任务配额。

本地完整 x64 内核环境中，真实 DeepSeek、Skill/Python、越界写入拒绝及实际进程
约束检查已通过。原 Ubuntu 22.04 镜像仍有 `GLIBC_2.39` 弱版本警告；这些结果
不替代目标 Linux 主机验收。systemd 路径也需在目标服务器复验。

## 安全与审计页

`finsafe-audit` 只提供审计页面和查询接口，不负责约束 OpenCode 或 Eino。
记录库是命名卷 `wanwu_finsafe_audit` 上的
`/var/lib/finsafe/state/security-events.sqlite`，和执行库
`finsafe-server.db` 放在同一目录。删除该卷才会丢掉历史；重启容器不会。

页面凭证由 `FINSAFE_AUDIT_BEARER_TOKEN` 注入守护进程和 bff，默认
`wanwu-audit-preview`。这是所有能打开统计看板的人共用的一把预览凭证，
暴露到共享网络前要换成私有值。bff 需要包含本次反代和投递代码的二进制。

代理 JSONL 写到卷 `wanwu_finsafe_proxy_audit`。bff 把新行 POST 到
`/v1/audit/events`，投递失败不会挡住模型请求。主机名请求记为允许，被代理拒绝的
请求记为拦截。不要打开 wrapper 的 audit 启动模式。

内核拒绝由独立的 `finsafe-denial-reader` 读取。镜像只含这一个静态二进制。
安装前执行 `docker volume create wanwu_finsafe_kernel_audit`。读取器使用
`network_mode: host`、`pid: host`、`AUDIT_READ`，扫描间隔 50 毫秒，扫描根是
`/sys/fs/cgroup/finsafe.slice/finsafe-wanwu.slice`。叶子归属不要求父目录是
`finsafe.slice`。self-confine 的 seccomp 保持 enforce。

宿主机前提：cgroup v2；Landlock ABI 不低于 7；auditd 已启用，
`/etc/audit/rules.d/90-finsafe.rules` 只有 `-b 8192` 和 `--backlog_wait_time 0`；
`net.core.rmem_max` 不低于 8388608；`actions_logged` 包含 `kill_process`。
委派单元在 `/run/systemd/system`，每次开机由 `wanwu-cloud.service` 运行
`start.sh` 重建。该单元必须通过 `systemd-analyze verify`。本检出没有
`enable-autostart.sh`；2026-12-04 已在 236 的
`/opt/wanwu/wanwu-deploy/enable-autostart.sh` 去掉 WorkingDirectory、ExecStart、
ExecStop 的引号。上传包 `e7c3c135` 不含这份脚本。

bff 把 `kernel-denials*.jsonl` 逐行 POST 到 `/v1/audit/denials`。允许的 label
默认是 `opencode,eino-agent`。不在列表中的行跳过，日志只有 `label=<environment_id>`。
偏移写在 `FINSAFE_AUDIT_OFFSET_DIR`。代理卷和内核卷对 bff 只读。nginx 和 bff
反代仍然只允许 GET 和 HEAD。

`healthy` 会在下一个干净间隔恢复。累计的 `netlink_overflow`、`write_errors` 和
`rotations` 表示曾经丢过记录。`rcvbuf_low` 为 true 表示 `rmem_max` 不满足前提。
未归属只计数。存活时间短于 50 毫秒的 seccomp 进程可能记为未归属；2026-12-04
在 236 上这 100 条短命 seccomp 拒绝的未归属比例是 100%。bubblewrap 挂载造成的
不可见不会变成审计行。内核 JSONL 按 64 MiB 轮转并保留 4 个文件。代理 JSONL
不在写入端轮转：每周检查 `wanwu_finsafe_proxy_audit`，单个文件超过 256 MiB 时
由运维移出投递目录。

回滚：停掉 `finsafe-denial-reader`，去掉 compose 里的该服务和 bff 的内核环境变量，
沙箱镜像换回上一版。已入库的行留在审计库里。
