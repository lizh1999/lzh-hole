# AGENTS.md

## 项目目标

lzh-hole 是面向多台 Apple Silicon macOS 的 Rust 全互联 mesh 组网项目，仅允许 UDP 直连。
每两台机器之间一条独立关系（独立 PSK / session / replay / sequence / 协调 topic），共享的只有
身份密钥、虚拟 IPv4、物理 socket 池和 utun；一个节点最多 8 个 peer。
目标是固定虚拟 IPv4 下透明承载 TCP、UDP、ICMP；不是代理、出口节点，也不做转发或中继：
A 与 B 之间不通时不会借道 C。
已知问题见 `doc/status.md`，架构见 `doc/architecture.md`。
优先跑通实际功能，只修必要阻塞；不要把无止境重构或审查当作推进功能的替代品。

## 目录结构

- `Cargo.toml` / `Cargo.lock` / `rust-toolchain.toml`：Rust workspace、锁定依赖与固定工具链 1.99.1；edition 2024。`.gitignore` 排除 `target/`。
- `crates/lzh-hole-types/`：最小身份、Endpoint、公开配对结果与必要秘密类型。
- `crates/lzh-hole-store/`：身份初始化、配对、私密持久化、durable seq、peer 高水位与单 writer 锁。
- `crates/lzh-hole-protocol/`：sans-I/O wire/session/handshake/crypto/replay/health/path/PeerEngine；
  `mesh.rs` 的 `PeerSet` 持有多个独立引擎，按 relationship 分流入向帧、按目的 VIP 选出向引擎。
- `crates/lzh-hole-discovery/`：ntfy transport/message/exchange/pacing、签名记录与 STUN 事务；
  `peer_public.rs` 是每关系状态，`public.rs` 只剩节点级 STUN，`lan.rs` 按 pinned key 多路归属。
- `crates/lzh-hole-net/`：macOS 接口、绑定 UDP socket、utun 与精确 routes；`overlay.rs` 持有
  一条 utun 加每个 peer 一条 /32；不依赖上层协议。
- `crates/lzh-hole-control/`：私有 Unix socket doctor、DTO、权限、有界帧与 channel。
- `crates/lzh-hole-service/`：配置、daemon/runtime/lifecycle 与组件编排；`daemon/peer.rs` 是
  每关系运行时，`daemon/punch.rs` 全 mesh 同时只跑一个打洞尝试并按关系独立退避。
- `crates/lzh-hole/`：极薄 CLI，仅 `init`/`pair`/`daemon`/`doctor`。
- `tests/fixtures/wire-v1.json`：wire v1 字节级测试向量（仅合成输入与期望输出），改动即改变线上格式。
- `doc/`：`architecture.md` 架构说明，`protocol.md` wire v1 线上格式，`status.md` 只记录当前已知问题。
- `.agents/skills/lzh-hole-ops/`：部署、配对、服务管理、排障与验收的运维 skill 及 launchd/config 模板。

## 本地构建与验证

所有命令从项目根目录执行，编译只在本机进行：

~~~sh
cargo build --release --locked --offline
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo run --locked --offline --bin lzh-hole -- --help
cargo run --locked --offline --bin lzh-hole -- daemon --help
cargo run --locked --offline --bin lzh-hole -- doctor --help
cargo run --locked --offline --bin lzh-hole -- pair --help
~~~

离线缓存缺依赖时先说明，不擅自升级 Cargo.lock 或悄悄改变依赖版本。
新增行为补针对性回归测试；使用 rustfmt 和已有 Rust 命名、错误处理风格。
lint 统一在 `[workspace.lints]`：`unsafe` 只允许出现在 net/store/control/service，每处须有 `// SAFETY:` 注释。
不得用 `| tail` 等管道掩盖构建或测试退出码；报告实际命令、退出码与测试结果。
默认测试不得发布公网记录、访问 home 或执行特权操作；网络实验必须显式启用。

## 协作与改动边界

保持一个 writer；修改前读取当前文件，局部修改优先精确编辑；禁止基于片段读取覆盖完整文件或绕过权限检查。
代码托管于私有仓库 `lizh1999/lzh-hole`（分支 `main`）。只提交源码、文档与模板，不提交构建产物、二进制、运行记录或任何秘密；提交前运行完整本地验证。
不保留历史文档：版本历史只存在于 Git 提交中，不写变更日志、版本哈希表、实验报告或运行记录；`doc/status.md` 只写当前仍存在的问题，问题解决即删除条目。
部署、配对、服务管理、排障与验收按 `lzh-hole-ops` skill 执行。
常规升级默认经独立管理通道（home 用 `home-local`）。仅当用户逐次明确同意 SSH 中断、可能需要现场恢复及版本回退限制时，
允许以下滚动升级例外，替代运维流程中要求局域网和 bootout 的步骤，不适用于卸载或首次安装：
- 经现有隧道逐台升级 home、kuma，最后本机。先核实已有 launchd 服务的程序路径与 KeepAlive=true，
  独立比对本机构建与目标端 SHA256；在目标目录暂存 root:wheel 0755 新程序，复验后原子替换。
- 不 bootout；仅向已核实的服务发送 SIGTERM，由 launchd 自动拉起，不依赖 SSH 会话完成重启。
  有界等待新 PID、安装哈希与逐对直连恢复，超时停止后续升级。保留原配置、配对与预算，不得用旧快照覆盖新计数。
本地工作区为 `/Users/minimax/Workspace/lzh-hole`，home 仍使用 `~/Workspace/hole`，不改远端目录名。
只向 home 部署本地生成的二进制，不上传源码、测试或构建脚本，不在 home 执行 cargo。
首次配对文件通过管理 SSH 交换已获明确授权；这不授权无关文件传输或把秘密放入诊断包。
SSH 仅可用于部署、配对、启动和事后取证；运行时发现、候选交换和恢复不得依赖它。

## 网络与安全契约

- 数据面是明文 IPv4-over-UDP + HMAC-SHA256，不加隧道加密；不得引入 WireGuard、HPKE 或业务中继。
- 公共信令（ntfy）只能承载有界签名协调记录，不能承载业务 IP 包、PSK 或私钥。
- 使用成熟密码库；验证身份、关系、MAC、方向、session、sequence、epoch 与实际 endpoint，拒绝重放。
- 私密目录 0700、文件 0600；秘密不得进入 argv、环境变量、日志、工具输出或交付附件。
- 联系记录 sequence 必须构造/发布前 durable 预留；同一 key 单 writer，重启不得倒退或复用。
- 一个 host 只有一个 ntfy actor，订阅全部关系的 topic，共用同一个 30 秒 host 间隔和同一个 24 小时
  操作预算；关系数量不得提高操作速率，不得换 key/IP/topic 绕限流。
- `ntfy-pacing.json` 默认不得删除；仅在用户逐次明确授权时允许删除，且删除前必须先在 state 目录内
  留一份 0600 备份。删除只在 daemon 停止时生效：运行中删文件不改变内存里的预算，下一次落盘会把它
  重建。删除 state 目录本身仍然禁止（身份、PSK、durable seq 不可恢复）。
- topic 只能由 relationship_id 推导（`lzh-hole-v1-<32 位小写 hex>`），配置里不得出现 topic 字段。
- 每条关系一份 PSK、session、replay window、durable sequence 和 peer 高水位；PSK 不得跨关系复用，
  peer key 与 peer VIP 各只能被一条关系占用，self VIP 在所有关系中必须一致。
- STUN 与数据必须复用保留的物理接口 socket；保留多个真实出口候选，拒绝 Fake-IP，禁止手填本次公网端口冒充发现。
- 发现记录只能来自本关系绑定 peer key 签名且属于本关系的记录；未知关系一律拒绝并计 drop。
- 容量按关系隔离（LAN 观察、候选投影、打洞退避），一个话多的 peer 不能饿死其他 peer。
- 不改默认路由、DNS、PF 或现有 VPN，不开放家庭 LAN；仅使用专用 utun 与每个 peer 一条 /32 host route。
- 创建 TUN、特权 helper、系统服务安装、真实休眠/换网/重启必须另行明确确认，不从普通“继续”推定授权。
- UDP 直连失败必须如实离线，不增加 SSH/TCP/TURN/DERP 等业务兜底；队列、重试和取消清理都必须有界。

## 实测与交付

区分单进程模拟、双进程 mock、真实多机公网测试；自有记录读回不等于对端传播时间。
mesh 验收必须逐对报告：每一对都要各自给出 direct_reachable 与 currently_healthy，
不能用「节点级聚合健康」代替，也不能用其中一对通推断其余对通。
P0 门槛包括每端至少 5 次记录更新、传播 p95 ≤120 秒及 3 次独立冷启动均 ≤180 秒；未测项目不得填通过。
分别报告 direct_reachable、currently_healthy、functional_pass 与 P0 资格，不能以握手成功代替透明组网验收。
实验结果只在对话中报告，工作区不落盘运行记录；临时文件放会话临时目录，结束时删除。
部署核对双端二进制 SHA256；不得把服务进程重启冒充为系统重启验收。
