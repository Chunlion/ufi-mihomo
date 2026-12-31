# F50 实机测试与最小故障修复

日期：2026-10-18（Asia/Shanghai）。

## 环境与基线

- 真实中兴 F50，Android 13，ABI 为 arm64-v8a；UFI-TOOLS v4.1.5。
- Mihomo v1.19.32；插件 v9.0.0，Controller/Service 协议 8.0.0-compat.2.3。
- JS 基线为用户交付 ZIP 中的“猫猫TProxy-二轮最终版.js”。该文件比仓库原 JS 新，本轮以附件为修改基线。
- 通过现有 UFI Root 接口执行设备命令、插件按钮及实际网络请求。本机链接检查不计作设备下载。
- 测试前为 TProxy IPv4、DNS 劫持开启，已有两个设备绕过项及 Gist + age 设置；Gist 自动同步间隔为 6 小时。

## 本轮修改

1. 仅将下载源数组调整为 GitCode → Gitee → GitHub Raw。URL、失败切换、120 秒总时限、低速窗口、缓存及 ZIP 检查逻辑未改。
2. 修复组件 Service 的 IPv6 NAT 缺失分支：原脚本中的换行转义被写成了 /n，回车过滤被写成了 /r。只更正这一段 DNS helper，并将既有标记 KANO_IPV6_DNS_SPLIT 从 1 更新为 2。
3. JS 的现有 Service 补丁流程替换已安装的 v1 DNS helper，识别原来已接入的 f50_run_controller 调用；没有增加第二套兼容层、锁、重试或事务。
4. DNS 修复时的 tproxy-yq.zip 仅替换 Scripts/Clash.Service 内上述 DNS 段；其他组件保留。该阶段 ZIP 为 67,024,759 字节。

最终 JS 已通过后台现有保存接口写入设备；回读全文与本地一致，其他插件原文不变。重新加载页面后，实际载入的完整 JS 与交付文件一致。

## 下载源实测

插件在线入口两次有效更新均使用首个 GitCode 来源，下载 67,024,509 字节，通过 unzip -t。为补齐 HTTP 状态及备用源结果，另在 F50 上使用同一 curl、相同下载参数分别执行 GET；不以浏览器 HEAD 替代完整下载。

| 来源 | F50 实际结果 | 完整下载 / ZIP |
|---|---|---|
| GitCode：https://gitcode.com/Cuty/tp-yq/releases/download/v1/tproxy-yq.zip | HTTP 302 → 200，curl=0 | PASS：67,024,509 字节，unzip -t 无错误 |
| Gitee：https://gitee.com/womye/123/releases/download/v1/tproxy-yq.zip | HTTP 302 → 302 → 200，curl=0 | PASS：67,024,509 字节，unzip -t 无错误 |
| GitHub Raw：https://raw.githubusercontent.com/Chunlion/ufi-mihomo/main/tproxy-yq.zip | GET 为 HTTP 000、curl=28、0 字节，约 21 秒结束 | FAIL：下载超时，未形成可校验 ZIP |

- GitCode 未复现 401/403/404；F50 匿名 GET 可用，无需增加来源、代理或重试。
- GitHub Raw 的后续设备 HEAD 请求可达，返回 200，Content-Length 为 67,024,719。完整 GET 的首个诊断保留了退出码和下载量，但未捕获 curl stderr，因此不能进一步断言是连接阶段还是低速阶段超时，也不能认定 URL 持续失效。
- 首源实际成功，插件没有进入备用源。**NOT RUN：真实首源故障下的整条自动切换。** 已静态核对：每个来源单次尝试；失败后进入下一来源，全部失败才返回错误。
- 缓存静态核对 **PASS**：仅 allowCached=true 时检查现有非空 ZIP 并执行 unzip -t；在线安装入口明确传 false。新文件通过 ZIP 检查后才替换缓存；安装结束沿用原有缓存清理。未改缓存行为。

## 故障、修复与原用例复测

设备不具备 ip6tables nat 表。开启 TProxy IPv6 且保留 DNS 劫持时，首个相关错误为：

    sed: bad pattern '/g;/^[[:space:]]*$/d'@6 ([)
    iptables-restore: unable to initialize table 'nat/n:KANO_F50_DNS'
    F50_ERROR=ipv4_dns_apply_failed
    F50_START_OK=0

定位：组件 Scripts/Clash.Service 的 f50_ipv4_dns_rules()。仓库 ZIP 与设备实际 Service 均存在同样的错误转义；JS 的 buildF50Ipv6DnsCompatFunctions() 生成内容正确，但旧标记使其跳过了已安装的错误段。

最小修复：组件只更正 DNS 段；JS 通过原补丁入口迁移 v1 到 v2。没有关闭 DNS 劫持、删除断言或忽略失败。

复测 **PASS**：同一设备、同一 IPv6 + DNS 开启条件下，返回 F50_IPV4_DNS_VERIFIED=1、F50_START_OK=1；API 的 ipv6=true，IPv4/IPv6 TCP、UDP TProxy 规则均存在。WebUI HTTP 200，HTTP/SOCKS 代理均为 204。随后 TUN 双栈也通过，使用 Mips 和 KanoTun。

## 功能结果

| 测试项 | 结果 | 设备证据 |
|---|---|---|
| JS 语法、当前版本与源顺序 | PASS | node --check；实际载入 v9.0.0，顺序为 GitCode/Gitee/GitHub Raw |
| 已安装但停止状态的在线更新 | PASS | COMPONENTS_OK=1，installed_stopped，TRANSACTION_STATE=complete，KANO_INSTALL_OK=1 |
| 运行状态的在线更新 | PASS | OLD_RUNNING=1；更新后 installed_running、START_OK=1，事务 complete |
| 更新时保留配置、订阅与用户设置 | PASS | 停止状态更新前后核对的 8 份配置/设置内容一致；未清空用户数据 |
| Service、控制器与 Provider | PASS | Service 启动及收尾成功；API 可读，16 个 Provider 均有节点 |
| TProxy IPv4 | PASS | TCP/UDP 7895、策略规则 1776/1777 及表 17666/17667；API/WebUI/HTTP/SOCKS 检查通过 |
| TProxy IPv6 | PASS（修复后） | API ipv6=true；双栈 TProxy 规则及 IPv4 DNS 补偿通过 |
| TUN 双栈 | PASS | KanoTun 为 UP；API tun.enable=true、stack=Mips；双栈路由及代理请求通过 |
| off | PASS | 核心及显式代理继续工作；KanoTun、插件 mangle/nat 接管规则及对应策略规则均移除 |
| 停止、启动、重启核心 | PASS | 停止后无核心及接管规则；再次启动、重启后恢复，START_OK=1 |
| 恢复网络 | PASS | 返回 PROCESSES_STOPPED、F50_NETWORK_RELEASED=1、RECOVERY_VERIFIED |
| YAML 正常保存 | PASS | 原内容经现有保存入口成功写入；保存流程会整理格式，不宣称字节完全不变 |
| 无效 YAML 保存 | PASS | 输入不完整的 proxies 数组，返回 false；现有文件仍为 YAML map，Core -t 通过，核心继续运行 |
| 订阅更新 | PASS | 使用现有“更新订阅”；Gist 记录 last.ok=true、code=up_to_date |
| Gist + age 测试与实际同步 | PASS | 下载、解密、最终配置校验通过；实际同步返回“配置已更新” |
| DNS 1053 | PASS | 外部测试端 UDP 查询收到匹配事务 ID，rcode=0、3 个答案；重启后再次通过 |
| 设备绕过与策略路由 | PASS（规则/名单） | 两项名单跨模式保留；源 .248 的 ACCEPT 计数实际增长；policy verify 通过 |
| 原生 IPv6 HTTPS | PASS | 通过明确的 IPv6 DoH 地址访问，TLS 校验正常，HTTP 200、curl=0 |
| 真实重启与开机自启 | PASS | boot_id 改变；原生 Service boot 自动启动 Core PID 3781，启动、API、面板及收尾标记完整 |
| 重启后完整检查 | PASS | WebUI 200；HTTP/SOCKS 204；16 个 Provider 有节点；DNS 响应；无任务/安装锁残留 |
| 重启后 Gist 调度 | PASS | status：schedulerRunning=true、ageReady=true、identitySet=true、activationPending=false |
| 新组件 ZIP | PASS（完整性/语法） | 最终完整 ZIP 在 F50 上 unzip -t 无错误，包内 Service 通过 sh -n；DNS 段已在运行 Service 上实测 |

本地定向验证：node --test tests/tproxy/ipv6_dns.test.js，37 PASS、0 FAIL。现有 Service 补丁对原组件的迁移及第二次应用均成功，第二次未改变文件。未运行全量测试。

## 测试环境异常与边界

- 首轮浏览器请求拦截覆盖了长事务请求，出现 installation_busy、operation_busy 和停止状态。移除拦截，执行现有“恢复网络”后，按原始请求路径重测了停止及运行两种更新，均成功。该首轮结果不归为已确认的插件安装缺陷。其本轮失败暂存目录已在恢复并完成重启验证后清理；正常安装自身保留的组件回滚目录未另行删除。
- 后台厂商密码登录曾触发冷却；随后停止此类登录尝试，保留可用的 UFI 口令会话完成测试。登录冷却不计作组件下载错误；凭据未写入交付文件。
- **FAIL/未解决：** GitHub Raw 的完整设备 GET 超时；保留来源及原下载逻辑，GitCode/Gitee 可用。
- **NOT RUN：** 空白设备首次安装、破坏性安装失败注入、卸载、清空数据、设备重置。
- **NOT RUN：** 非绕过下游终端在每种模式下的完整互联网转发，以及第二个绕过设备的实际出口验证。模式 PASS 依据真实 F50 的进程、API、规则/路由、DNS 与代理请求，不扩展为所有下游设备均已验证。
- 最终 ZIP 做了设备完整性及 Service 语法检查；修复功能通过现有 JS 补丁迁移后的设备 Service 验证，没有另行重复一次最终 ZIP 整包安装。

## 最终状态与交付

- **经过真实 F50 验证**，并完成一次真实设备重启；上述 NOT RUN 项不计通过。
- 最终为 TProxy IPv4、DNS 劫持开启；原设备绕过名单保留。Gist 自动同步开启，间隔 6 小时，调度器运行。
- 仅交付完整 猫猫TProxy.js、完整 tproxy-yq.zip 和本 WORKLOG.md。

## 遗留 Gist 误报与订阅链接消失修复

本次独立复现确认是已有缺陷，不能归因于前轮测试环境异常。真实 F50 上先通过现有入口同步成功，再仅点击“重启核心”：策略指纹不变，配置指纹却改变；`x-f50-gist-sync` 被移除，HTTP Provider 字段及来源信息被改写，Gist 识别随之失效。后续同步将这次内部改写判为本地修改，订阅页也因此隐藏 Gist 概览。

原因位于 `buildF50OriginalConfigFunctions()` 生成的 `f50_restore_original_config()`：原配置完整恢复分支只处理 `subscription_original`，没有处理 Gist 使用的 `uploaded_config`。

最小修复：让带 Gist 标记的上传配置进入现有原配置恢复分支，并保留原 Provider 和来源信息。既有 helper 标记由 14 更新到 15，沿用原迁移流程。组件 ZIP 仅更新同一 Service helper；原生 Gist 程序、冲突判定及其他组件未改，没有新增锁、重试或校验机制。

| 验证项 | 结果 | 证据 |
|---|---|---|
| 原失败用例：同步后重启核心 | PASS（真实 F50） | 重启前后配置、策略指纹均相同；与已应用指纹一致，gistActive=true、activationPending=false |
| 重启后订阅设置 | PASS（真实 F50） | Gist 模式恢复，显示 1 个订阅，包含该 Provider 的链接 |
| 重启后正常“更新订阅” | PASS（真实 F50） | last.ok=true、code=up_to_date；无本地修改误报，配置和策略指纹保持不变 |
| 核心及 Provider | PASS（真实 F50） | API 200、WebUI 200、HTTP 代理 204；16 个 Provider 有节点 |
| 准备、启动、重启、开机启动配置保留 | PASS（本地定向回归） | 现有 Service 用例覆盖四条路径，断言 Gist 配置整体相同，含 HTTP Provider、手动 Provider 及来源信息；1 PASS、0 FAIL、34 SKIPPED |
| JS、组件 ZIP | PASS | node --check；包内 Service 通过 sh -n；完整 ZIP CRC 检查通过，仅 Scripts/Clash.Service 内容变化 |
| 本次修复后的真实设备重启 | NOT RUN | 本次实机复测为重启核心；开机路径由上述本地回归覆盖，不复用前轮设备重启结果冒充本次验证 |

最终 JS 已保存到 F50，回读及页面实际载入内容均与本地一致；其他插件原文保留。设备已通过现有同步入口恢复 Gist 配置，最终 Service helper 为 15。最终完整 ZIP 为 67,024,933 字节。本问题无剩余阻塞；前述下载超时及 NOT RUN 边界仍保留。

## v9.1.0-beta.1 优化清单实施

日期：2026-10-25（Asia/Shanghai），基于 020c5e9。四区代码审查（Shell 生成器 / 安装与私网 / Gist 与模板 / 面板前端）产出 90 项清单，本轮全部处置。

### 范围与处置

- 88 项落实；2 项经 ttyd 实机探测后不改：`sleep 0.1`（FANCY_SLEEP 可用）与 `iptables -w`（v1.8.8 legacy 支持）；1 项评估放弃：启动路径 secret/panel 两次 yq 探针合并会改变“secret 静默跳过、panel 硬失败”的既有语义，收益仅一次 yq 启动。
- 版本 9.0.0 → 9.1.0-beta.1；`F50_COMPAT_VERSION` 与 Service/控制器协议 8.0.0-compat.2.3 不变。净删约 340 行。

### 主要修改

- 真实缺陷：私网 textarea 空值注入示例网段；`allowDownload` 形参静默失效；`f50ReleaseLease` 成功后 `leasePromise` 残留导致同操作后续命令被设备端拒绝；Zashboard 守卫 `repaired` 误报；启动错误分类补小写 `*tun*`；本地转换失败结果补齐 type/errorType/proxyCount；`tun.stack` 纳入 CONTROLLED_TUN_KEYS；用户网段与 PRIVATE 同段时过滤后置 DIRECT 死规则；空间预估恒计 old_kb；install.journal 死文件与重复 unzip -l。
- 性能：Service 补丁五标记 + sh -n 快路径（命中即 `F50_SERVICE_PATCH_COMMITTED=1` 直接返回）；插件侧启动以 `F50_SERVICE_CAPTURED=1` 单层捕获，去掉 Service 侧二次 re-exec/双写日志；组件包下载轮询 1s→2.5s；`readYamlObject` 增加 `generatedMarker` 输出合并 4 处“读 YAML + 查生成标记”双往返；yq `--yaml-fix-merge-anchor-to-spec` 探测整页一次；preflight yq 4→3 次；`timeout 5s awk '{print}'` → `cat`；扫描结果创建时直绑事件；Gist 弹窗 MutationObserver 改轮询内 `el.isConnected`。
- 清理与统一：受保护日志清单、进程 comm 白名单、CLASH_ROOT 兜底链、开机检测 awk、zashboard 相对路径、诊断端口（含十六进制）、Service/控制器路径全部收敛为模块级 JS 常量单一来源；约 22 处防御冗余与 9 处死代码删除；`operationFinish` 改为首次写入为准，早退路径保留外层兜底收尾（新增用例锁定两种语义）。
- 测试同步：测试沙箱补注入共享常量；`expected-contracts.json` 更新 scan/firewall_plan/remove_artifacts/disable_unsupported_ipv6_dns_hijack 的契约哈希与 operations 哈希；`panel_postcheck_failed` 标签随死代码移除并入 removedLabels；探测函数改名（normalizeIpv6DnsCapability → reportIpv6NatLimitation）用例同步。

### 验证（真实 F50，Mihomo v1.19.33）

| 验证项 | 结果 | 证据 |
|---|---|---|
| node --check 与全量 node --test | PASS | 与改动前基线逐文件一致（基线既有失败均为 Windows tar/spawnSync 环境问题，与本轮无关） |
| 新版实际载入 | PASS（真实 F50） | 网络设置 DNS 端口输入框为 readonly-only（旧版 readonly+disabled 双属性）；由用户经插件功能上传后刷新页面 |
| 诊断与状态 | PASS（真实 F50） | 总览“正常”；“7788 已监听”文案来自新版 PORT_CONTROLLER 代码路径，新诊断脚本端到端跑通 |
| HTTP 7890 / SOCKS 7891 | PASS（真实 F50） | 重启前后各一次 204 |
| DNS 1053 | PASS（真实 F50） | gstatic.com / example.com 正常解析 |
| TProxy 接管 | PASS（真实 F50） | POLICY_VERIFIED=tproxy、POLICY_RULES_VERIFIED、POLICY_APPLY_OK；两台下游客机 TCP/UDP 按规则分流（内核日志） |
| Service 补丁快路径 | PASS（真实 F50） | 启动输出首行 F50_SERVICE_PATCH_COMMITTED=1，不再跑完整补丁管线 |
| 重启 / 停止 / 启动 | PASS（真实 F50） | 11.9s 完成重启；停止后无残留；再启动 16.4s 恢复，16 来源 183 节点 |
| 操作锁残留 | PASS（真实 F50） | 任务回到“空闲”，无锁残留 |

### 边界

- NOT RUN：在线安装/更新、卸载、清空数据、Gist 同步（设备生产在线，下游有活跃业务流量，避免扰动）；网络设置保存路径由本地回归与重启路径覆盖。
- ttyd 的 mount 命名空间不可见 UFI 应用私有目录，设备端文件哈希比对不可行；以页面行为特征与诊断输出作为新版载入证据。
- 两个辅助插件（USB 网络模式 v2.4.6、开机自启修复）的审查清单尚未实施，待后续轮次。

## 2026-10-26：b3c03ec 实机回归

设备为用户确认的 F50，核心 Mihomo v1.19.33；验证 main / b3c03ec 对应插件及组件。结果**未全绿**，本轮没有修改业务代码。

### 通过项目

| 项目 | 结果与证据 |
|---|---|
| 插件载入、组件升级及 Service 迁移 | PASS：实际安装事务 complete、KANO_INSTALL_OK=1；Service preservation=21；最终页面脚本与仓库一致 |
| 原配置保留 | PASS：升级及核心重启后，config.yaml、config_source.conf、Policy/options.conf 校验值与升级前备份一致 |
| 自定义配置与固定接管字段 | PASS：实际写入并重启，验证 global 模式、IPv6、自定义代理端口、日志、unified-delay、UI、DNS、sniffer、profile 保留；控制端口、DNS/TProxy 端口及 TUN 开关按设备模式纠正；结束后恢复原配置 |
| 前端与原生端口校验 | PASS：真实页面执行 TProxy/TUN/off 三种模式的 15 组检查；ARM64 测试程序在 F50 上运行 TestNormalizationUserOverrides、TestNormalizationLocalPorts，均通过 |
| 无改动保存、空订阅及失败收尾 | PASS：相同设置不改配置指纹，空订阅应用模板被前置拒绝；内部先成功、外层后失败时，实际进度界面最终显示 failed |
| Gist 测试、同步及调度 | PASS：实际下载、解密、校验成功；同步 up_to_date，loaded/runtimeVerified=true，未重复改写配置；自动同步设置及调度器最终恢复 |
| 订阅与 Gist 联合更新、操作租约 | PASS：旧 original 标记未阻断更新，读取到的 16 个 Provider 均有节点；同一操作释放租约后可继续执行设备命令，最终无锁残留 |
| TProxy IPv4、关闭透明接管 | PASS：模拟下游 HTTPS 均为 200、curl=0，规则校验通过；关闭接管时核心保持运行；结束后恢复 TProxy |
| TUN mixed / gVisor / MIPS 的 IPv4 | PASS：每种栈均实际切换，接口、带标记路由及规则校验通过，模拟下游 HTTPS 为 200、curl=0；各项结束后恢复 TProxy |
| TUN 自动选择及 IPv6 路由 | PASS（控制面）：当前核心实际选择 MIPS，IPv6 接口及返回路由存在；不代表下游 IPv6 访问通过 |
| 停止、清理及重新启动 | PASS：停止后核心数量为 0，无 KANO_F50 接管规则及 KanoTun 接口；再启动后 API 200、任务空闲 |
| 面板、DNS 及代理端口 | PASS：面板就绪，控制 API 200，A/AAAA 查询返回地址；最终 HTTP/SOCKS/混合端口访问国内 HTTPS 均为 200、curl=0 |
| 网络设置界面 | PASS：私网输入框与已保存内容一致，DNS 端口只读且未 disabled；当前保存的私网网段非空，未据此认定空值渲染已实测 |

### 未通过项目

| 项目 | 实际表现与恢复情况 |
|---|---|
| TUN system 的 IPv4 下游访问 | FAIL：设置、接口、路由、API 及规则校验通过，但模拟下游 HTTPS 超时，curl=28；原因未确认，已恢复 TProxy |
| 模拟下游 IPv6 | FAIL：TProxy/TUN 均取得 AAAA 地址，但测试 ULA 源地址的下游 HTTPS 超时，curl=28；TUN 下 F50 自身访问同一 IPv6 目标为 200、curl=0，不能据此认定全部 IPv6 出口异常；已恢复 IPv6 关闭 |
| 保存订阅并应用模板 | FAIL：两次实际应用均在订阅下载阶段返回 EOF；事务回滚成功，原配置指纹一致，原 Provider 仍已加载 |
| 海外代理连通性 | FAIL：Google/Cloudflare 请求超时，抽样节点延迟接口返回 504；节点加载成功不等于连通成功，未改动用户节点或选择 |

### 未完成验证

- 私网定向代理完整链路：静态出站表没有可直接确认的实际协议节点，22 条选择链落到表外名称，抽样单节点接口返回 404；未完成有效固定出站的保存和真实远端私网访问。
- 真实下游终端公网 IPv6：本轮下游测试使用设备内网络命名空间及测试 ULA，不能替代真实终端验证。
- 空私网网段重新打开界面：当前保存值非空，未验证该分支。
- 活跃跨页任务、浏览器崩溃及不完整回执恢复：仅实测正常租约释放与再获取，未注入这些故障。
- 新版整机重启后开机自启：仅确认原开机入口存在、核心启动正常，本轮未重启整台设备。
- 空白首次安装、卸载、清空配置、破坏性失败注入，以及其他设备、系统或核心版本：NOT RUN。

### 测试问题与耗时

- 早期路由检查漏带实际接管标记，后改用 0x10000000，确认 TUN 路由指向 KanoTun；自动栈验收按 Service 的版本探测结果确认 MIPS，没有沿用备用栈默认值。
- 测试恢复定时器继承前端任务标记，曾使停止检查返回 unreceipted_active_task。定时器退出、确认无未完成任务或锁后，正常停止/启动复测通过；后续测试定时器清除了该标记，未据此修改业务代码。
- 进度界面的实测使用正式支持的操作名称；自定义测试名称不会启用进度卡片。
- 早期测试错误地提前调整电脑 Sparkle TUN，已恢复原状态；TProxy 验证不需要修改电脑网卡。用户明确电脑代理走 F50 后，未再调整电脑网卡或代理设置。
- 快速模式切换单项总耗时 21.827–43.381 秒，正常停止/核对/再启动共 43.107 秒，两次模板应用含回滚分别为 69.836 秒、69.899 秒。这些包含检查、请求和恢复，不能当作连续断网时长；未采集持续丢包数据。

### 最终状态

F50 恢复 TProxy、IPv6 关闭、tun_stack=auto、规则模式，只有一个核心进程；三个原文件校验值不变，面板及 API 正常，无操作锁、安装锁、测试接口或活动 Gist 作业。Gist 自动同步开启、间隔 6 小时、调度器运行，原密钥和地址保留。正式插件与仓库一致，临时测试入口已移除，其他插件设置未变。逐项测试证据仅本地留存，未提交设备配置、凭据或原始设备日志。

## 2026-10-27：历史改动交叉路径修复

向前审查 GistSync 与配置处理路径，隔离复现并修复三类问题：

- 原生 Gist 应用强制切到 rule，与用户 global/direct 模式冲突，连回滚也会失败并残留事务。应用及回滚现沿用各自配置的模式，缺省仍为 rule。
- “保存并更新”提前覆盖手动订阅列表，候选校验或配置应用失败后列表未恢复。新列表现先参与候选生成，随现有已验证事务收尾后保存；中断可继续收尾，并保留并发编辑保护。配置不变时，仅在检查成功后保存列表，不重载核心。
- 原生私网校验仍限制选择链 32 层、策略名 128 字符，与前端不一致。移除这两项限制，保留环检测、非法字符、出站类型及网段校验。

验证：WSL 原生完整测试 `go test ./... -count=1` 通过；新增 global/direct 应用与回滚、五个事务失败阶段、收尾恢复、禁用及空列表、并发编辑保护、64 层选择链与环检测、200 字符策略名的回归用例。末次无配置变更分支调整后，定向测试通过。

已用 Go 1.24.4 重建 ARM64/AMD64 程序及完整组件包，打包校验通过。本轮没有部署到 F50，没有修改电脑网络；这些结果为本地隔离验证，不替代实机验证，也未关闭上一节记录的实机失败项。

## 2026-11-04：实机测试前最终独立复审（本轮结论）

### 结论与交付使用

**本轮范围内可以开始 F50 实机测试；四项确认的 Gist 配置缺陷已修复，没有剩余的本轮必修阻塞。** 这不是全部设备功能已通过验收。正式组件安装/升级、核心启停、真实流量下的模式切换和公网订阅/Gist 下载仍须验证。

以实际附件 `maomao-tproxy-independent-review-2026-11-04.zip` 为 JS 基线；磁盘没有请求正文所写的 `(1).zip`。该附件仅有 JS、boot_readiness.test.js、WORKLOG，未含组件包、配置专项测试或逐项原始报告。文档中的历史结论不计作本轮结果。本轮没有审查或修改自启实现、boot 脚本、kano_boot_guard.sh 或 Service 的开机入口；附件的自启测试文件不纳入本轮交付。

**继续使用原附件的猫猫TProxy.js，配套使用本次更新的 tproxy-yq.zip。JS 本轮未修改，因此不重复打包。** 本机仓库的 JS 仍为原有版本，没有用附件覆盖用户工作区；本轮 Git 仅提交下列 native 源码、定向用例、组件 ZIP 和本节日志。缺失的上一轮配置测试从本机已有独立目录取回，已检查断言并重新运行，作为复现材料随 ZIP 提供，不将其改称本轮新实现。

### 确认的问题与修复

上一轮主要修复了 JS 与 Service 的配置处理，但组件内 GistSync 的 Go 规范化器仍使用旧规则。真实调用链是 `candidate → normalizeConfig → 核心校验 → 提交`，不是只存在于未使用代码中的差异。

| 问题 | 修复后行为 | 复现证据 |
| --- | --- | --- |
| HTTP Rule Provider 明确指定的 proxy 被强制改为 DIRECT | 仅在缺失 proxy 时补 DIRECT，保留显式值 | 新增 24 个模式/IPv6/字段边界子用例中的 6 项；修复前全部失败，修复后通过 |
| 只指定 mixed-port:7890 的有效配置与自动补齐的 HTTP 7890 冲突 | 关闭冲突的缺省监听器；保留显式端口及显式冲突检查 | 同上，6 项 |
| 合法的 proxies/proxy-groups/rules:null 被拒绝 | 保留显式 null，遍历时视为空集合；错误的非 null 类型仍拒绝 | 同上，6 项；断言字段存在、值、幂等性及输入未修改 |
| sniffer/profile:null 被替换成默认对象 | 保留显式 null，不改变缺失字段的默认行为 | 同上，6 项；断言字段存在而非仅检查取值为 nil |

生产 Go 改动为 20 行新增、2 行删除，没有新锁、重试、抽象或依赖。测试新增于已有 normalize_test.go。固定默认控制密钥、现有密钥保留逻辑、Controller/Service 协议、Mihomo 版本和网络接管方式未改。

组件只更新三个成员：`Tools/kano-gist-sync`、`Tools/gist-sync-component.json`、`Tools/components.json`。ARM64 二进制由上述源码使用 Go 1.24.4 构建，组件版本保持 1.0.0-rc4、协议保持 1；两处清单中的文件哈希已更新并核对。Service、Controller、age、yq、Mihomo 核心、模板和其他成员逐字节相同。ZIP CRC 检查通过。

### 上一轮修改的独立复核

以下实现经读取实际代码与专项执行确认，本轮无需重复修改：

- 数组整体替换的深合并、未知字段/原型名字段保留、Unicode YAML 标量转义、重复键拒绝及 Anchor/Alias/Merge Key 显式键优先。
- Provider 绑定保留独立别名、filter/override/header/health-check 和手动 file/inline 定义，策略组 use 的子集、顺序及重复项保持；本地缓存转换不等于删除原始 HTTP 定义。
- 受管 DNS/TUN 子键与用户参数的边界、null sniffer/profile、端口缺省冲突、模板/上传/历史订阅/Gist 来源恢复以及保存密钥的现有实现。
- Service 版本迁移、重复补丁幂等、无效配置回滚和来源标记同步。未找到应为追求体积而删除的确定无用生产代码，不进行体积重构。
- Gist 的 parseJSON 已逐键拒绝重复 JSON 键；不能仅因其 yq 表达式不同就重复增加一套校验。原有配置和错误恢复机制保留。

### 本轮实际测试结果

| 项目与命令 | 结果 | 边界 |
| --- | --- | --- |
| `node --check 猫猫TProxy.js` | PASS | 检查实际附件 JS，未修改 JS |
| `node scripts/verify_plugin.js`，测试工具与历史 Git 对象补齐后，使用名称筛选尝试排除 boot/autostart | **838 PASS / 3 FAIL / 10 SKIP** | 三项失败均是排除范围的自启测试夹具引用缺失常量；没有据此审计或修复自启。不得把此结果写成全套 PASS。10 个可选配置测试在专项命令另行执行 |
| `node --test --test-concurrency=1 tests/tproxy/config_semantics.test.js tests/tproxy/config_lifecycle.test.js tests/tproxy/config_recovery.test.js`，真实 yq、Controller、Mihomo 1.19.32 | **61 PASS / 0 FAIL / 0 SKIP** | 生命周期保存、来源切换、失败恢复与真实 Controller 集成均实际执行 |
| `node --test tests/tproxy/config_recovery.test.js`，Mihomo 1.19.33、真实 ARM64 Controller 经 QEMU | **34 PASS / 0 FAIL / 0 SKIP** | 包含两份真实配置、template/uploaded/legacy/Gist 分支；HTTP 下载正文由本地 fixture 提供，不是公网请求 |
| 4 分片 `node --test tests/tproxy/real_templates.test.js` | **97 PASS / 0 FAIL / 0 SKIP** | 93 个样本子测试 + 4 个父测试；分类排除不是标准核心通过 |
| 真实 Mihomo 1.19.32 原始/处理后配置检查 | **149 次；69/69 原始可通过样本处理后仍通过** | 75 原始 + 74 处理后；原始失败详见下节 |
| 使用已导出的同批配置重新执行 Mihomo 1.19.33 `-t` | **149 次；69/69 原始可通过样本处理后仍通过** | 与组件同版本的官方 Linux AMD64 核心；没有改包内 Android 核心 |
| `go test -json -count=1 -skip '(?i)boot\|daemon' ./...`，gist-sync/native | **252 PASS / 0 FAIL / 1 SKIP** | 统计包含父测试与子测试；唯一 SKIP 是原有 TestRealF50Hardware 占位用例。其常量跳过不会因手动设备测试而变成 PASS |
| `go test -run TestFinalReviewConfigBoundaries -count=1` | PASS，24 子用例 | 最终断言含 null 字段存在性、重复处理与输入不变 |
| 使用更新后 Gist 二进制/清单的安装及发布定向测试 | **50 PASS / 0 FAIL / 0 SKIP** | 43 项安装模拟 + 7 项发布一致性；不是设备整包安装 |
| F50 上执行 ARM64 定向测试二进制 `-test.run TestFinalReviewConfigBoundaries -test.v` | **24 子用例 PASS** | 在真实 Android ARM64 执行修复后的规范化函数；不是一次公网 Gist 同步 |
| F50 临时目录的六模式配置生命周期 | **12 个完整周期 PASS** | 每模式两轮真实 Controller prepare、Service 配置恢复、Android Mihomo 校验、全字段比较；未启动测试核心或下发接管规则 |
| F50 当前运行配置的核心 `-t`、API、面板、显式代理 | PASS：API 200、面板 200、代理 204 | 设备主插件及 Gist 程序随后已替换并复查；未进行整包安装 |
| 包内 Service 与本次 JS 生成的相关 Shell `sh -n`、ZIP 成员/清单一致性、最终 Git Diff | PASS | 不包含自启功能审计 |

已查明的执行失败：首次缺少历史 Git 对象使测试夹具无法装载，补齐对象后相应用例通过；首次 Go 全套缺少真正的 AMD64 age/age-keygen，补齐已有官方组件后通过；一次核心路径被宿主转义为不存在路径，纠正路径后 34 项通过。设备首个 TUN 配置夹具没有正确配置 Service 的栈修正调用及明确栈选择，补齐既有调用序列后六模式字段检查通过。这些是执行准备/夹具问题，不改生产断言来制造 PASS。最终留下的三项全套 FAIL 属于明确排除范围，不作本轮自启功能结论。

### Mihomo 真实模板覆盖

来源：HenryChiao/MIHOMO_YAMLS 固定 `982bf8104b123c4b9cb9f36431bd4acdb33191da`。目录逐路径检查共 93 份 THEYAMLS：88 份可解析，其中 75 份标准候选、13 份 Smart-only；其余 5 份为已确认的上游非法 YAML/非映射输入。13 份 Smart 仅检查语义读写，**未声称通过标准 Mihomo**。Overwrite 的 71 个 YAML 包装片段、80 个 Shell conf、101 个 INI 按格式排除，未伪装成独立模板通过。

75 个标准候选中，一份 `Repcz/config_lite.yaml` 的 Subscribe 是 sequence，规范化必须拒绝，未生成处理后配置。其余 74 份实际执行模板规范化及两种保留分支的生命周期；43 份模板中的 88 个空/非法订阅占位符仅在测试副本填入不同 fixture.invalid URL。不能将它们称为真实订阅下载成功。

核心原始 75 次检查中 69 PASS，6 次失败；处理后 74 次检查中 69 PASS，5 次失败。两版核心的结果一致：

- `Ayanami0_config_geo-lite.yaml`、`qichiyuhub/fuxie.yaml`、`qichiyuhub/proxychain.yaml`：原始输入引用问题，处理后仍未通过。
- `Repcz/config_lite.yaml`：前述错误 Provider 类型，拒绝规范化，只有原始核心失败。
- `Lanlan13-14/configfull_lite.yaml`：离线资源限制。
- `liandu2024/clash-fallback-std.yaml`：OpenClash 的绝对 UI 路径超出宿主运行目录。

核心检查使用实际 yq v4.53.3、官方核心及本地 Provider/规则 fixture、包内 GeoIP/GeoSite 与 MaxMind 测试 MMDB；通过 seccomp 禁止 IPv4/IPv6 外联。Provider 的 type/path/url 被明确投影为本地文件，其他参数保留。因此验证配置消费能力，**不验证公网 Provider、订阅服务器或 IP 定位准确性**。包内 ARM64 yq 在设备生命周期实际执行，不把其余批量 AMD64 yq 检查称为 ARM64 原程序全量运行。

### 配置生命周期与模拟边界

本轮重新得到 4,840 个阶段比较、12,448 个有明确路径/预期值原因的变化记录，非预期差异 0。原始解析、深合并及输入不变、模板规范化、必需字段、网络整形、重复处理、实际写回再读取均有检查。模式序列为 `tproxy4 → tun6 → off4 → tproxy6 → tun4 → off6 → tproxy4`，包括数组顺序、DNS/节点 DNS 策略、Provider/组引用和未知字段。

批量 Service 的 888 个阶段以 Controller 输出 fixture 驱动，实际执行生产生成 Shell/真实 yq；并非 888 次真实 Controller。真实 Controller 集成另外执行两份代表配置及四种来源分支。F50 上还执行六模式各两轮真实 Controller、配置恢复及 Android v1.19.33 校验。Service 的既有 TUN 栈校正属于调用链的一部分，不能省略后把中间态 mixed 误报为最终配置漂移。

GistSync 原有 120 种模式组合差分用例的参考是历史 baseline-normalizer 快照，不能证明它与本次附件新增行为一致。本轮因此新增四组有独立预期值的定向用例，修复前失败、修复后通过。Go 套件确实使用真实 age 加解密，但下载、Controller/Service 状态和错误注入多数为 fixture，不能等同于生产 Gist 服务已验证。

### F50 设备结果与待验证项目

已通过设备的临时目录执行验证；正式配置、options、来源标记与 Service 和测试前备份逐字节一致。当前核心持续运行，最终 TProxy/IPv4/DNS 劫持设置保留。备份位于 `/data/local/tmp/maomao-final-review-20261104/`，含敏感配置，仅留在设备；未下载到交付包。用户随后明确要求替换原插件，已通过宿主保存接口原位替换设备中唯一的猫猫TProxy 主插件，没有增加第二个插件；宿主回读的主插件正文与附件一致，刷新后的实际执行正文也逐字节一致。其他插件代码保持一致，宿主保存仅裁剪了文档末尾空白。配套 GistSync ARM64 程序及两处清单已更新，程序与本次构建产物逐字节一致。调度器原为停止状态，更新后保持停止；ageReady 和 identitySet 均为 true。替换后 API、面板再次返回 200，原核心仍运行。没有整包安装、重启核心、修改 Service 或自启文件。原主插件设置备份也留在同一设备备份目录。

| 功能 | 本轮实际覆盖 | 仍需设备业务验证 |
| --- | --- | --- |
| 安装/升级 | 43 项既有安装模拟测试、组件完整性与清单 | 冷安装、运行/停止状态升级、整包激活 |
| 配置生成/上传/模板 | 真实模板、实际文件保存、来源切换、设备临时配置消费 | UI 上传/应用到正式运行环境 |
| 订阅及 HTTP Provider 更新 | 现有模拟测试、真实 Controller 本地下载正文与缓存更新 | 真实订阅传输、远程 HTTP Provider 更新 |
| 本地 Provider 转换 | 真实 Controller 转换及新正文进入缓存的断言 | 目标订阅格式和实际网络返回 |
| DNS/节点 DNS 策略 | 字段级保存、核心消费、Controller 恢复 | 真正 DNS 请求、下游 DNS 劫持与节点域名解析 |
| TProxy/TUN/off、IPv4/IPv6 | 六组合配置整形、幂等、真实设备核心加载 | 内核能力、iptables/ip6tables、路由、TUN 接口和下游转发 |
| Gist + age | 真正 age 本地加解密、修复后规范化、事务 fixture、ARM64 定向用例 | 生产 Gist 下载、用户密钥解密、真实提交及后续调度 |
| 核心启动/停止/重启/恢复 | 原有模拟用例、配置恢复链、当前核心仍运行 | 新组件正式运行后的启停/重启及网络恢复 |
| 控制 API/面板 | 当前设备 API 200、面板 200、代理 204 | 安装新组件后复查及下游终端访问 |

不能把此前 WORKLOG 中的设备失败或历史 PASS 直接归到本次版本。本轮未重测历史的 TUN system 下游超时、IPv6 下游超时、订阅 EOF；原因尚不能由配置 `-t` 判定。它们是实机测试需优先重现的既有未决现象，不构成本轮已证明而未修复的代码缺陷。

### 复现与文件变化

运行目录需要本仓库、原附件 JS 和本次 native/组件更新。上游固定 SHA、yq 4.53.3、Mihomo 1.19.32/1.19.33、QEMU、原包 ARM64 Controller/Geo 数据、真实 age 工具需自行准备；交付不重复携带这些外部工具和私有设备备份。

```sh
# 在仓库中，F50_TEST_YQ 等路径均需是 Linux 绝对路径。
export F50_TEST_YQ=/path/to/yq-v4.53.3
export F50_TEMPLATE_REPO=/path/to/MIHOMO_YAMLS
export F50_TEST_QEMU=/path/to/qemu-aarch64
export F50_TEST_CONTROLLER=/path/to/clashctl_arm64
export F50_TEST_MIHOMO=/path/to/mihomo-v1.19.33
export F50_TEST_GEODATA_DIR=/path/to/geodata
export F50_TEST_NO_NETWORK=/path/to/no-network
export F50_TEMPLATE_CORE_INPUTS=/path/to/core-inputs
export GOMAXPROCS=1
node --check 猫猫TProxy.js
gcc -O2 -Wall tests/tproxy/no_network.c -o "$F50_TEST_NO_NETWORK"
# N 分别为 0、1、2、3，报告文件分别留存。
F50_TEMPLATE_SHARD=$N/4 F50_TEMPLATE_REPORT=/path/to/templates-$N.json \
  node --test tests/tproxy/real_templates.test.js
node --test --test-concurrency=1 tests/tproxy/config_semantics.test.js \
  tests/tproxy/config_lifecycle.test.js tests/tproxy/config_recovery.test.js
cd gist-sync/native
go test -run 'TestFinalReviewConfigBoundaries|TestNormalization' -count=1
go test -json -count=1 -skip '(?i)boot|daemon' ./...
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -buildvcs=false -trimpath \
  '-ldflags=-s -w -buildid= -X main.version=1.0.0-rc4' -o kano-gist-sync .
```

Git 变更：`gist-sync/native/normalize.go`、`gist-sync/native/normalize_test.go`、`tproxy-yq.zip`、已有 `WORKLOG.md` 追加本节。交付 ZIP 另外补齐必要的既有配置测试和逐样本字段/核心报告，便于复核，不包含未修改的主 JS、独立 Service、自启文件、工具二进制、语料仓库或私人配置。

## 2026-11-04：覆写链路审计与缺陷修复

对未提交的覆写相关改动（配置整形、模板/上传 provider 绑定、Service 恢复 yq）做代码审计后，修复了 5 个实际缺陷；审计结论与逐条证据见本节。

### 修复项

| 问题 | 修复 | 回归用例 |
| --- | --- | --- |
| 组的 `use` 引用被删除的 provider 时展开成空数组，核心以 ``proxy group[0]: G: `use` or `proxies` missing`` 拒绝整份配置 | 映射为空时保留空数组语义；仅当整组 `use` 为空且没有 `proxies` 时才回落到全部 provider | `a group whose only provider disappeared falls back...` |
| 绑定第三段不看名字，旧订阅遗留的任意 http provider 会按位置被新订阅接管，`override`/`filter` 一起搬过去 | 只有受管槽位（`^Provider\d+$`）能按位置回收 | `an unmatched custom http provider is dropped rather than recycled...` |
| `x-f50-overridden` 不再清理，上一轮的纠正记录永久留在配置里，面板每次"配置自检"都误报 | 无纠正项时删除该键（`docs/2026-10-21-配置覆写优化实施.md:99` 的原始约定） | `a stale correction marker is cleared...` |
| IPv6 TUN 切 IPv4 不再清除 `inet6-address`，preserve 模式里它与用户手填无法区分，值却来自上一轮 tun6 的固定 profile | `ipv6 !== 'on'` 时删除并记入 `x-f50-overridden` | `switching an original config to IPv4 TUN drops the IPv6 address...` |
| 端口冲突置零静默发生，与其它强制纠正的可观测性不一致 | 写入 `x-f50-overridden`，判定基准改用 profile 默认值以保持整形幂等 | `a conflicting default listener is closed and recorded...` |

另外三处口径修正：`f50_save_original_config` 的 yq 规范化失败补 `F50_ERROR=original_config_normalize_failed`（原先 `return 1` 无码，设备上只表现为服务起不来）；`readSavedSubConvertMode`、`forceUpdateProvidersFromConfig` 与诊断统计统一走新增的 `isManagedProviderEntry`（名字 + 缓存路径成对匹配），手工 file/inline provider 不再被当成订阅更新；rule-provider 的 `proxy` 按 trim 非空判断，`proxy: null`/空串也会补 `DIRECT`。

保留块版本 23 → 24（Service 文本有变，必须重打，否则已装设备不会更新），`tproxy-yq.zip` 已用 `refresh_package_service.{js,py}` 同步。

### 审计中确认**不改**的项

- **`$uploaded` 取代 `$gist`**：所有 `uploaded_config` 改走"用户配置打底"分支。插件侧已没有 `x-f50-gist-sync: true` 的写入点（只在退出 Gist 管理时删除该键、在 `f50GistManaged` 里兼容读取），继续要求它为真会让非 Gist 的自定义配置走错分支，属预期迁移，回退会破坏其它自定义配置语义。
- **`x-f50-overridden` 不进 `F50_RESTORE_EXCLUDED_KEYS`**：加回去会让 Service 分支 2 用控制器输出覆盖它，`config_recovery` 的"保留 prior metadata"断言当场变红。标记由 JS 每次整形重算，Service 只负责原样带过。
- **`rules: null` 两路差异**：模板规范化会补受管兜底规则（空规则模板无法使用），`runtime()` 保留 null 交给核心 `-t` 判定。两者输入来源不同，不强行统一。
- **Go 侧 `controlledNetworkKeys.tun` 缺 `stack`**：与 `docs/2026-10-21-配置覆写边界分析.md §7.3`「四处键集合必须一致」冲突，但修它要重编 ARM64 组件、重跑 120 组差分并更新两处清单哈希，单独一轮处理，本轮不动二进制。
- **`-P` + `explode` 改写 live `config.yaml`**：手写锚点的配置会被展开（实测 300 节点 19.8 KB → 86.7 KB）。这一步同时承担"重复键拒绝"的守卫，去掉等于放行非法 YAML，保留。
- **`F50_ORIGINAL_TUN_KEYS` 现在是死常量**：仍被 `run_tests.js` 当切片边界使用，已在源码注明，避免误删。

### 验证

| 命令 | 结果 |
| --- | --- |
| `node scripts/verify_plugin.js`（WSL，bsdtar 垫片 + 真实 yq 4.53.3） | **846 passed / 0 failed / 11 not run** |
| `node --test tests/tproxy/config_semantics.test.js` | 31 passed（新增 5 条） |
| `node tests/tproxy/run_tests.js` | 103 passed / 0 failed |
| `optimization_network` 体积断言 | install 脚本较基线省 **25277** 字节（阈值 25000） |
| 真实 mihomo 校验 `use: []` 组 | 复现 ``use or proxies missing``，修复后组不再为空 |

`real_templates`（需 `MIHOMO_YAMLS` 语料）与 10 项可选配置测试在本次环境未运行，`not run` 计数为 11。

被判为**测试锁定缺陷**而调整的两处断言：`repeated runtime shaping is idempotent`（原断言把 `x-f50-overridden` 也算进幂等比较，等于要求标志永不清除）、`provider setup / Service version 20 migrates`（用 `=21` 硬编码降级，版本升到 24 后降级失效，patch 认为已是最新，"迁移"根本没发生）。两处均改为表达原意，未放宽断言。

### 未做

`dist/` 仍是 2026-10-27 的交付包，本次未重建；要发布需按 `build_gist_sync.py` → `verify_plugin.js` → `report_plugin.js` → `package_plugin.py` 四步重跑。

Git 变更：`猫猫TProxy.js`、`tproxy-yq.zip`、`tests/tproxy/{config_semantics,optimization,optimization_subscription,reliability,run_tests,subscription_update}.test.js`、已有 `WORKLOG.md` 追加本节。

## 2026-11-04：最终文件覆写复验与交付

本节记录最终源码和组件的复验，覆盖前文尚未执行的语料与配置专项测试。保留并一起验证另一会话的覆写修改。用户随后将实机测试收窄为文件覆写；最终专项没有切换设备网络模式、启动测试核心或调整路由。开机自启动不在审计和修改范围内。

### 确认并修复的问题

1. 含 YAML Merge Key 的原始上传文件可以被 Mihomo 接受，但实际 ARM64 Controller snapshot 无法读成配置映射，取不到控制密钥，后续请求返回 401。共享文件提交入口在保存前用现有 yq 展开 Anchor/Alias/Merge Key；字段值逐项保留，现有控制密钥保留逻辑不变。该修复已随并行会话的提交进入主 JS。
2. 上游 `Kerronex/config.yaml` 的 flow-style alias 经 `explode(.)` 输出后仍可能成为非法 YAML，真实设备提交失败。在同一个 yq 调用补 `-P`，强制输出合法的 block style。先复现失败，再验证修复；组件内 `Scripts/Clash.ConfigCommit` 同步重建。

没有增加锁、重试、框架或网络行为。确认无需删除仍有消费者的兼容与恢复代码；未为缩小体积继续清理。

### 最终验证结果

主 JS SHA256：`20606f65d461c941e1278f256e1183401f9608e879cc3a10070bd170ef0f82e5`。组件 SHA256：`2050a3a97e9e1a4699356806fa72e4eb28627a75eaac43570d8e148a5a08aeac`。逐项报告位于 `reports/final-review-20261104/`。

| 验证 | 实际结果与边界 |
| --- | --- |
| `node --check 猫猫TProxy.js` | PASS |
| 现有 `scripts/verify_plugin.js` 套件 | 846 PASS / 0 FAIL / 12 NOT RUN；可选配置与语料测试另按下列命令实际执行，不能将此处的 NOT RUN 改记为 PASS |
| `node --test --test-concurrency=1 tests/tproxy/config_semantics.test.js tests/tproxy/config_lifecycle.test.js tests/tproxy/config_recovery.test.js` | 68 PASS / 0 FAIL / 0 SKIP；实际 yq 4.53.3、ARM64 Controller（QEMU）与真实核心，另有明确标注的命令/DOM模拟用例 |
| `real_templates.test.js` 四分片 | 97 TAP PASS / 0 FAIL / 0 SKIP，包含 93 份输入与 4 个父项 |
| 语料字段检查 | 4,840 个阶段，13,626 处有具体原因的差异，0 未归类差异；数组及顺序、深层对象、未知字段均纳入比较 |
| Linux AMD64 Mihomo 1.19.33 | 75 份原始投影 + 74 份处理后投影，共 149 次实际 `-t`；原始通过的 69 份处理后全部通过，没有新增核心失败 |
| F50 Android ARM64 Mihomo 1.19.33 | 精选 12 份上游配置，原始资源投影与插件处理后投影分别校验，24/24 PASS |
| F50 共享文件提交入口 | 12 份 × 原文/原始投影/处理后投影共 36 阶段 PASS；72 次提交及字段比较、36 次字节幂等比较、36 次 Controller snapshot 可读 |
| F50 实际页面文件覆写 | 含合并键、深层对象、数组、false/null、中文的正向保存 PASS；非法 YAML 拒绝且原文件字节不变 PASS；重复保存字节不变 PASS；恢复用户原配置 PASS |
| 正式组件构建 | `python3 scripts/build_gist_sync.py` PASS；共享提交脚本与当前 JS 对应，清单校验 PASS；组件 Service 的原配置恢复函数与当前 JS 字节一致 |

上游固定于 [MIHOMO_YAMLS 982bf810](https://github.com/HenryChiao/MIHOMO_YAMLS/tree/982bf8104b123c4b9cb9f36431bd4acdb33191da)。93 份输入中 88 份可解析（75 份标准配置、13 份 Smart-only），5 份错误 YAML/非映射输入被拒绝。标准配置中 Repcz 的 sequence 不适用规范化，故 74 份进入完整处理链。13 份 Smart-only 仅通过语义检查，不计作标准核心通过。

6 份原始核心校验未通过：Ayanami geo-lite、qichiyuhub fuxie/proxychain 存在引用缺失，Repcz 为 sequence，Lanlan configfull_lite 缺离线 GeoSite 列表，liandu clash-fallback-std 使用 OpenClash 路径。除不进入处理链的 Repcz，其余 5 份处理后仍受同一限制；未豁免、改为 PASS 或擅改原模板。详细原因见四份 templates JSON 和 summary.json。

核心校验使用本地 provider/rule-provider 资源投影，保留类型及引用关系；Linux 校验通过 seccomp 禁止公网网络。原始上游文本另走完整文件提交和字段比较。以上证明配置消费与保存，不证明公开订阅、HTTP Provider 下载或真实节点网络可用。

实机精选包括 666OS 的 Lite/Pro/Mini、HenryChiao 的 MihomoAIO/MihomoProMax、AIsouler、JohnsonRan、ameyukisora、Kerronex、iKeLee、Metacubex rule-set 示例和 Accademia BlackList-02-Min.AntiAD；文件名、原文哈希和结果见 device-template-manifest.json 与 device-template-results.log。

### 生命周期与断言复核

原配置→解析→深度合并→模板规范化→六组合网络整形→保存→订阅处理→Controller prepare→Service 恢复→核心消费，按阶段对比字段。DNS、Provider、策略组引用、用户未知字段与来源标记均有断言；显式 false/null 不被默认值覆盖。网络组合只在配置 fixture 中验证，不代表 F50 的六种实际网络行为已通过。

并行修改明确要求每次重算 `x-f50-overridden`。恢复测试原先要求过期纠正记录永久保留，已改为精确核对本次纠正记录；所有有效配置字段仍严格比较，持续存在的端口冲突记录单独断言。语料测试同步加入 IPv4 清除 inet6-address、空 rule-provider proxy 补 DIRECT 的具体差异原因，没有放宽未知字段、数组或引用检查。

实机测试参考值曾在解析前排序 YAML，改变共享 Anchor 的合并优先级，导致原文比较误报；修正为先解析成 JSON 再排序，重新严格比较全部字段。Kerronex 的输出错误则独立确认为生产缺陷并按上述 `-P` 修复。失败前后记录均保留，没有通过修改原始样本或删除断言制造通过。

### 设备最终状态与剩余边界

- 实际页面中仍是一个猫猫TProxy，正文与最终仓库 JS 一致，其他插件保留。
- 用户原配置已恢复，测试标记移除；DNS、Provider、控制密钥和其他有效字段恢复一致，仅依新约定清掉旧的 `x-f50-overridden`。核心 PID 30573 未因最终覆写专项变化，API 正常，F50 为 TProxy / IPv4。
- 设备同步了本次 `Clash.ConfigCommit` 与两份组件清单，并核对现有 Gist 清单成员。最终阶段没有替换运行中的 Service；包内 Service 为恢复块版本 24，现场原 Service 仍为此前版本，不声称两者整文件一致。
- 用户电脑 IP 已在绕过名单；电脑 Sparkle TUN 已恢复开启。此前继续关闭电脑 TUN 是操作判断错误。后续不再调整电脑网卡或 Sparkle。
- 早先网络切换曾出现 Provider DNS 解析失败、核心启动失败和 TUN 不稳定；未证明其根因或修复，不记为 PASS。用户收窄测试范围后不再切换模式。因此结论是**覆写功能可以继续在当前 TProxy 基线上实测**，不能据此宣布 TUN 稳定或整个设备网络验收通过。

| 最终问题 | 判断 |
| --- | --- |
| 是否适合开始/继续 F50 实机测试 | 文件覆写专项具备条件；当前 TProxy 基线已恢复。整机网络功能尚未全部验收 |
| 是否还有覆写前必须修复的问题 | 本次确认的两个覆写缺陷均已修复并复验，未留下已知覆写失败 |
| 哪些通过真实核心验证 | 上述 149 次 Linux 配置检查及 24 次 Android 配置检查；现场用户配置由原核心持续加载 |
| 哪些仅有模拟或离线证据 | 安装升级主要为现有模拟用例；公网订阅/Provider 更新、Gist 远端同步不能由本地资源及 age/事务测试推定通过 |
| 哪些仍需实机确认 | 内核接管、下游 IPv4/IPv6、TUN 连续运行、真实 DNS/节点/Provider 网络、正式安装升级及生产 Gist 同步 |
| 已知可能影响实测的风险 | 上述未解决的 TUN/Provider DNS 现象；特定原始模板本身的缺失引用、平台路径和外部数据依赖 |

### 复现与交付文件

沿用前文真实工具环境；四分片及配置命令见上表。新增实机复现入口不修改 live 配置：

```sh
python3 tests/tproxy/prepare_device_templates.py \
  --templates /path/to/MIHOMO_YAMLS \
  --inputs /path/to/core-inputs \
  --output /path/to/upstream-device.zip
# 将该包解压至 F50 的 /data/local/tmp/maomao-upstream-overwrite-20261104 后：
sh /data/local/tmp/maomao-upstream-overwrite-20261104/run.sh
```

本次提交文件：主 JS、组件 ZIP、完整 WORKLOG、必要的 config_lifecycle/config_recovery/real_templates 测试及 no_network.c、两份实机复现脚本、final-review 报告。交付 ZIP 同时带上本任务此前实际修改的 native 规范化源码/测试和配置语义测试，便于复核累计修复；不附私人配置、凭据、未修改的自启文件或历史 dist 包。现行根目录 JS 和组件均已应用修复，不要求用户从报告中自行拼补丁。

## 2026-11-04：配置加载追加复查

对 `24f5cc2` 的当前工作区重新检查。生产 JS 和组件哈希与上一节一致；设备页面只有一个主插件，正文与仓库一致，API 正常。本轮未再改生产代码，保留修复 flow-style 输出的 `-P`，未操作电脑网卡、Sparkle、F50 网络模式或开机自启动。

发现并补齐两处测试覆盖空档：

- 原整批真实核心校验只检查原始配置与模板输出；现在同样校验经过整形的上传保留分支，为每份配置增加独立核心输入目录。
- 原来对“原始核心校验已失败”的样本只记录处理后结果，可能掩盖另一种失败；现在对六份已知限制逐一匹配具体错误，任何其他样本失败或错误原因改变都会使测试失败。没有将核心拒绝的配置记为通过。

| 本轮实际执行 | 结果 |
| --- | --- |
| `node --check 猫猫TProxy.js` | PASS |
| 原配置专项命令，三份 config 测试 | 68 PASS / 0 FAIL / 0 SKIP |
| 加强后的 `real_templates.test.js`，四分片 | 97 PASS / 0 FAIL / 0 SKIP，实际检查 93 份 YAML |
| 逐阶段字段比较 | 4,840 阶段、13,626 处有原因的差异、0 未归类差异；与前轮逐字段报告完全一致 |
| Linux Mihomo 1.19.33 配置检查 | 223 次：75 份原始输入投影、74 份模板输出投影、74 份上传输出投影；各分支通过 69 份。原始通过的 69 份，两种输出全部通过；16 次未通过均精确匹配六份已知输入/资源/路径限制，0 新失败 |
| F50 临时目录原有脚本复跑 | 12 份配置、36 阶段、72 次提交及字段比较、36 次重复处理/Controller snapshot、24 次 Android 核心检查全部 PASS |
| F50 现场不变性 | 实际运行配置、来源文件、核心 PID、网络模式与复查前一致，API 正常；没有覆盖用户配置 |

六份限制重新对照原始文件确认：Ayanami geo-lite 的 DNS 引用了未定义的 ChinaMax_Domain；fuxie 的多个组引用未定义的“直连”；proxychain 的 DNS 引用未定义的 fakeipfilter_domain；Repcz 的 Subscribe 是数组；Lanlan 需要现有离线 GeoSite 缺少的 biliintl；liandu 使用 `/usr/share/openclash/ui`。另有五份错误 YAML/非映射输入被拒绝，十三份 Smart-only 不计作标准核心通过。不能宣称上游所有文件均可直接加载，也没有为凑 PASS 改写这些模板。

本轮核心检查仍使用本地 Provider/规则资源；不推定真实订阅、DNS 或节点网络通过。未发现新的覆写代码缺陷，当前有效配置的模板、上传、保存、恢复和重复处理检查通过；此前 TUN 网络故障结论不变。

复现继续使用前节工具环境和四分片/配置命令。新增证据位于 `reports/final-review-20261104/recheck-expanded/`：summary.json 保存全部 223 次核心结果及字段比较统计，source-limits.json 保存原文核对，device.json 保存本轮实机结果，各 TAP 保存实际测试输出。重复字段差异与原报告完全一致，交付直接引用前节四份逐字段 JSON。

本轮实际修改：`tests/tproxy/real_templates.test.js`、本 WORKLOG 和上述复查报告。未再次修改主 JS 或组件包。

## 2026-11-04（续）：JS 覆写入口的第二轮检查

上一轮修的是配置整形与 Service 恢复；本轮针对**用户直接输入的覆写入口**（JS 覆写脚本、`export default` 写法、YAML 序列化）做边界测试，修了 3 处。

### 1. 静态黑名单误伤正常规则（已修）

`validateOverrideJsSafety` 原有 30 多个关键词，其中 `top`、`parent`、`document`、`window`、`location`、`fetch`、`Worker` 等既拦不住真正的逃逸，又会把用户正常内容判成违规：

| 输入 | 修复前 | 原因 |
| --- | --- | --- |
| `config.rules.unshift('DOMAIN-SUFFIX,my.top,DIRECT')` | 拒绝保存 | `top` 是真实 TLD，`\btop\b` 命中 |
| `'DOMAIN-SUFFIX,parent.example.com,...'` | 拒绝保存 | `parent` 是常见子域名 |
| `// use document/fetch carefully` | 拒绝保存 | 注释里出现英文词 |

这些能力**本来就不靠静态层守**：Worker 源码已把 `fetch`/`XMLHttpRequest`/`WebSocket`/`importScripts`/`indexedDB`/`caches`/`navigator`/`location`/`Worker` 等逐个 `defineProperty` 成 `configurable: false` 的 `undefined`，`document`/`window`/`history` 在 Worker 里根本不存在。静态层现在只保留「能在 Worker 内重新获得执行能力」的词：`eval|Function|WebAssembly|import|importScripts|self|globalThis|constructor|__proto__|prototype` 与三个宿主注入名，并新增 `WebAssembly`（原先可用它执行任意 wasm 字节码）。

拦截能力经用例复核未降级：`({}).constructor`、`(async()=>{}).constructor`、`Object["\x63onstructor"]`、`\u0073elf.fetch`、动态 `import()` 仍全部拒绝，`reliability.test.js` 里"computed Worker prototype APIs"那条断言的 8 项 `undefined` 仍成立。

### 2. `export default` 只支持函数声明（已修）

`normalizeOverrideJs` 只处理 `export default function main(` 和 `export default function (`。桌面端常见的 `export default (config) => {...}` 会原样留在代码里，`new Function` 直接语法错误，用户看到英文堆栈。

现在补一条兜底 `export default` → `module.exports =`，并在 runner 里加 `module.exports.main` 分支（覆盖 `export default { main }` 写法）。三种写法都已加入用例。

### 3. 应用覆写会悄悄给手写模板补 `unified-delay`（已修）

`applyJsOverrideToTemplate` 调 `applyOverrideSafetyFields` 时没有传 `preserveConfig`，默认 `false`，于是"手写模板（无 generated 标记）没写 `unified-delay`"会被强制补成 `true`——与同文件里 `ensureTemplateForF50` 的 `preserveConfig: !generated` 相反。现在把 `yamlHasGeneratedMarker` 的读取提前，按模板来源传 `preserveConfig`。

### 检查过、确认不改的

- **YAML 序列化**：用真实 yq 4.53.3 对 60 个边界字符串（`#`、`: `、`- `、`*&!%`、制表符、CR/LF/NEL/LS/PS、控制字符、DEL、BOM、emoji、组合字符、RTL、零宽、`0x1f`、`2024-01-02`、`.inf`、5 KB 长串）+ 21 个边界 key（数字、`1:30`、`__proto__`、空串、300 字符）+ 7 种结构做 round-trip，**仅 1 例失败**：孤立 Unicode 代理项（`'\ud800'`）会让 yq 报 `invalid Unicode character escape code`。它不可能从 yq 读回的数据产生，只能由用户在 JS 里手写，当前作为"覆写失败"暴露，不改。
- **规则覆写**：`applyUiRuleOverridesToConfig` 的 prepend/append 顺序、按文本去重、幂等（同一份覆盖应用两次结果一致）都正确；删除旧规则依赖"每次从 `template.base.yaml` 重建"，该前提在 `prepareTemplateFromBase` 里成立。
- **JS 覆写写坏模板**：`runJsOverrideOnConfig` 只校验 `rules`/`proxy-groups`，`proxy-providers` 写成字符串能进 template.yaml；但下次 `ensureTemplateForF50` 会拒绝并保留 base，重跑即自愈，不额外加校验。
- **性能**：3000 节点 + 3000 规则的模板，JS 侧规范化 3.1 ms、整形 5.1 ms，不构成瓶颈（真正的开销在设备端 yq）。

### 验证

`node scripts/verify_plugin.js`（WSL，bsdtar 垫片）→ **848 passed / 0 failed / 12 not run**；`reliability.test.js` 204（新增 2 条覆盖误伤与 `export default` 写法）。

Git 变更：`猫猫TProxy.js`、`tests/tproxy/reliability.test.js`、已有 `WORKLOG.md` 追加本节。

## 2026-11-04（续二）：四链受控键一致性 + 模板写入校验 + 组件重编

上两轮修了整形与 JS 覆写入口；这一轮把"四处受控键必须一致"从文档约定变成可执行断言，并补上模板写入前的类型校验。

### 先证伪：差分测试守不住这件事

`TestNormalizationDifferential` 的参考实现 `tests/gist-sync/baseline-normalizer.js` 自己写着"与 normalize.go 的 applySourceNetwork 对应"，受控键同样是 6 个——它是 **Go 的镜像**，两边一起错就一起"通过"。实测：

- 给 `normalize.go` 的受控 tun 键补 `stack` 后，60 组差分**全绿**（因为 `mode=="tun"` 分支里 `obj(out["tun"])["stack"] = stack` 无条件覆盖，补与不补结果相同）；
- 给差分用例的 config 加 `mtu:1400`、`auto-detect-interface:false`、`inet6-address` 后，差分**仍然全绿**（现有样例根本没覆盖这几个键的"用户值 vs profile 值"差异）。

结论：Go 缺 `stack` 没有运行时症状，是契约债；要靠直接比对键集合来守。

### 1. 新增 `tests/tproxy/controlled_keys.test.js`

从四个来源提取并断言相等：插件常量（`vm` 执行常量段，避免漏判别名与多行定义）、`normalize.go` 的 `controlledNetworkKeys`、`baseline-normalizer.js` 的 `controlled`、**包内** `Scripts/Clash.Service` 的 `omit([...])`。另外断言 `F50_RESTORE_EXCLUDED_KEYS` 覆盖所有顶层受控键、`dns/tun/sniffer/profile`，并且**不含** `x-f50-overridden`（它必须随用户原配置保留，否则 Service 会丢掉纠正记录）。

上线时立刻红了一条：Go 缺 `stack`。这正是要抓的。

### 2. Go 受控键补 `stack`

- `normalize.go`：`controlledNetworkKeys["tun"]` 加 `stack`，注释指向新的契约测试。
- `baseline-normalizer.js` 同步加（否则契约过、差分过、镜像不同步，下次又漂）。
- `normalize_test.go` 新增 `TestControlledTunStack`：**不依赖参考实现**，直接断言 tun 模式下 `stack` 必须等于 `options.tun_stack`（用 `system` 做反例，确认用户值被覆盖）、tproxy/off 模式下不能残留 `tun.stack`。

### 3. 模板写入前校验顶层容器类型

`runJsOverrideOnConfig` 只校验 `rules`/`proxy-groups`，`proxy-providers: "oops"` 能写进 `template.yaml`，要等下一次 `ensureTemplateForF50` 才报错——那时模板已经被覆盖一次。

新增 `assertTemplateShapeForWrite`：只查顶层容器类型（`proxies`/`proxy-groups`/`rules` 允许缺失/null/数组；`dns`/`tun`/`sniffer`/`profile`/`proxy-providers`/`rule-providers` 允许缺失/null/映射），挂在 `kprBaseWriteYamlObjectAtomic` 里 `yamlPath !== CLASH_CONFIG` 的分支——一次覆盖 `template.yaml`、`template.base.yaml` 和导入模板三条路径，config.yaml 仍走既有整形。子键语义不在这里判，交给核心 `-t`。

### 4. 重编组件并走完发布链

`python3 scripts/build_gist_sync.py`（`sync_gist_plugin.js` 本次未改动主插件，构建前后 sha 都是 `b92619b7…`）：

| 项 | 值 |
| --- | --- |
| 组件版本 / 协议 | 1.0.0-rc4 / 1 |
| native arm64 sha256 | `22ad066357699bbe…` |
| native amd64 sha256 | `1d2f2a121ee2c2b6…` |
| 包 sha256 | `17e945fae65a3a5f…` |

随后 `verify_plugin.js` → `report_plugin.js` → `package_plugin.py` 依次通过，交付包重建为 394999 字节 / 39 个文件。

### 验证

| 命令 | 结果 |
| --- | --- |
| `node scripts/verify_plugin.js` | **852 passed / 0 failed / 12 not run**（新增契约 3 条 + shape 1 条） |
| `go test -run 'TestControlledTunStack|TestNormalization'` | PASS（含 60 组差分） |
| `node scripts/report_plugin.js` | install 脚本 95372 字节，较基线省 **25296**（阈值 25000） |
| `python3 scripts/package_plugin.py` | 交付包 394999 字节，内容逐字节校验通过 |

仍未运行：`real_templates`（需要 `MIHOMO_YAMLS` 语料），新加的 shape 校验可能误拦真实模板，有语料时必须补跑这一项。

Git 变更：`猫猫TProxy.js`、`gist-sync/native/normalize.go`、`gist-sync/native/normalize_test.go`、`tests/gist-sync/baseline-normalizer.js`、`tests/tproxy/controlled_keys.test.js`（新增）、`tests/tproxy/config_semantics.test.js`、`tproxy-yq.zip`、`reports/v9.0.0-{regression,size}.json`、`dist/` 交付包、已有 `WORKLOG.md` 追加本节。

## 2026-11-04：独立复核 3e0a8f9

受控键补 stack、参考实现同步和模板顶层容器校验均确认正确，本轮不改生产 JS、Go 或组件。安装脚本仍为 95372 字节、体积门槛余量 296 字节，没有为扩大余量改动安装逻辑。

确认并修复一个测试覆盖空档：原 `real_templates.test.js` 只经过读取、dump 和规范化，没有调用新增的 `assertTemplateShapeForWrite`，直接重跑原测试不能证明新校验不会误拦。现将真实原文与规范化输出都送入生产校验函数，严格比较校验前后字段；生命周期测试另从实际写入入口验证三种模板路径，错误覆写必须在暂存上传之前被拒绝，文件字节不变。

| 实际执行 | 结果 |
| --- | --- |
| JS 语法检查 | PASS |
| 现有 `scripts/verify_plugin.js` | 852 PASS / 0 FAIL / 12 NOT RUN；输出重定向到独立目录，保留已有工作区日志 |
| config_semantics/config_lifecycle/config_recovery/controlled_keys 四份配置测试 | 72 PASS / 0 FAIL / 0 SKIP |
| 四分片真实语料测试 | 97 PASS / 0 FAIL / 0 SKIP，93 份输入；新增 88 份可解析原文、74 份规范化模板的 shape 校验，0 误拦、0 字段变化 |
| 生命周期与字段 | 5002 个阶段、13626 处已解释差异、0 未解释差异；原有阶段与前轮逐字段报告完全一致。template.yaml、template.base.yaml、导入模板的错误输出均在上传暂存前失败，原文件不变 |
| Linux Mihomo 1.19.33 | 223 次实际检查；原始可加载的 69 份，模板输出及上传保留输出全部可加载。16 次未通过仍对应既有六份输入/资源/路径限制，具体错误断言全部匹配，没有新增失败 |
| `go test -json -run 'TestControlledTunStack\|TestNormalization' -count=1` | 92 个测试/子项 PASS，含 60 组差分，0 FAIL / SKIP |
| 独立重编 native | 相同 Go 1.24.4 和发布参数重编；ARM64 与当前包内二进制逐字节一致，AMD64 哈希也与发布值一致 |
| 包内清单 | 五个 Gist 成员哈希及嵌套清单一致；相对 806338d 仅 native 和两份清单变化，Service、Mihomo 核心及其他成员不变 |
| `python scripts/package_plugin.py` | PASS；重打包纳入两份修改后的测试，395236 字节 / 39 文件，逐字节校验通过；主插件哈希未变，沿用同源码的发布回归与体积输入 |

核心检查继续使用本地 Provider/规则资源。五份坏 YAML/非映射输入被拒绝，十三份 Smart-only 不记作标准核心通过，六份标准模板原有的引用/数据/路径限制详见前节。本轮没有替换设备插件，没有做新的 F50 现场测试；不冒用前轮设备结果作为当前 b92619b7 版本的实机通过证据。未操作电脑网卡、Sparkle、F50 网络模式或开机自启动。

主插件 SHA256 为 `b92619b77f014633a230edb5e5bfd8bdd3d5975574e73063e0f9743fc21ba613`，组件 SHA256 为 `17e945fae65a3a5f1ade64377a5703a6e89bce4d1ddda41e3a871f0a85292440`。报告位于 `reports/final-review-20261104/shape-review/`；summary.json 保存新增 162 次校验和全部核心结果，component.json 保存独立重编及包差异证据，TAP/Go JSONL 保存实际输出。

本轮修改：`tests/tproxy/real_templates.test.js`、`tests/tproxy/config_lifecycle.test.js`、本 WORKLOG、复查报告、重打的 dist 精简交付 ZIP 及其 delivery.json。没有需要新增生产修复的已知问题；此次必要优化是补齐测试入口，避免把未经过新校验的语料测试误当成通过证据。

## 2026-11-15：订阅自动更新与备用节点复核（issue #1 / #2）

两个 issue 当天由 `e03b04b`（新增调度与备用下载）、`02a0d9e`（修回滚与 CI）、`fa63015`（启动核心恢复调度）实现并关闭。本节记录逐项核对结果与本轮补修。

### 核对结论

| 目标 | 现状 | 处理 |
| --- | --- | --- |
| 订阅链接自动更新（issue #1） | 开关 + 1/6/12/24 小时间隔，HTTP Provider 走 `interval`，本地转换走后台任务 | 补齐“仅 http provider 时后台任务报错”的空转提示 |
| 备用节点（issue #2） | 单节点 YAML/分享链接，核心校验，直连失败回退，缓存保留 | 补“本次由备用节点完成”的提示；设置读取失败不再锁死订阅设置 |
| 四个模块展开记忆（issue #2） | `localStorage` 按标题记录 | 无需改动 |

发现的逻辑缺口：后台任务在只有 http provider 时返回 `subscription_no_local_sources`，而这个组合正是默认配置，用户会每 24 小时看到一条“失败”状态；下载类失败按整段间隔（最长 24 小时）才重试；设置文件缺失时守护进程按默认 `auto=true` 继续空转；Gist 设置损坏会连带阻断订阅调度启动；清空订阅时因选项区启用而跳过 `clearSubSourceFile()`，旧版 sidecar 不再清理；设置文件损坏会连带打不开订阅设置、也无法应用模板。

### 本轮修改

- `subscription.go`：`updateLocalSubscriptions` 区分 `subscription_core_managed`（http provider 由核心刷新）与真正无订阅；守护进程在设置文件缺失时退出；下载类失败改为 5 分钟重试；`saveSubscriptionSettings` 仅在仍需调度时保留开机钩子（Gist 设置不可读时不动现有钩子）。
- `daemon.go`/`main.go`：两个调度器互不阻塞，Gist 启动失败不再阻断订阅调度。
- `plugin-gist.js`：补 `subscription_core_managed`、`invalid_sync_interval`、`request_json_invalid`、`blocked_download_destination`、`download_incomplete`、`scheduler_start_unconfirmed` 文案，收起“手动订阅”旧措辞。
- `猫猫TProxy.js`：订阅设置与模板生成在设置读取失败时降级而非中断；清空订阅恢复走 `clearSubSourceFile()` 并继续保存选项；备用节点回退成功时提示；间隔说明与“最近检查”文案对齐实际机制。

### 验证

| 命令 | 结果 |
| --- | --- |
| `go test -race ./...`（含新增 2 项） | PASS |
| `node scripts/verify_plugin.js` | 879 passed / 0 failed / 12 not run |
| `node scripts/report_plugin.js` | install 脚本 95625 字节，较基线省 25043（阈值 25000） |
| `python3 scripts/package_plugin.py` | 交付包 405963 字节 / 41 文件，逐字节校验通过 |

主插件 SHA256 `96b2f0bfc71d258b5e0cc6e7fe54168aef78e82901ab8003e954bd8542a149da`，组件包 SHA256 `a2e1c0cbc70cd547d538444f1d68ac7626b8f2e8c4da1d66d423ae572efcaabc`。未做设备复验；安装脚本体积余量已降到 43 字节，后续新增 installer 文本需先腾出空间。

### F50 实机复验与补修

- 修复 Gist 设置损坏时，关闭订阅自动更新仍新增开机钩子的问题；原来有、没有钩子的两种情况均保持原样。
- 修复订阅设置异常返回 `null` 的问题，界面显示设置读取错误，不再误提示组件版本或数据格式不匹配。
- 清空订阅先保存选项，成功后才清理旧文件；备用节点校验失败时保留原订阅与旧文件。

实机通过 HTTP Provider 状态、缺失设置后退出、Gist 损坏时独立调度、备用核心回退、失败保留缓存、Provider PUT 重载及清空订阅的成功/失败流程。将失败检查时间设为 301 秒前，实际触发重试、通过备用核心下载，并确认核心加载的测试节点由 1 个更新为 2 个。浏览器隔离用例也覆盖保存失败不触发清理。

本地回归 879 passed / 0 failed / 12 not run；`go test -race ./...` 通过。安装脚本仍为 95625 字节。实机主插件 SHA256 `4b6d0611ec15df8ad8a37737c1cbff6005cbdd589f157e821e7344a8e90c0c91`，native SHA256 `7b7822dbfbf2918ae3a613940bf0015c45e34e71e552801946c5e23412f8924b`，组件包 SHA256 `ca43ef7984dd2f7753b5a110c21c8b82c3daa4e3156af97de32d91740393729e`。

测试初期 Tailscale MagicDNS 无法解析订阅域名，运营商 DNS 解析正常；安装与启动使用私有挂载命名空间中的独立 DNS。已恢复原 Gist 配置、来源标记和自动同步，保留期间新增的自定义 DNS 插件及其开机脚本改动，清理测试进程和网络规则。

### 从现有订阅选择备用节点

- 普通订阅的“备用节点”新增读取与选择入口，支持配置内节点、HTTP/file 缓存及 inline 节点；HTTP 未指定缓存路径时使用核心默认的 URL MD5 路径。
- 选择后通过原有校验流程保存为独立备用副本，继续保留手动填写；依赖其他代理的节点不列入候选，节点凭据不写入下拉选项。
- 定向测试 39 项通过，浏览器用例覆盖选择保存、空缓存、移动端布局和原有保存失败行为。F50 实机读取 13 个缓存节点并成功选择保存，390px 布局通过；运行配置和其他插件未改变，测试前设置及调度已恢复。本次无需更新 native 组件。

### 2026-12-12　安装下载和双栈运行稳定性

- 组件包按来源保存下载进度。每个源最多尝试 4 次，连接超时 30 秒，连续 90 秒低于 1 B/s 才按停滞处理。进度变化时延长页面端的等待时间。断点续传使用同一来源的强 ETag 或 Last-Modified。缺少校验标识、文件变更或服务端不支持续传时重新下载。ZIP 校验通过后才替换缓存，安装失败保留完整包供下次选择。
- 首次安装遇到可识别的网络故障，只有通过 verify-stopped 和 verify-clean 才允许保留组件并提示联网后再启动。旧环境升级仍走原回滚流程。无可用缓存且所有下载源都离线时，安装不能完成。
- Service 兼容补丁更新到 KANO_IPV6_DNS_SPLIT=14。只有 TProxy 双栈且配置了动态绕过后缀时才启动监听。使用 IPv6 地址事件与定期复查，监听不可用时每 30 秒检查。变化稳定后复用现有互斥和策略应用流程。读取失败保留原名单，自动应用失败恢复上次的名单。手动停止、切换模式或旧监听实例失效后停止更新。
- 统一 IPv6 NAT 探测。核心已启动后不因收尾超时重跑整个启动过程。面板连接失败仅重试本地请求。最近一次开机的等待、阶段、尝试和结果记录在 kano_policy_boot.log，诊断页面同时读取启动摘要和核心日志。
- Windows 本地定向测试共 132 项通过。下载与安装 63 项，IPv6 和启动 57 项，Service 迁移与脚本体积等 4 项，界面与网络设置 8 项。使用 Git Bash 和临时路径适配，下载故障由本机 HTTP 服务与 curl 模拟。安装、启动、迁移和恢复脚本通过 dash 语法检查。未在 F50 上安装或重启，未测试真实蜂窝换前缀或长期运行。

### 2026-12-13　安装、分流与实机验收

- 安装预检暂存 Service 补丁，激活前核对 SHA-256。补丁被改动时保留旧环境，启动失败时验证回滚。Service 补丁更新至 15，加入 DNS 端口归属、UDP/TCP 查询、接管规则检查及运行监控。后置规则按顺序插入首条 MATCH 或 FINAL 之前。
- 发布包使用 Mihomo v1.19.34。两份初始模板均为 56 条规则的分享版，Apple 默认直连，Apple TV+ 优先走 Streaming。升级保留用户模板和运行配置。
- Debian 隔离网络回归 954 项通过，11 项依赖外部模板样本未执行。Go 竞态测试通过。最终核心包通过 7 项发布一致性测试。
- F50 两阶段升级完成，Service 与发布包一致。配置、模板、策略和绕过名单与备份一致。旧监听退出，新监听运行。TProxy 校验通过，64 条规则、55 个规则提供者，诊断页面显示本机 UDP/TCP 和 IPv4 DNS 接管正常。设备无 IPv6 NAT，保留 IPv4 接管。电脑查询 F50 53、1053 和下游路由器 53 的 UDP/TCP A、AAAA 共 12 项通过。
- 未在实机强制断网、切换蜂窝前缀、重启整机或长时间观测。

### 2026-12-24　Issue #4

- 上传配置在 start/restart/boot 预取 HTTP provider 失败时，仅对有可读、非空且经核心节点校验的缓存临时使用 file provider。启动后恢复原 HTTP 定义、更新间隔和其他配置；无效或缺失缓存仍报原错误。Service 兼容补丁更新到 26，组件包构建同步更新。
- 顶部快速栏两个动态按钮纳入初始化事件绑定，修复“导入本地组件包”等按钮无响应。
- 回归覆盖 HTTP 403/503、超时、无效或缺失缓存、多 provider 失败、配置恢复与实际按钮点击。发布版 ARM64 控制器通过 QEMU 隔离网络验证，Mihomo v1.19.35 Linux 核心验证节点和恢复配置。未进行 F50 实机启动或网络接管。
- 复核修正（Service 27）：按 provider 的过滤、排除与覆写规则验证 YAML 缓存。包内转换器可识别的分享链接及 Base64 分享链接只转换临时副本。过滤后无节点仍失败。新增重复名称、过滤、锚点和分享链接回归；CI 显式向该测试传入核心路径。

### IPv6 运行监测与绕过保留

- 双栈且存在 IPv6 默认路由时，运行监听补查 IPv6 接管入口、受管策略规则与路由；system/mixed TUN 同时检查已有地址对应的受管回程路由是否存在。IPv6 NAT 表不存在或无法读取时不触发 DNS 修复。明确缺失时沿用原租约、故障复查和限频策略应用，不重启核心。Service DNS 兼容段更新至 16，构建同步。
- 动态绕过地址按集合去重排序，前缀或临时地址的枚举次序变化不再重复下发策略。固定 IPv6 SNAT 映射随完整组件升级保留，并纳入可选配置包；旧包缺失映射时保留设备现有文件。
- 新增隔离回归覆盖 IPv6 单栈故障、无 IPv6 WAN、NAT 不可用、TUN 回程、集合变化和映射保存/恢复。当前定向 412 通过、0 失败、10 跳过；静态契约 103 通过。未在 F50 实机改动网络或验证公网下游 IPv6、RA/PD、蜂窝换前缀及长期运行。

- 二次复核：按字段读取 fwmark 路由规则，兼容真实 iproute2 的制表符；system/mixed TUN 对每个当前 IPv6 前缀复用精确回程路由校验。未配置前缀或读取失败不误报，不修改原网络策略。Service TUN 回程兼容段更新至 5，DNS/IPv6 兼容段至 17，组件构建同步。
- 固定回归核心从 v1.19.31 对齐组件内 v1.19.35（官方发布 SHA-256），加入包内版本一致性检查；候选 v1.19.36 单独兼容验证，不变更组件内核。两版各 155 项通过、0 失败、10 跳过，均包含实际 ARM64 Controller 的 QEMU 禁网 HTTP provider 缓存验证；静态契约 103/103，定向 Service 迁移 3/3，打包版本一致性 1/1。

### 2026-12-31 18:08 (UTC+8) | 第一批加固改动
- **执行者**：Codex
- **提出方与背景**：用户要求按仓库约束修复发布/回归盲区、统一 Service 补丁门槛、增加源码哨兵并加固 Go 组件。
- **做了什么**：整理 `build_helper.py` 与发布流水线、补齐伴生插件回归、改用 acorn 校验压缩插件、统一 Service 版本标记、迁移源码切片哨兵、加固原生下载/原子写入/控制器地址解析，并同步文档与 `.gitignore`。
- **怎么实现**：发布构建先确保组件包存在，再注入 ARM64 helper 并单次刷新 GistSync；Service 版本由源码常量生成，版本门槛提取数字比较；Go 侧缓存 CA 根证书并采用随机独占临时文件与目录同步。
- **验证结果**：PASS：主插件回归 103/103、`verify_plugin.js` 996 通过/0 失败/12 跳过、伴生插件 35/35 与 25/25、核心定向用例 2/8/65/64、Go 两套测试及压缩发布校验；SKIPPED：Python 同步测试因 WSL 缺少 `requests` 且无 pip 未能运行，未做 F50 实机验证。
