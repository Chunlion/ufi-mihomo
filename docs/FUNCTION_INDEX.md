# 功能索引

开发与 AI 审查先在 [src/plugin/](../src/plugin/) 按符号定位。[猫猫TProxy.js](../猫猫TProxy.js) 是构建器生成的可读合并版。组件关系、运行目录和事务边界见 [架构](ARCHITECTURE.md)、[网络模型](NETWORK_MODEL.md)、[恢复与事务](RECOVERY_AND_TRANSACTION.md)。

## 主插件入口

[index.js](../src/plugin/index.js) 保留宿主 IIFE 和装配顺序，以整文件 `// @include 文件名` 连续拼装各模块。`// @f50-section` 哨兵随合并版保留，供脚本和测试取用。

| 模块 | 查找内容 |
| --- | --- |
| [constants.js](../src/plugin/constants.js) | 端口、兼容版本、Service 补丁版本、固定 Profiles |
| [shell/](../src/plugin/shell/) | `lease` 的租约和回执，`preflight` 与 `install` 的下载、安装和预检，`boot`、`transaction`、`recovery` 的启动、提交和恢复 |
| [shell/network.js](../src/plugin/shell/network.js)、[service-patch.js](../src/plugin/shell/service-patch.js)、[tun6.js](../src/plugin/shell/tun6.js)、[ipv6-dns.js](../src/plugin/shell/ipv6-dns.js) | 网络归属清理、Service 与 curl 补丁、TUN 回程和 DNS 监控 |
| [ui/](../src/plugin/ui/) | `panel-bootstrap` 的样式与面板挂载，`panel-status`、`panel-actions`、`dialogs`、`settings-diagnostics` 的状态和交互，`policy-dialog` 的网络设置，`settings` 的订阅保存，`subscriptions` 的订阅编辑 |
| [Gist 逻辑](../gist-sync/plugin-gist.js) 和 [Gist 界面](../gist-sync/ui-gist.js) | 装配器与独立 Gist 测试直接读取同一份源码 |
| [core/](../src/plugin/core/) | `device` 的设备路径和控制器访问，`diagnostics` 的健康检查与诊断，`operations` 的安装和服务操作，`files` 的文件管理 |
| [private-route.js](../src/plugin/core/private-route.js) | 私网路由配置、应用和恢复 |
| [template.js](../src/plugin/core/template.js)、[yaml.js](../src/plugin/core/yaml.js)、[overrides.js](../src/plugin/core/overrides.js)、[runtime-config.js](../src/plugin/core/runtime-config.js) | 模板构造、YAML 处理、规则与 DNS 覆写、运行配置生成和清理 |
| [subscription-sources.js](../src/plugin/core/subscription-sources.js)、[provider-updates.js](../src/plugin/core/provider-updates.js)、[legacy-sources.js](../src/plugin/core/legacy-sources.js) | 订阅模式、请求头和来源管理，Provider 更新与旧订阅来源迁移 |
| [file-transaction.js](../src/plugin/core/file-transaction.js)、[rollback.js](../src/plugin/core/rollback.js)、[backup.js](../src/plugin/core/backup.js) | 文件快照与事务、配置回滚、备份包导入和导出 |

定向测试位于 [tests/tproxy](../tests/tproxy)。[plugin_source.js](../tests/tproxy/plugin_source.js) 用 Acorn 按声明名、赋值目标和事件绑定提取 VM 所需语句，整段代码复用已有的 `@f50-section` 哨兵。[optimization_harness.js](../tests/tproxy/optimization_harness.js) 的 `code` 支持当前插件和历史基线。提取规则的定向测试见 [plugin_source.test.js](../tests/tproxy/plugin_source.test.js)。

| 功能 | 搜索符号 | 输入、状态或输出 | 定向测试 |
| --- | --- | --- | --- |
| 页面、状态和诊断 | `readStatusSnapshot`、`readBinarySnapshot`、`showStatusDiagnostic`、`f50Diagnostic`、`parseBootIntegrationResult` | 核心进程、API、配置、接管与开机自启快照；未知状态不折叠为正常或未配置 | `diagnostic_degrade.test.js`、`menu_error_feedback.test.js`、`ui_interaction.test.js` |
| 下载、安装、升级 | `installF50PackageFromNetwork`、`installF50PackageAtDevicePath`、`buildF50InstallScript`、`f50InstallReport` | 组件 ZIP、空间预检、保留新版 Mihomo、节点类型兼容性提示与回滚 | `download_archive.test.js`、`optimization_install.test.js`、`diagnostic_degrade.test.js`、`release_consistency.test.js` |
| Shell 超时与退出码 | [buildF50ShellBase](../src/plugin/shell/lease.js) 中的 `f50_limit` | 探测设备 timeout 是否透传非零退出码，必要时改用子进程计时 | `yaml_bridge.test.js` |
| 启停、开机、卸载与恢复 | `buildF50StartScript`、`buildF50ServiceLeaseGate`、`buildF50EmergencyScript`、`performF50Uninstall` | 操作租约、任务回执、`Policy/stopped`、受管资源最终复查 | `reliability.test.js`、`optimization_network.test.js` |
| 配置、模板、覆写及备份 | `prepareTemplateFromBase`、`commitStagedYaml`、`applyUiRuleOverridesToConfig`、`restoreConfigPackageFromFile` | 基础模板、来源标记、运行 YAML、覆写文件及配置包 | `config_semantics.test.js`、`config_package.test.js`、`reliability.test.js` |
| 订阅来源、更新、回退 | `readSubscriptionFile`、`saveSubSources`、`updateSubProviders`、`switchHttpProviderToLocal`、`f50_prepare_cached_providers` | 订阅设置、HTTP/file Provider 与节点缓存；有可用缓存才回退，保留原 HTTP 定义 | `optimization_subscription.test.js`、`config_recovery.test.js`、`http_subscription.test.js` |
| TProxy、TUN 与私网策略 | `kprSaveNetworkState`、`buildF50NetworkHelpers`、`buildF50Tun6CompatFunctions`、`applyPolicyToolsRules` | `Policy/options.conf`、运行 YAML、受管规则、策略路由和设备绕过 | `optimization_network.test.js`、`tun_stack.test.js`、`ipv6_dns.test.js` |
| DNS、IPv6 监测与绕过 | `buildF50Ipv6DnsCompatFunctions`、`f50_watch_tick`、`f50_watch_ipv6_reason`、`f50_tun6_verify_route`、`f50_expand_ipv6_bypass_suffixes` | DNS 监听与接管、IPv6 默认路由、1776/1777 删除事件与 3 秒复查、动态后缀和固定 SNAT 映射 | `ipv6_dns.test.js`、`config_package.test.js` |
| Zashboard 面板 | `ensureZashboardPanelReady`、`buildPanelUrl`、`refreshPanel` | 本地控制 API、面板资源与地址缓存 | `panel_open.test.js` |
| Gist 与加密同步 | `f50GistDispatch`、`f50GistManaged`、`f50GistUpdateSources` | 加密请求、Gist 设置、订阅状态；[原生实现](../gist-sync/native/) | `gist_sources.test.js`、原生 Go 测试 |
| 内置 age 与凭据 | [ageCLI、decryptAge](../gist-sync/native/age.go)、[saveIdentity、identity](../gist-sync/native/identity.go) | 解密走内存。仅保存设置时写入 `Tools/gist-sync/identity.key` 与 `sources/<generation>/identity.enc`，旧版明文在重新保存后迁移 | [real_age_test.go](../gist-sync/native/real_age_test.go)、[arm64-components.py](../tests/gist-sync/arm64-components.py)、`optimization_install.test.js` |
| Gist 激活回滚 | [rollback](../gist-sync/native/transaction.go)、[buildF50YamlCommitBody](../src/plugin/shell/transaction.js) | 从激活快照原样恢复配置和来源，字节校验失败时保留事务记录 | [rollback_bytes_test.go](../gist-sync/native/rollback_bytes_test.go)、[integration.py](../tests/gist-sync/integration.py) |

Service 的兼容脚本由 `buildF50OriginalServicePatchScript` 等生成，[refresh_package_service.js](../scripts/refresh_package_service.js) 同步到包内 `Scripts/Clash.Service`。浏览器发起的操作和设备开机直接运行 Service 是两条入口。Controller（clashctl）完整源码不在仓库，[patch_controller_http.js](../scripts/patch_controller_http.js) 仅负责既有 HTTP 兼容补丁。Mihomo 是实际代理核心。

[build_gist_sync.py](../scripts/build_gist_sync.py) 打包合并后的 Go 程序、[helper 转发脚本](../binary-helper/kano-f50-helper) 和 ARM64 控制器。[Go 入口](../gist-sync/native/main.go) 分发 GistSync 与 [辅助命令](../binary-helper/helper/helper.go)。分发、包成员及转发回归分别见 [multicall_test.go](../gist-sync/native/multicall_test.go)、[package-check.py](../tests/gist-sync/package-check.py) 和 [release_consistency.test.js](../tests/tproxy/release_consistency.test.js)。

[sync_gist_plugin.js](../scripts/sync_gist_plugin.js) 与 [refresh_package_service.js](../scripts/refresh_package_service.js) 通过 [Acorn 声明选择器](../tests/tproxy/plugin_source.js) 生成事务脚本、固定配置和 Service 补丁。[build_components.test.js](../tests/tproxy/build_components.test.js) 检查重排后的产物和 helper 的路径解析。

[开机自启修复.js](../开机自启修复.js)、[USB网络模式切换插件.js](../USB网络模式切换插件.js) 是独立插件，不属于主插件卸载范围。

## 源码与压缩发行

- 在仓库根目录执行 `npm install --no-package-lock` 安装开发依赖。修改模块后运行 `node scripts/build_plugin.js`，将根目录可读版与模块一同提交。`node scripts/build_plugin.js --check` 只读比对，回归和发布工作流均在组件构建前执行此检查。
- `npm run build:plugin` 依次运行拼装和 `node scripts/compact_plugin.js --release`，生成 `dist/猫猫TProxy.js`。正式 Release 资产名为 `TProxy.js`，不提交 `dist/`。
- [组件构建](../scripts/build_gist_sync.py) 从 [test-tools.json](../gist-sync/test-tools.json) 读取共用的 Mihomo 版本。升级时同步更新 Linux 测试包和 Android arm64-v8 的来源及摘要。[package-check.py](../tests/gist-sync/package-check.py) 核对包内实际核心、版本文件及组件清单。
- `npm run test:fast` 覆盖压缩、发行一致性和伴生插件，`npm run test:full` 覆盖主插件、伴生插件、Go 与镜像同步。功能入口、状态职责或覆盖测试变化时同步更新本索引。
- [Regression 工作流](../.github/workflows/regression.yml) 在隔离网络中执行 [`node scripts/verify_plugin.js --ci`](../scripts/verify_plugin.js)。先运行 `real_templates.test.js` 的 8 个分片生成离线配置，再由 `config_lifecycle.test.js` 和 `config_recovery.test.js` 验证生命周期、ARM64 控制器与恢复流程。主插件有未运行项时 CI 失败。
- 修改后按 [回归测试](REGRESSION_TESTS.md) 运行定向用例；涉及发行时通过完整 Regression CI、`compact.test.js` 与组件一致性检查。[Release assets](../.github/workflows/release-assets.yml) 从对应提交构建压缩插件和 `tproxy-yq.zip`，验证附件与 SHA-256 后发布。不改变控制器协议或密钥约定。

## 验证边界

2026-12-31 F50 TProxy 实测，旧包在校验 `naive` 节点时失败并回滚。换用内置 Mihomo v1.19.36 的组件包后，安装事务完成，核心、API、面板和策略验证通过。配置、来源、策略与模板逐字节保持不变。未验证单节点转发、重启和模式切换。

2026-12-26 F50 双栈 TProxy 实测，Service 兼容段 v19 在删除 IPv6 1776 规则后约 6.1 秒恢复该规则，约 7.4 秒释放操作锁。核心 PID 未变，未触发兜底。此次未测 TUN。

2026-12-25 [正式回归](https://github.com/Chunlion/ufi-mihomo/actions/runs/51759456892) 以实际发布的 Mihomo v1.19.35 为基线，993 通过、0 失败、12 跳过。HTTP Provider 缓存回退和快捷导入已通过 F50 实机验收；IPv6 运行恢复、映射保留和旧 Service 迁移通过隔离回归。公网下游 IPv6、蜂窝前缀切换及长期运行仍需要独立实机验证。
