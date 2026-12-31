# GistSync 维护与复测

Gist 逻辑和界面分别维护在 [plugin-gist.js](../gist-sync/plugin-gist.js) 和 [ui-gist.js](../gist-sync/ui-gist.js)。[主插件入口](../src/plugin/index.js) 直接引用这两份片段。`scripts/build_gist_sync.py` 调用 `scripts/sync_gist_plugin.js`，先通过共享构建器生成 `猫猫TProxy.js`，再从同一份源码派生 `Clash.ConfigCommit` 和 `profiles.json`。Go 同步程序的版本号由 `gist-sync/release.json` 注入。

Windows 需要 Node.js、Python 3、Go 1.23 或更新版本，以及 Debian WSL。CI 使用 Go 1.27.0 构建和测试。测试还需要 WSL 的 Python、Node、OpenSSL、iproute2、BusyBox、libarchive-tools 和 dpkg-deb。测试工具按 `gist-sync/test-tools.json` 校验；QEMU 只解出一个可执行文件，不安装系统服务或注册 binfmt。

```powershell
$env:PYTHONUTF8='1'
npm install --no-package-lock
py -3 scripts/build_gist_sync.py
py -3 scripts/verify_gist_sync.py --clean
```

仅修改界面时可用 `py -3 scripts/verify_gist_sync.py --revision --browser`。它重新构建、检查界面和组件包，并要求程序哈希与已通过的集成测试一致；不会把沿用的测试写成重新执行。

第二条从空的 `build/gist-sync` 重建并记录测试命令、标准输出、错误输出和退出码。不会删除 `.cache`、用户配置或历史证据。结果在 `reports/gist-sync/`。当前构建的 GistSync 交付包使用：

```powershell
py -3 scripts/package_gist_sync.py
```

`build_helper.py` 和 `build_gist_sync.py` 共用完整构建流程。先准备 `tproxy-yq.zip`，再按架构各编译一次合并程序，最后一次写回 ZIP。包内 `Tools/kano-f50-helper` 转发到同目录的 `kano-gist-sync`，两个文件须一起安装。`build_helper.py` 另保留 `dist/kano-f50-helper-linux-arm64`，传入 `--skip-package` 时仅构建这个可独立执行的文件。使用该文件时保留原文件名或命名为 `kano-f50-helper`。

`refresh_package_service.py` 负责把已刷新的独立 Service 文件写回 ZIP，`refresh_package_service.js` 从主插件生成该文件。完整构建移除 `Scripts/clashctl_armv7`，沿用基础包中的 `Scripts/clashctl_arm64`、Mihomo、yq、Zashboard 和订阅转换器。旧安装的 ARMv7 清理与恢复分支仍保留。

`tests/gist-sync/expected-contracts.json` 固定新增功能造成的 Shell 输出变化；未变输出仍逐字比较历史基线。`snapshot_gist_contracts.js` 是维护者审查变更时手动使用的更新工具，验证流程不会自动刷新预期值。网络、文件事务及 UI 行为另有执行测试，快照不能代替这些测试。

## 安装与升级

将配套 JS 导入宿主，再在原组件管理中导入完整 ZIP。Gist 页面提供“测试”“保存设置”“同步”：测试不保存，保存不应用配置，同步使用已保存的设置；维护操作收在“更多”中。原组件检查在替换旧安装前完成；升级保留 `Tools/gist-sync` 中的设置和私钥，清理任务、运行态和临时工作目录。成功安装与事务收尾分别报告；收尾失败时保留恢复线索。

「在线安装/更新」按 GitCode、Gitee、GitHub 的顺序下载 `tproxy-yq.zip`，首个成功来源即停止，全部失败时保留各来源原因。也可导入完整 ZIP。旧包不含 GistSync 时保留已安装的运行时及其依赖。首次安装旧包仍可使用原有功能，Gist 需更新完整包。

## 内置 age

`kano-gist-sync` 通过 Go 模块 `filippo.io/age` 支持标准 X25519 备份。组件清单中的 `age_included` 和 `age_builtin` 均为真。ZIP 保留库许可证 `Tools/age.LICENSE`，移除独立的 `Tools/age` 程序。

| 命令 | 标准输入 | 成功输出 |
| --- | --- | --- |
| `kano-gist-sync age version` | 无 | age 库版本 |
| `kano-gist-sync age encrypt [--armor] <recipient>` | 明文 | 默认二进制密文，指定 `--armor` 时为 ASCII 装甲 |
| `kano-gist-sync age decrypt` | 首行为私钥，换行符 LF 后紧接二进制或装甲密文 | 完整认证成功后输出明文 |

命令无需 root，成功退出 0，处理失败退出 1，参数错误退出 2。命令行备份明文上限 64 MiB。Gist 同步仍使用 8 MiB 配置上限，直接在进程内解密。

Gist 配置应用后，订阅设置会读取其中的订阅和内置节点；手动链接仍保存在原 `Proxy/subscription_urls.txt`。每次手动或后台同步从最新 Gist 重新合并，按 URL 去重，保留 Gist 规则及策略组；删除、禁用手动链接不会删除 Gist 原有来源。手动订阅使用 HTTP Provider，核心运行时确认实际节点加载；失败进入原事务回滚。不同 URL 的订阅可能包含相同节点，不跨来源删除节点。

Gist 托管期间，「更新订阅」先更新机场链接（按当前 config.yaml 重新下载节点来源），再同步 Gist 链接内容，两类来源在同一次更新里一起刷新。Gist 同步在该入口只触发一次，不合并手动链接——手动链接并入 Gist 仍由“保存并更新”负责；Gist 页面「同步」按钮保留给单独拉取配置的场景。

## 私钥与错误处理

Gist 私钥不调用 `upload_img`。含新私钥或订阅凭据的请求使用设备一次性公钥加密，不含凭据的控制操作复用普通任务入口。RSA 封装优先使用 WebCrypto，F50 HTTP 宿主保留原传输实现。设备通过已有 root shell 接口接收密文，校验认证码、用途、有效期并消费请求钥匙。任务派发使用匿名管道，解密不创建私钥文件。

用户保存设置时，为支持重启后自动同步，程序在 `Tools/gist-sync` 下生成本机保护密钥 `identity.key`，用 AES-GCM 加密私钥，写入 `sources/<generation>/identity.enc`。目录权限 0700，两个文件权限 0600。两者同时被读走时无法保护私钥。旧版 `identity.txt` 仍可读取，重新保存设置后迁移并清理。删除设置时同步清理保护密钥和凭据。

HTTP 宿主缺乏可验证的页面完整性，受控宿主、同源脚本或设备 root 仍可取得输入或明文。加密请求不能解决主动篡改页面的问题，不能宣称私钥绝对安全。未审计到宿主服务端所有日志代码；只验证本功能不经图片上传、普通任务回执及日志不含私钥。

`invalid_response` 的可复现链路是：旧设备缺少同步程序，Shell 的非 JSON 错误或空响应落入前端通用解析失败。请求先检查同步程序和权限，再读取带随机边界及退出码的命令结果；状态与版本响应检查协议。不会在每次状态查询或恢复前重复探测版本、检查全部配套文件。真实宿主的组件缺失路径另有 DEVICE 证据。

`invalid_gist_url` 已在旧 F50 页面复现：空链接仍提交 test 任务。精简界面在提交前拦截空链接及错误格式，清理粘贴内容两端的不可见字符。填写链接和私钥后先保存设置，再点击同步更新 YAML；启用自动同步后按间隔继续更新。

生产下载器拒绝内网及 Fake-IP 地址。电脑 WSL 的原生下载曾被 Fake-IP 检查阻止，失败记录保留。F50 的正式 ARM64 程序已成功下载同一真实 Gist，密文 SHA 与电脑下载一致；独立错误私钥得到解密失败，配置未写入。没有放开地址限制或 TLS 校验，随后使用设备已保存的私钥完成真实 Gist 解密、YAML 和 Mihomo 校验，未应用生产配置。

## 证据边界

- STATIC：语法、包内文件、架构、清单、哈希及原组件保留检查。
- UNIT：Go 单元测试，含可控 HTTP、进程和错误注入；这些不是外网或设备证据。
- MOCK：原组件安装/恢复测试中的设备替身、普通浏览器中的模拟设备接口。QEMU 执行原 ARM64 控制器，但网络输入仍是夹具。
- INTEGRATION：生产 AMD64 同步程序、真实 age/yq/Mihomo、本地 TLS 服务、真实文件/进程/HTTP。挂载、PID 和网络命名空间隔离；服务适配器仅测试 Off 和核心 API，不实现 F50 防火墙。断电测试通过仅在测试二进制启用的挂起点执行 SIGKILL；正常链路使用正式构建二进制。
- LIVE：用户授权 Raw URL 的真实外网请求；设备保存的私钥完成真实 Gist 解密验证，没有导出私钥。
- DEVICE：F50 完整备份、用户授权后的完整包升级、实际程序执行、核心 API、配置及来源哈希、宿主 JS 保存回读，以及真实 Raw 下载和错误密钥验证。升级前后保持 TProxy。

调度集成测试让持久化期限到期，实际运行独立后台进程，验证保存、关闭自动同步和 boot 入口。没有实际等待 24 小时，没有重启真实设备。长时间网络恢复、Android WebView 及 TProxy/TUN/Off 数据流量仍未验证。

## F50 升级记录

用户已允许备份后安装升级，暂不切换模式。完整备份及原宿主 JS 留在设备 root 专用目录，指针为 `/data/local/tmp/maomao-rc4-backup.path`。实际安装和收尾均成功，配置、来源及策略文件与备份哈希一致，核心 API 返回 200。首次状态目录缺失的初始化问题已修复，当前配置指纹不再为空。

没有覆盖生产配置、切换模式或重启设备。已通过设备保存的私钥进行真实 Gist 只读解密校验，没有将私钥写入命令行、日志或仓库。网络模式回归和真实重启需另行授权。
