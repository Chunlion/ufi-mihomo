# F50 设备实机测试

交接文档。目标读者是没有本轮会话上下文的人或智能体。只读本文即可执行设备测试，不需要读历史报告。

## 一句话

没有 adb 路径。设备测试 = 本机 Tabbit CLI 驱动一个真实 Chromium，打开 F50 的 UFI-TOOLS 管理页 `http://192.168.0.1:2333/`，在页面上下文里调用该页注入的 root shell 函数 `runShellWithRoot(cmd, timeoutMs)`，脚本位于 [tests/gist-sync](../tests/gist-sync)。

## 前置条件

| 项 | 要求 |
| --- | --- |
| 网络 | 本机能打开 `http://192.168.0.1:2333/`（F50 的 Wi-Fi 或 USB 网络模式） |
| 设备 | Android 13 / ARM64，已装插件，管理页有 `runShellWithRoot`（root shell 接口） |
| 驱动 | `%LOCALAPPDATA%\Tabbit\LocalAgent\bin\tabbit-cli.exe` |
| 产物 | 先构建，`dist/` 与 `build/gist-sync/` 必须存在；构建流程见 [gist-sync](gist-sync.md) |
| 授权 | 安装/升级属于改动设备，需要用户明确同意；模式切换、重启、长时间同步另行授权 |

## 连接握手

每个脚本开头都是这两行，失败即认为未连接：

```js
await page.goto('http://192.168.0.1:2333/', {waitUntil:'domcontentloaded'});
await page.waitForFunction(() => typeof runShellWithRoot === 'function');
```

`waitForFunction` 超时 = 页面没打开、插件没加载、或管理页版本不含该接口。不要用等待时间加长来掩盖。

调用形式：

```bash
"%LOCALAPPDATA%\Tabbit\LocalAgent\bin\tabbit-cli.exe" nodejs \
  --task "<任务名，仅作标识>" --request-id <唯一 id> --timeout-ms 180000
```

脚本按 Node 模块运行，可用 `page`、`pages()`、`usePage()`、`expect()`、`assert`、`import('node:fs/promises')`。用 `--timeout-ms` 覆盖脚本内最长等待（安装类给 150000 以上）。

已有页面时不要重复 `goto`，用 `pages().find(p => p.url() === 'http://192.168.0.1:2333/')` + `usePage(host)` 复用，避免打断正在进行的 UI 状态。

## 三条通道

### A. 纯 shell（探查、备份、校验）

`runShellWithRoot` 直接跑 `set -e` 脚本，判据是结尾哨兵字符串。

| 脚本 | 哨兵 | 产物 |
| --- | --- | --- |
| `device-inspect.js` | `DEVICE_INSPECT_DONE=1` | 架构/Android/控制器版本/模式/配置哈希/核心 PID/`/data` 空间/age 与同步程序版本 |
| `device-backup.js` | `DEVICE_BACKUP_VERIFIED=1` + `BACKUP_EXIT=0` | `/data/local/tmp/maomao-rc4-backup-<UTC>/`，指针 `/data/local/tmp/maomao-rc4-backup.path` |
| `device-postcheck.js` | `DEVICE_POSTCHECK_OK=1` + `POSTCHECK_EXIT=0` | `reports/gist-sync/device-postcheck.json` |

`device-postcheck.js` 会核对组件清单哈希、跑 `age --version` 与 `kano-gist-sync version`、要求核心 PID 恰好 1 个、锁文件不存在、Controller `/version` 返回 200，并用 `sha256sum -c` 对比备份时的关键文件哈希。

### B. 插件 API（业务逻辑，绕开 UI）

在页面里用主插件源码重建 API，然后直接调 `status` / `apply` / `test` / `job`：

```js
const api = new Function('hostRunShellWithRoot','shellQuote','CryptoJS',
  pluginGistSource + '\nreturn {exec:f50GistExec,dispatch:f50GistDispatch};'
)(runShellWithRoot, v => "'" + String(v).replace(/'/g, "'\\''") + "'", CryptoJS);
```

| 脚本 | 用途 |
| --- | --- |
| `host-bridge.js` | 只读连通性与组件状态，接受 `components_missing` 或 `1.0.0-rc4 / protocol 1 / ageReady` |
| `device-saved-test.js` | 用设备已保存的私钥做真实 Gist 只读校验，断言 `test_passed` + `written:false` + 前后指纹一致 |
| `device-live-test.js` | 负向测试：喂错误私钥，断言 `age_decrypt_failed`、`downloaded:true`、`written:false`、密文哈希匹配、指纹不变 |

`device-live-test.js` 在 `finally` 里删除本地私钥副本和 `.cache/gist-sync/device-live-input.json`，这是设计行为。

### C. UI 交互（真实点击）

| 脚本 | 覆盖 |
| --- | --- |
| `device-upload.js` | 建隐藏 file input，`POST ${KANO_baseURL}/upload_img`，返回路径必须在 `/data/data/com.minikano.f50_sms/files/` 下且不含 `..` / `://`，写 `build/gist-sync/device-upload.json` |
| `device-input.js` | Gist 对话框：空链接与错误格式在本地拦截且不产生新任务、状态下拉四项、暗色主题配色、关闭重开保留链接清空私钥 |
| `device-ui.js` | Gist 页面主流程 |
| `device-plugin-*.js` | 宿主插件上传、保存、回读校验 |

## 标准执行顺序

安装/升级场景，顺序不可乱（每一步的产物是下一步的输入）：

1. `python3 scripts/build_gist_sync.py` 完成构建，得到 `dist/gist-sync/tproxy-yq-gistsync-full.zip`；再 `node scripts/gist_device_scripts.js` 之外的步骤都依赖它
2. `device-inspect.js` — 记录基线，条件异常立即停止
3. `device-backup.js` — 备份并复核哈希，含 iptables/ip rule/route
4. `device-upload.js` — 上传 ZIP，生成 `build/gist-sync/device-upload.json`
5. `node scripts/gist_device_scripts.js` — 生成 `build/gist-sync/device-scripts.json`（installer / wrapper / lease 的精确 shell）
6. `device-install.js` — 用原组件管理的安装器安装；断言 `KANO_INSTALL_OK=1` 与 `F50_INSTALL_TRANSACTION_STATE=complete`，`finally` 释放设备租约，租约未确认就不得重试
7. `device-postcheck.js` — 组件、核心、配置哈希、API 全部复核
8. 按需跑 B/C 通道验证功能，不改生产配置
9. 失败时按事务报告中的备份路径恢复；不反复覆盖安装

**不切换 TProxy/TUN/Off 模式，不重启设备**，除非用户单独授权。

## 状态保护

- **设备空闲检查**：`[ ! -e /dev/kano_tproxy_operation.lock ] && echo DEVICE_IDLE=1`，轮询 20s。有锁时任何写入脚本都必须停。
- **配置指纹非空**：`status` 返回 `fingerprintError`，或 `currentFingerprint` 缺 `config`/`policy`/`source` 任一项 → 中止。空指纹说明初始化没跑完，后续哈希对比全部无效。
- **用户已有的私钥不覆盖**。设备已存私钥时只用 `test`（只读），不 `apply`。
- **私钥与订阅链接不进命令行、日志、仓库**。安装器内建 `f50_redact`；`device-redaction.js` 是它的测试。

## 证据分级

结论标签不能越级：

| 级别 | 含义 |
| --- | --- |
| STATIC | 语法、包内文件、架构、哈希 |
| UNIT | Go 单元测试、错误注入 |
| MOCK | 模拟设备 API、QEMU 跑 ARM64 控制器（网络输入是夹具） |
| INTEGRATION | 正式 AMD64 程序 + 真实 age/yq/Mihomo + 本地 TLS + 真实文件进程 |
| LIVE | 真实外网请求 |
| DEVICE | 真实 F50 上的实际执行 |

普通桌面浏览器 + 模拟设备 API 只能算 MOCK。QEMU 不算 DEVICE。没跑的项目写"未验证"，不用历史 PASS 或版本号补。

## 已知坑

- 页面没有 `runShellWithRoot` 就什么都做不了，先确认管理页本身可用，别改脚本去兜底。
- `device-install.js` 依赖 `device-scripts.json`，后者依赖 `device-upload.json`。缺文件会在 `fs.readFileSync` 直接抛。
- 安装租约释放不确定时报错「Device lease release unconfirmed」，此时**看回执再决定**，不要直接重跑安装。
- `page.locator('#PluginModal')`、`#mm_gist_sync_dialog` 等选择器是管理页真实结构，插件 UI 改动后要同步。
- 设备端 shell 是 BusyBox ash，别用 bash 特性（`[[ ]]`、数组、`local -n`）。
- 后端 `/data` 空间不足时安装会失败，`device-inspect.js` 已记录 `DATA_AVAILABLE_KB`。

## 不要做的事

- 不用桌面浏览器替代 Android WebView 后声称设备通过。
- 不为了让测试变绿而放宽断言、删用例、跳过设备检查。
- 不在未授权情况下切网络模式、重启设备、覆盖生产配置或用户私钥。
- 不把设备备份目录、私钥、订阅链接写进提交。
