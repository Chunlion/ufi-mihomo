# 本地 F50 配置

- 保留固定默认控制密钥 `123456`；用户明确禁止改为随机密钥，不得在安装、启动、配置补全或迁移时自动生成或轮换密钥。
- F50 专用配置位于 `../Clash_Rule-Set/F50.yaml`；猫猫TProxy 的端口或接管约定变更时同步检查该文件。
- 定制 YAML 的同步与私有文件规则见 `../Clash_Rule-Set/AGENTS.md`；不得暂存、提交、推送这些配置，或在输出中展示密钥和订阅地址。
- `.githooks/pre-commit` 拒绝提交 `F50*.yaml`、`Tailscale/Sparkle/Bettbox/Egern` YAML、`private-download/`、`identity.txt`、`subscription_urls.txt`、`Tools/template.yaml`、`Proxy/config.yaml`，以及含明文 age 私钥的文件；组件包只允许携带分享版模板（成员内含 token 型 URL 或私钥即拒绝）。新克隆后执行 `git config core.hooksPath .githooks` 启用。

## 功能索引与发行

- 开发与 AI 审查先读 [docs/FUNCTION_INDEX.md](docs/FUNCTION_INDEX.md)，定位可读源码；功能入口、持久状态或定向测试改变时更新索引。
- 编辑 `src/plugin/`，装配顺序见 `src/plugin/index.js`。Gist 片段直接维护在 `gist-sync/plugin-gist.js` 和 `gist-sync/ui-gist.js`。
- 运行 `node scripts/build_plugin.js` 生成根目录可读合并版 `猫猫TProxy.js`，随源码一同提交。`node scripts/build_plugin.js --check` 只检查两者是否一致。
- 用 `node scripts/compact_plugin.js --release` 生成压缩发行文件，回归通过后发布为 `TProxy.js`。不提交 `dist/`，不用压缩文件覆盖源码。
