// @part paths
  let refreshDashboardAfterModeChange = null;
  let refreshBootButtonState = null;



  // ===== Constants =====
  const CLASH_DIR = '/data/clash';
  const CLASH_SERVICE = `${CLASH_DIR}/Scripts/Clash.Service`;
  const CLASH_PROXY_DIR = `${CLASH_DIR}/Proxy`;
  const CLASH_CONFIG = `${CLASH_PROXY_DIR}/config.yaml`;
  const CLASH_SUB_URLS = `${CLASH_PROXY_DIR}/subscription_urls.txt`;
  const CLASH_TEMPLATE = `${CLASH_DIR}/Tools/template.yaml`;
  const CLASH_TEMPLATE_BASE = `${CLASH_DIR}/Tools/template.base.yaml`;
  const CLASH_OVERRIDE_JS = `${CLASH_DIR}/Tools/override.js`;
  const CLASH_RULE_OVERRIDE_JSON = `${CLASH_DIR}/Tools/rule_override.json`;
  const CLASH_RULE_OVERRIDE_APPLIED_JSON = `${CLASH_DIR}/Tools/rule_override_applied.json`;
  const CLASH_CORE = `${CLASH_PROXY_DIR}/Clash.Core`;
  const CLASH_MAC_BYPASS_FILE = `${CLASH_PROXY_DIR}/mac_bypass.txt`;
  const CLASH_MAC_BYPASS_SCRIPT = `${CLASH_DIR}/Scripts/Clash.MacBypass`;
  const CLASH_POLICY_DIR = `${CLASH_DIR}/Policy`;
  const CLASH_POLICY_SCRIPT = `${CLASH_DIR}/Scripts/Clash.PolicyTools`;
  const CLASH_DEVICE_BYPASS_FILE = `${CLASH_POLICY_DIR}/device_bypass.txt`;
  const CLASH_IPV6_BYPASS_SUFFIXES_FILE = `${CLASH_POLICY_DIR}/ipv6_bypass_suffixes.txt`;
  const CLASH_IPV6_SNAT_MAPPINGS_FILE = `${CLASH_POLICY_DIR}/ipv6_snat_mappings.txt`;
  const CLASH_DEVICE_NOTES_FILE = `${CLASH_DIR}/Tools/device_notes.json`;
  const CLASH_DIRECT_DOMAIN_FILE = `${CLASH_POLICY_DIR}/direct_domain.list`;
  const CLASH_DIRECT_IP_FILE = `${CLASH_POLICY_DIR}/direct_ip.list`;
  const CLASH_PROXY_DOMAIN_FILE = `${CLASH_POLICY_DIR}/proxy_domain.list`;
  const CLASH_REJECT_DOMAIN_FILE = `${CLASH_POLICY_DIR}/reject_domain.list`;
  const CLASH_POLICY_OPTIONS_FILE = `${CLASH_POLICY_DIR}/options.conf`;
  const CLASH_SUB_RULE_MODE_FILE = `${CLASH_DIR}/Tools/sub_rule_mode.conf`;
  const CLASH_SUB_USER_AGENT_FILE = `${CLASH_DIR}/Tools/sub_user_agent.conf`;
  const CLASH_CONFIG_SOURCE_FILE = `${CLASH_DIR}/Tools/config_source.conf`;
  const KANO_SUBSCRIPTION_RAW = '/data/kano_subscription_config.raw';
  const KANO_SUBSCRIPTION_YAML = '/data/kano_subscription_config.yaml';
  const KANO_SUBSCRIPTION_MODE_CHECK = '/data/kano_subscription_mode_check.out';
  const CLASH_SAFE_POLICY_DIR = `${CLASH_PROXY_DIR}/Policy`;
  const CLASH_SAFE_DIRECT_DOMAIN_FILE = `${CLASH_SAFE_POLICY_DIR}/direct_domain.list`;
  const CLASH_SAFE_DIRECT_IP_FILE = `${CLASH_SAFE_POLICY_DIR}/direct_ip.list`;
  const CLASH_SAFE_PROXY_DOMAIN_FILE = `${CLASH_SAFE_POLICY_DIR}/proxy_domain.list`;
  const CLASH_SAFE_REJECT_DOMAIN_FILE = `${CLASH_SAFE_POLICY_DIR}/reject_domain.list`;
  const KANO_TEMPLATE_WRITE_CHECK = '/data/kano_template_write_check.out';
  const KANO_TEMPLATE_FLOW_DEBUG = '/data/kano_template_flow_debug.out';
  const BOOT_FILE = '/sdcard/ufi_tools_boot.sh';
  const F50_FILES_DIR = '/data/data/com.minikano.f50_sms/files';
  const KANO_INSTALL_TOOLBOX_BIN = '/data/kano_tproxy_tools/bin';
  const LOG_FILE = '/data/clash/Proxy/Clash.log';
  const DOWNLOAD_ZIP = '/data/kano_clash.zip';
  const DOWNLOAD_LOG = '/data/kano_mihomo_latest.dlog';
  const CLASH_PACKAGE_URL = 'https://gitee.com/womye/123/releases/download/v1/tproxy-yq.zip';
  // 实测 GitCode 在 F50 上最稳定，作为首选源；常量名与实际优先级保持一致。
  const CLASH_PACKAGE_PRIMARY_URL = 'https://gitcode.com/Cuty/tp-yq/releases/download/v1/tproxy-yq.zip';
  const CLASH_PACKAGE_REPO_URL = 'https://github.com/Chunlion/ufi-mihomo/releases/latest/download/tproxy-yq.zip';
  const ZASHBOARD_UI_DIR = F50_PANEL_DIR_REL;
  const ZASHBOARD_UI_URL = F50_ZASHBOARD_UI_URL;
  // tproxy-yq.zip is intentionally updateable. Do not pin package size/hash/core hash in the plugin.
  // Installation only requires a readable ZIP with the expected base layout; deeper features fail locally if incompatible.
  const DOWNLOAD_SOURCE_FILE = '/data/kano_clash.source';
  const CLASH_RUNTIME_MANAGER = `${CLASH_DIR}/Scripts/Clash.KanoStart`;
  const CLASH_SERVICE_WRAPPER_VERSION = F50_COMPAT_VERSION;
  const BOOT_CLEANUP_LINE = `[ -x ${CLASH_POLICY_SCRIPT} ] && ${CLASH_POLICY_SCRIPT} flush >/dev/null 2>&1 || true`;
  // UFI-TOOLS 原生 samba_exec.sh 会在开机窗口直接执行: sh /sdcard/ufi_tools_boot.sh
  // 因此基础自启保持 1.3 已验证语义，不再要求 Clash.KanoStart / boot manager 作为必经路径。
  const BOOT_SERVICE_LINE = `${CLASH_SERVICE} boot`;
  const BOOT_ASYNC_LINE = `nohup ${CLASH_SERVICE} boot </dev/null >/dev/null 2>&1 &`;
  const LEGACY_BOOT_SERVICE_LINE = `${CLASH_RUNTIME_MANAGER} --boot`;
  const LEGACY_BOOT_FIX_WRAPPER_LINE = '/data/f50_boot_fix/clash_boot.sh >/dev/null 2>&1 &';
  const CLASH_INOTIFY_DIR = `${CLASH_DIR}/Clash`;
  const LEGACY_BOOT_INOTIFY_LINE =
    `mkdir -p "${CLASH_INOTIFY_DIR}" && inotifyd ${CLASH_DIR}/Scripts/Clash.Inotify "${CLASH_INOTIFY_DIR}" >> /dev/null &`;
  const BOOT_INOTIFY_LINE =
    `inotifyd ${CLASH_DIR}/Scripts/Clash.Inotify "${CLASH_INOTIFY_DIR}" >> /dev/null &`;
  const LEGACY_BOOT_POLICY_TOOLS_LINE = `sleep 8; ${CLASH_POLICY_SCRIPT} apply`;
  const BOOT_POLICY_TOOLS_LINE =
    `[ -x ${CLASH_POLICY_SCRIPT} ] && ${CLASH_POLICY_SCRIPT} boot-apply >/data/kano_policy_boot.log 2>&1 || true`;
  const LEGACY_BOOT_MAC_BYPASS_LINE = `sleep 10; ${CLASH_MAC_BYPASS_SCRIPT}`;
  const SUB_RULE_MODE_TEMPLATE = 'template';
  const SUB_CONVERT_MODE_PROVIDER = 'provider';
  const SUB_CONVERT_MODE_LOCAL = 'local';
  const SUB_DISABLED_MARKER = '# KANO_SUB_DISABLED ';
  const KANO_PROVIDER_USER_AGENT = 'clash.meta';
  const ADVANCED_ACCESS_CACHE_TTL = 30 * 1000;
  const ADVANCED_ACCESS_FAILURE_CACHE_TTL = 2 * 1000;
  const KANO_HELPER_PATH = `${CLASH_DIR}/Tools/kano-f50-helper`;
  const KANO_HELPER_SNAPSHOT_TTL = 1500;
// @part helpers
  // 创建随机数
  const createRandomString = (length = 8) => {
    const characters =
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    const random = globalThis.crypto?.getRandomValues
      ? crypto.getRandomValues(new Uint8Array(length)) : null;
    let result = '';
    for (let i = 0; i < length; i++) {
      result += characters.charAt(
        random ? random[i] % characters.length : Math.floor(Math.random() * characters.length),
      );
    }
    return result;
  };


  const wait = (ms = 1000) =>
    new Promise((resolve) => {
      setTimeout(resolve, ms);
    });

  let binarySnapshotCache = null;

  const parseBinaryHelperJsonOutput = (content = '') => {
    const text = String(content || '').trim();
    // 兼容多行 JSON 以及宿主在输出首尾附加的提示。
    for (const line of [text, ...text.split('\n').reverse()]) {
      const start = line.indexOf('{'), end = line.lastIndexOf('}');
      if (start < 0 || end <= start) continue;
      try {
        const value = JSON.parse(line.slice(start, end + 1));
        if (value?.ok === true) return value;
      } catch (_) {}
    }
    return null;
  };

  const runBinaryHelperJson = async (command, args = [], timeout = 15 * 1000, run = runShellWithRoot) => {
    const helper = shellQuote(KANO_HELPER_PATH);
    const commandArgs = [command, ...args].map(shellQuote).join(' ');
    try {
      const res = await run(`[ -x ${helper} ] || exit 127; ${helper} ${commandArgs}`, timeout);
      return res.success ? parseBinaryHelperJsonOutput(res.content) : null;
    } catch (_) {
      return null;
    }
  };

  const readBinarySnapshot = async ({ fresh = false, run = runShellWithRoot } = {}) => {
    const status = await readStatusSnapshot({ fresh }).catch(() => null);
    if (typeof status?.configExists === 'boolean' && Number.isFinite(status.configSize)) {
      return { configExists: status.configExists, configSize: status.configSize };
    }
    // 旧 Service 缺少文件信息时才单独探测。缓存进行中的请求，失败后 5 秒内不重复探测。
    if (!fresh && binarySnapshotCache?.expires > Date.now()) return binarySnapshotCache.pending;
    const pending = runBinaryHelperJson('snapshot', [
      '--config', CLASH_CONFIG, '--options', CLASH_POLICY_OPTIONS_FILE,
    ], 15000, run);
    const entry = { pending, expires: Infinity };
    binarySnapshotCache = entry;
    const snapshot = await pending;
    entry.expires = Date.now() + (snapshot ? KANO_HELPER_SNAPSHOT_TTL : 5000);
    return snapshot;
  };

  const invalidateBinarySnapshot = () => { binarySnapshotCache = null; };
// @part controller
  const getCurlBinCmd = () => `
        ${buildF50CurlLocator()}
        f50_find_curl || exit 1
        CURL_BIN=$F50_CURL_BIN
        `;

  const getCorePid = async () => (await readStatusSnapshot()).corePid;
