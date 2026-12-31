// @part rules
  const RULE_OVERRIDE_TYPES = new Set([
    'DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'DOMAIN-REGEX',
    'GEOSITE', 'GEOIP', 'IP-CIDR', 'IP-CIDR6', 'SRC-IP-CIDR',
    'DST-PORT', 'SRC-PORT', 'RULE-SET', 'PROCESS-NAME', 'PROCESS-PATH',
  ]);

  const defaultRuleOverrideConfig = () => ({
    enabled: true,
    rules: [],
  });

  const normalizeRuleOverrideRule = (rule = {}) => {
    if (!rule || typeof rule != 'object' || Array.isArray(rule)) return null;
    const type = String(rule.type || 'DOMAIN-SUFFIX').trim().toUpperCase();
    const content = String(rule.content || '').trim();
    const policy = String(rule.policy || 'DIRECT').trim();
    const position = String(rule.position || 'prepend').trim() == 'append' ? 'append' : 'prepend';
    const noResolve = !!rule.noResolve;
    if (!RULE_OVERRIDE_TYPES.has(type) || !content || !policy) return null;
    return { type, content, policy, position, noResolve };
  };

  const normalizeRuleOverrideConfig = (config = {}) => {
    const source = config && typeof config == 'object' && !Array.isArray(config)
      ? config
      : defaultRuleOverrideConfig();
    const rules = Array.isArray(source.rules)
      ? source.rules.map(normalizeRuleOverrideRule).filter(Boolean)
      : [];
    return {
      enabled: source.enabled !== false,
      rules,
    };
  };

  const hasActiveRuleOverride = (config = {}) => {
    const normalized = normalizeRuleOverrideConfig(config);
    return !!(normalized.enabled && normalized.rules.length > 0);
  };

  const formatRuleOverrideRule = (rule = {}) => {
    const normalized = normalizeRuleOverrideRule(rule);
    if (!normalized) return '';
    const parts = [normalized.type, normalized.content, normalized.policy];
    if (normalized.noResolve) parts.push('no-resolve');
    return parts.join(',');
  };

  const collectRuleOverrideTexts = (...configs) => {
    const texts = [];
    configs.forEach((cfg) => {
      const normalized = normalizeRuleOverrideConfig(cfg || {});
      normalized.rules.forEach((rule) => {
        const text = formatRuleOverrideRule(rule);
        if (text) texts.push(text);
      });
    });
    return [...new Set(texts)];
  };

  const applyUiRuleOverridesToConfig = (config = {}, overrideConfig = {}, cleanupConfig = null) => {
    const normalized = normalizeRuleOverrideConfig(overrideConfig);
    const out = JSON.parse(JSON.stringify(config || {}));
    const currentRules = Array.isArray(out.rules) ? out.rules.slice() : [];
    const prependRules = [];
    const appendRules = [];
    normalized.rules.forEach((rule) => {
      const text = formatRuleOverrideRule(rule);
      if (!text) return;
      if (rule.position == 'append') appendRules.push(text);
      else prependRules.push(text);
    });
    const cleanupSet = new Set(collectRuleOverrideTexts(normalized, cleanupConfig));
    const middleRules = currentRules.filter((rule) => !cleanupSet.has(String(rule || '').trim()));
    if (hasActiveRuleOverride(normalized)) {
      const fallback = middleRules.findIndex(rule => /^\s*(?:MATCH|FINAL)\s*,/i.test(rule));
      middleRules.splice(fallback < 0 ? middleRules.length : fallback, 0,
        ...new Set(appendRules.filter(rule => !prependRules.includes(rule))));
      middleRules.unshift(...new Set(prependRules));
    }
    out.rules = middleRules;
    return out;
  };
// @part dns-and-script
  const updateAirportDnsTemplate = (template, policy) => {
    const config = cloneJsonValue(assertYamlRootMap(template, '基础模板'));
    if (config.dns != null && !isPlainYamlObject(config.dns)) throw new Error('模板中的 DNS 必须是映射对象');
    if (!isPlainYamlObject(policy)) throw new Error('节点 DNS 策略必须是“域名 → DNS”的映射');
    const entries = Object.entries(policy).map(([domain, value]) => {
      const name = domain.trim();
      if (!name || /[\s/?#]/.test(name)) throw new Error('填写节点域名或域名后缀，不要填写订阅链接');
      const servers = Array.isArray(value) ? value : [value];
      if (!servers.length || servers.some((server) => typeof server !== 'string' || !server.trim() || /\s/.test(server.trim()))) {
        throw new Error('每个节点域名至少需要一个 DNS 地址，每行一个');
      }
      const clean = [...new Set(servers.map((server) => server.trim()))];
      return [name, Array.isArray(value) ? clean : clean[0]];
    });
    config.dns = config.dns || {};
    if (entries.length) {
      config.dns['proxy-server-nameserver-policy'] = Object.fromEntries(entries);
      const defaults = config.dns['proxy-server-nameserver'];
      if (defaults == null || Array.isArray(defaults) && defaults.length === 0) {
        config.dns['proxy-server-nameserver'] = cloneJsonValue(PROFILE_BASE.dns['proxy-server-nameserver']);
      }
    } else {
      delete config.dns['proxy-server-nameserver-policy'];
    }
    return config;
  };

  const readAirportDnsTemplate = async () => {
    const probe = await runShellWithRoot(`
      if [ -s ${shellQuote(CLASH_TEMPLATE_BASE)} ]; then printf base;
      elif [ -s ${shellQuote(CLASH_TEMPLATE)} ]; then printf current;
      elif [ -s ${shellQuote(CLASH_CONFIG)} ]; then printf runtime; fi
    `, 5000);
    if (!probe.success) return { ok: false, message: '无法读取模板状态' };
    const kind = String(probe.content || '').trim();
    if (!['base', 'current', 'runtime'].includes(kind)) return { ok: false, message: '请先上传模板或配置文件' };
    const path = kind === 'base' ? CLASH_TEMPLATE_BASE : kind === 'current' ? CLASH_TEMPLATE : CLASH_CONFIG;
    const read = await readYamlObject(path, '基础模板', { generatedMarker: true });
    if (!read.ok) return read;
    const generated = read.generated;
    try {
      updateAirportDnsTemplate(read.value, read.value.dns && read.value.dns['proxy-server-nameserver-policy'] || {});
      return { ...read, generated };
    } catch (error) {
      return { ok: false, message: error.message };
    }
  };

  const saveAirportDnsPolicy = async (policy) => {
    const read = await readAirportDnsTemplate();
    if (!read.ok) { createToast(safeTextToHtml(read.message), 'red', 8000); return false; }
    try {
      const write = await writeYamlObjectAtomic(CLASH_TEMPLATE_BASE, updateAirportDnsTemplate(read.value, policy), {
        label: '基础模板', marker: read.generated ? GENERATED_TEMPLATE_MARKER : '', backup: true, backupTag: 'airport_dns',
      });
      if (!write.ok) { createToast(`节点 DNS 策略保存失败<br>${safeTextToHtml(write.content || '')}`, 'red', 8000); return false; }
      return true;
    } catch (error) {
      createToast(safeTextToHtml(error.message), 'red', 8000);
      return false;
    }
  };

  const extractAirportDnsPolicy = (value) => {
    const source = value && value.dns || value;
    if (!isPlainYamlObject(source)) throw new Error('请粘贴域名与 DNS 的 YAML 映射');
    const policy = source['proxy-server-nameserver-policy'] || source;
    const normalized = updateAirportDnsTemplate({}, policy);
    const result = normalized.dns['proxy-server-nameserver-policy'] || {};
    if (!Object.keys(result).length) throw new Error('没有可导入的节点 DNS 策略');
    return result;
  };

  const parseAirportDnsText = async (text) => {
    if (!String(text || '').trim()) throw new Error('请先粘贴节点 DNS 策略配置');
    const staged = await stageTextBesideTarget(CLASH_TEMPLATE_BASE, text, '节点 DNS 策略');
    if (!staged.ok) throw new Error('节点 DNS 策略暂存失败；请检查设备连接与可用空间');
    try {
      const read = await readYamlObject(staged.stagePath, '节点 DNS 策略');
      if (!read.ok) throw new Error('无法解析粘贴内容；请检查 YAML 缩进与 DNS 地址');
      return extractAirportDnsPolicy(read.value);
    } finally {
      await runShellWithRoot('rm -f ' + shellQuote(staged.stagePath), 5000);
    }
  };

  const readRuleOverrideConfig = async () => {
    const res = await runShellWithRoot(`
        if [ -f ${shellQuote(CLASH_RULE_OVERRIDE_JSON)} ]; then timeout 5s cat ${shellQuote(CLASH_RULE_OVERRIDE_JSON)}; fi
        `);
    if (!res.success) throw new Error('无法读取图形规则，请重试');
    const text = String(res.content || '').trim();
    if (!text) return defaultRuleOverrideConfig();
    try {
      const parsed = JSON.parse(text);
      if (!isPlainYamlObject(parsed)) throw new Error();
      return normalizeRuleOverrideConfig(parsed);
    } catch (_) {
      throw new Error('图形规则文件无效，请在“配置文件”中修复');
    }
  };

  const saveOverrideText = async (target, text, label) => {
    const res = await runShellWithRoot(`
        set -e
        mkdir -p ${shellQuote(`${CLASH_DIR}/Tools`)}
        TARGET=${shellQuote(target)}
        TMP="$TARGET.kano_new.$$"
        trap 'rm -f "$TMP" 2>/dev/null || true' EXIT
        printf '%s' ${shellQuote(text)} > "$TMP"
        chmod 600 "$TMP"
        mv -f "$TMP" "$TARGET"
        trap - EXIT
        `);
    if (!res.success) {
      createToast(`保存${label}失败<br>${safeTextToHtml(res.content || '')}`, 'red', 8000);
    }
    return !!res.success;
  };
  const saveRuleOverrideConfig = async (config = {}) =>
    saveOverrideText(CLASH_RULE_OVERRIDE_JSON, JSON.stringify(normalizeRuleOverrideConfig(config), null, 2) + '\n', '图形规则');







  const buildDefaultOverrideJs = () => [
    '/**',
    ' * F50 JS 覆写：写法尽量贴近桌面端 mihomo/Clash Verge 覆写脚本。',
    ' * 保存后会基于 template.base.yaml 生成 template.yaml，不会直接把整份模板替换成固定内容。',
    ' * 常用写法：只改 config.rules，或少量改 proxy-groups。',
    ' */',
    'function main(config) {',
    '  config.rules = config.rules || [];',
    '',
    '  // 示例 1：让某个域名直连，放到规则最前面',
    '  // config.rules.unshift("DOMAIN-SUFFIX,apple.com,DIRECT");',
    '',
    '  // 示例 2：让某个域名强制走代理组 Proxy',
    '  // config.rules.unshift("DOMAIN-SUFFIX,google.com,Proxy");',
    '',
    '  // 示例 3：拦截广告域名',
    '  // config.rules.unshift("DOMAIN-SUFFIX,doubleclick.net,REJECT");',
    '',
    '  return config;',
    '}',
    '',
  ].join('\n');

  const normalizeOverrideJs = (code = '') => String(code || '')
    .replace(/export\s+default\s+function\s+main\s*\(/g, 'function main(')
    .replace(/export\s+default\s+function\s*\(/g, 'function main(')
    // 其余 `export default (config) => ...` / `export default {...}` 统一转成 CommonJS 形式。
    .replace(/\bexport\s+default\s+/g, 'module.exports = ');

  // 静态层只拦"能在 Worker 内重新获得执行能力"的写法。浏览器/网络能力（fetch、WebSocket、
  // importScripts、document、location 等）由 Worker 运行时逐个 defineProperty 成 undefined，
  // 静态层再拦它们只会误伤正常内容：规则里的 `.top` 域名、注释里的 document/fetch 都会被判违规。
  const OVERRIDE_JS_MAX_BYTES = 60000;
  const validateOverrideJsSafety = (code = '') => {
    const safeCode = normalizeOverrideJs(code);
    const blockedPattern = /\b(eval|Function|WebAssembly|import|importScripts|self|globalThis|constructor|__proto__|prototype|runShellWithRoot|KANO_baseURL|common_headers)\b/;
    if (utf8ByteLength(safeCode.trim() ? safeCode.trimEnd() + '\n' : '') > OVERRIDE_JS_MAX_BYTES) {
      throw new Error('JS 覆写内容超过 60,000 字节，请精简后保存');
    }
    const decoded = safeCode.replace(/\\(?:u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,6})\}|x([0-9a-fA-F]{2}))/g,
      (match, utf16, point, byte) => {
        const value = parseInt(utf16 || point || byte, 16);
        return value <= 0x10ffff ? String.fromCodePoint(value) : match;
      });
    if (blockedPattern.test(decoded)) {
      throw new Error('JS 覆写包含被禁止的动态执行、动态导入或原型访问写法；已拒绝保存');
    }
    return safeCode;
  };

  const readJsOverrideText = async () => {
    const res = await runShellWithRoot(`
        if [ -f ${shellQuote(CLASH_OVERRIDE_JS)} ]; then timeout 5s cat ${shellQuote(CLASH_OVERRIDE_JS)}; fi
        `);
    if (!res.success) throw new Error('无法读取 JS 覆写，请重试');
    return String(res.content || '');
  };

  const saveJsOverrideText = async (text = '') => {
    let code;
    try {
      code = validateOverrideJsSafety(String(text || '').replace(/\r\n/g, '\n'));
    } catch (e) {
      createToast(textToHtml(e.message || e), 'red', 8000);
      return false;
    }
    const output = code.trim() ? `${code.replace(/\s+$/, '')}\n` : '';
    return saveOverrideText(CLASH_OVERRIDE_JS, output, ' JS 覆写');
  };


  const hasSavedJsOverride = async () => {
    const res = await runShellWithRoot(`[ -s ${shellQuote(CLASH_OVERRIDE_JS)} ] && echo 1 || echo 0`);
    if (!res.success) throw new Error('无法检查 JS 覆写，请重试');
    return String(res.content || '').trim() == '1';
  };

  const runJsOverrideOnConfig = async (code = '', config = {}) => {
    const safeCode = validateOverrideJsSafety(code);
    if (typeof Worker != 'function' || typeof Blob != 'function' || !globalThis.URL || typeof globalThis.URL.createObjectURL != 'function') {
      throw new Error('当前浏览器不支持隔离 Worker；已拒绝在主线程执行 JS 覆写');
    }

    const input = JSON.parse(JSON.stringify(config || {}));
    delete input.secret;
    const workerSource = `
      "use strict";
      (() => {
      const FunctionConstructor = Function;
      const safePostMessage = self.postMessage.bind(self);
      const safeAddEventListener = self.addEventListener.bind(self);
      for (const prototype of [Function.prototype, Object.getPrototypeOf(async function() {}), Object.getPrototypeOf(function*() {}), Object.getPrototypeOf(async function*() {})]) {
        Object.defineProperty(prototype, "constructor", { value: undefined, writable: false, configurable: false });
      }
      const blockedGlobals = [
        "Function", "eval",
        "fetch", "XMLHttpRequest", "WebSocket", "WebSocketStream", "EventSource", "WebTransport",
        "FontFace", "fonts", "Notification",
        "Worker", "SharedWorker", "importScripts", "indexedDB", "caches",
        "navigator", "location", "postMessage", "close", "setTimeout", "setInterval", "BroadcastChannel",
        "addEventListener", "removeEventListener", "dispatchEvent"
      ];
      // Worker APIs can also be reached through WorkerGlobalScope.prototype.
      for (let scope = self; scope; scope = Object.getPrototypeOf(scope)) {
        for (const name of blockedGlobals) {
          if (scope !== self && !Object.prototype.hasOwnProperty.call(scope, name)) continue;
          Object.defineProperty(scope, name, { value: undefined, writable: false, configurable: false });
        }
      }
      safeAddEventListener("message", (event) => {
        try {
          const code = String(event.data && event.data.code || "");
          const config = event.data && event.data.config;
          const module = { exports: {} };
          const exports = module.exports;
          const runnerBody =
            '\"use strict\";\\n' + code + '\\n' +
            'let fn = null;\\n' +
            'if (typeof main === "function") fn = main;\\n' +
            'else if (typeof module.exports === "function") fn = module.exports;\\n' +
            'else if (module.exports && typeof module.exports.default === "function") fn = module.exports.default;\\n' +
            'else if (module.exports && typeof module.exports.main === "function") fn = module.exports.main;\\n' +
            'else if (typeof exports.default === "function") fn = exports.default;\\n' +
            'if (!fn) return config;\\n' +
            'const out = fn(config);\\n' +
            'return out || config;\\n';
          const runner = new FunctionConstructor("config", "module", "exports", runnerBody);
          const output = runner(config, module, exports);
          safePostMessage({ ok: true, output });
        } catch (error) {
          safePostMessage({
            ok: false,
            error: String(error && (error.stack || error.message) || error)
          });
        }
      });
      })();
    `;

    const blobUrl = URL.createObjectURL(new Blob([workerSource], { type: 'text/javascript' }));
    let worker = null;
    try {
      worker = new Worker(blobUrl);
      const output = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          try { worker.terminate(); } catch (_) {}
          reject(new Error('JS 覆写执行超时（3.5 秒）；隔离 Worker 已终止'));
        }, 3500);
        worker.onmessage = (event) => {
          clearTimeout(timer);
          const data = event.data || {};
          if (!data.ok) {
            reject(new Error(data.error || 'JS 覆写执行失败'));
            return;
          }
          resolve(data.output);
        };
        worker.onerror = (event) => {
          clearTimeout(timer);
          reject(new Error(event.message || '隔离 Worker 启动失败'));
        };
        worker.postMessage({ code: safeCode, config: input });
      });
      if (!output || typeof output != 'object' || Array.isArray(output)) {
        throw new Error('JS 覆写必须返回配置对象');
      }
      if (output.rules && !Array.isArray(output.rules)) {
        throw new Error('config.rules 必须是数组');
      }
      if (output['proxy-groups'] && !Array.isArray(output['proxy-groups'])) {
        throw new Error('config["proxy-groups"] 必须是数组');
      }
      if (Object.prototype.hasOwnProperty.call(config, 'secret')) output.secret = config.secret;
      else delete output.secret;
      const serialized = JSON.stringify(output);
      if (serialized.length > 5 * 1024 * 1024) {
        throw new Error('JS 覆写输出超过 5 MiB；已拒绝写入');
      }
      return JSON.parse(serialized);
    } finally {
      if (worker) {
        try { worker.terminate(); } catch (_) {}
      }
      URL.revokeObjectURL(blobUrl);
    }
  };
