  const templateFlowMessages = [];
  let templateFlowTimer = null;
  let templateFlowWriting = false;
  const flushTemplateFlowDebug = async () => {
    templateFlowTimer = null;
    if (pluginArtifactsRemoved || templateFlowWriting || !templateFlowMessages.length) return;
    templateFlowWriting = true;
    const messages = templateFlowMessages.splice(0);
    try {
      await runShellWithRoot(`
        FLOW=${shellQuote(KANO_TEMPLATE_FLOW_DEBUG)}
        if [ -f "$FLOW" ] && [ "$(wc -c < "$FLOW")" -gt 262144 ]; then
          tail -c 131072 "$FLOW" > "$FLOW.trim.$$" && mv "$FLOW.trim.$$" "$FLOW"
        fi
        printf '%s\\n' ${messages.map(shellQuote).join(' ')} >> "$FLOW"
      `, 5000);
    } catch (e) {
      console.error(e);
    } finally {
      templateFlowWriting = false;
      if (templateFlowMessages.length && templateFlowTimer === null) {
        templateFlowTimer = setTimeout(flushTemplateFlowDebug, 250);
      }
    }
  };
  const appendTemplateFlowDebug = (message = '') => {
    if (pluginArtifactsRemoved || (activeCriticalOperation && activeCriticalOperation.token.cancelled)) return;
    templateFlowMessages.push(`${new Date().toISOString()} ${sanitizeSubscriptionSecrets(String(message || '')).replace(/[\r\n]+/g, ' ').slice(0, 2000)}`);
    if (templateFlowMessages.length > 100) templateFlowMessages.shift();
    if (templateFlowTimer === null && !templateFlowWriting) {
      templateFlowTimer = setTimeout(flushTemplateFlowDebug, 250);
    }
  };

  const runDangerousShellWithRoot = async (script = '', timeout = 20 * 1000, label = 'dangerous') => {
    appendTemplateFlowDebug(`dangerous_shell ${label}`);
    return runShellWithRoot(script, timeout);
  };

  const escapeHtml = (value = '') =>
    String(value).replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    }[ch]));

  const textToHtml = (value = '') => escapeHtml(value).replace(/\n/g, '<br>');

  const maskSubscriptionUrl = (value = '') => {
    try {
      const parsed = new URL(String(value || ''));
      const segments = parsed.pathname.split('/').filter(Boolean);
      const safePrefix = segments.length > 0 && /^(?:api|link|sub|subscribe|subscription|client|clash|v[1-9])$/i.test(segments[0])
        ? `/${segments[0]}`
        : '';
      const maskedPath = segments.length > 0 ? `${safePrefix}/***` : '/';
      const maskedQuery = String(parsed.search || '').replace(/^\?/, '').split('&').filter(Boolean).map((item) => {
        const separator = item.indexOf('=');
        const key = separator >= 0 ? item.slice(0, separator) : item;
        return `${key || 'param'}=***`;
      });
      return `${parsed.protocol}//${parsed.host}${maskedPath}${maskedQuery.length > 0 ? `?${maskedQuery.join('&')}` : ''}`;
    } catch {
      return '';
    }
  };

  const sanitizeSubscriptionSecrets = (value = '') => String(value || '')
    .replace(/https?:\/\/[^\s"'<>)}\]]+/gi, (url) => maskSubscriptionUrl(url) || '[订阅地址已隐藏]')
    .replace(/\b(?!https?:)[a-z][a-z0-9+.-]*:\/\/[^\s"'<>)}\]]+/gi, '[链接已隐藏]')
    .replace(/\bbearer\s+[^\s,;"']+/gi, 'Bearer ***')
    .replace(new RegExp(`(["']?(?:${F50_SENSITIVE_KEYS})["']?\\s*[=:]\\s*)(?:"[^"]*"|'[^']*'|[^\\s,;&}]+)`, 'gi'), '$1***');

  const safeTextToHtml = (value = '') => textToHtml(sanitizeSubscriptionSecrets(value));

  const setText = (el, value = '') => {
    if (el) el.textContent = String(value || '');
  };

  const resetChildren = (el) => {
    if (!el) return;
    while (el.firstChild) el.removeChild(el.firstChild);
  };

  const isHttpUrl = (value = '') => {
    try {
      const url = new URL(value);
      return url.protocol == 'http:' || url.protocol == 'https:';
    } catch {
      return false;
    }
  };

  const isPrivateOrReservedIpv4 = (hostname = '') => {
    let normalized = String(hostname || '').trim().toLowerCase();
    if (/^(0x[0-9a-f]+|[0-9]+)$/.test(normalized)) {
      const numeric = normalized.startsWith('0x') ? parseInt(normalized, 16) : Number(normalized);
      if (!Number.isSafeInteger(numeric) || numeric < 0 || numeric > 4294967295) return false;
      normalized = [(numeric >>> 24) & 255, (numeric >>> 16) & 255, (numeric >>> 8) & 255, numeric & 255].join('.');
    }
    const parts = normalized.split('.');
    if (parts.length != 4 || parts.some((part) => !/^\d+$/.test(part) || Number(part) > 255)) return false;
    const [a, b, c] = parts.map(Number);
    return a == 0 || a == 10 || a == 127 || a >= 224
      || (a == 100 && b >= 64 && b <= 127)
      || (a == 169 && b == 254)
      || (a == 172 && b >= 16 && b <= 31)
      || (a == 192 && b == 0 && (c == 0 || c == 2))
      || (a == 192 && b == 168)
      || (a == 198 && (b == 18 || b == 19))
      || (a == 198 && b == 51 && c == 100)
      || (a == 203 && b == 0 && c == 113);
  };

  const isPrivateOrReservedIpv6 = (hostname = '') => {
    let value;
    try { value = new URL(`http://[${String(hostname).replace(/^\[|\]$/g, '')}]/`).hostname.slice(1, -1); }
    catch (_) { return true; }
    const halves = value.split('::');
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const words = (halves.length === 1 ? left : [...left, ...Array(8 - left.length - right.length).fill('0'), ...right]).map(word => parseInt(word, 16));
    const embeddedIpv4 = offset => [words[offset] >> 8, words[offset] & 255, words[offset + 1] >> 8, words[offset + 1] & 255].join('.');
    if (words.slice(0, 5).every(word => word === 0) && words[5] === 0xffff) return isPrivateOrReservedIpv4(embeddedIpv4(6));
    if (words[0] === 0x64 && words[1] === 0xff9b && words.slice(2, 6).every(word => word === 0)) return isPrivateOrReservedIpv4(embeddedIpv4(6));
    if (words[0] === 0x2002) return isPrivateOrReservedIpv4(embeddedIpv4(1));
    return words.slice(0, 6).every(word => word === 0)
      || (words[0] & 0xfe00) === 0xfc00 || (words[0] & 0xffc0) === 0xfe80 || (words[0] & 0xff00) === 0xff00
      || (words[0] === 0x100 && words.slice(1, 4).every(word => word === 0))
      || (words[0] === 0x64 && words[1] === 0xff9b && words[2] === 1)
      || (words[0] === 0x2001 && words[1] === 0xdb8);
  };

  const validateLocalSubscriptionUrl = (value = '') => {
    let url;
    try {
      url = new URL(String(value || '').trim());
    } catch {
      return { ok: false, message: '本地转换的订阅地址无效' };
    }
    if (url.protocol != 'http:' && url.protocol != 'https:') {
      return { ok: false, message: '订阅地址只允许 HTTP 或 HTTPS' };
    }
    if (url.username || url.password) {
      return { ok: false, message: '订阅地址不得在 URL 中携带用户名或密码' };
    }
    const hostname = String(url.hostname || '').replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
    if (!hostname) {
      return { ok: false, message: '订阅地址缺少主机名' };
    }
    if (
      hostname == 'localhost'
      || hostname.endsWith('.localhost')
      || hostname.endsWith('.local')
      || hostname.endsWith('.lan')
      || hostname.endsWith('.home.arpa')
      || isPrivateOrReservedIpv4(hostname)
      || (hostname.includes(':') && isPrivateOrReservedIpv6(hostname))
    ) {
      return { ok: false, message: '本地转换拒绝回环、私网或保留地址' };
    }
    return { ok: true, message: '', port: url.port || (url.protocol === 'https:' ? '443' : '80') };
  };

  const getUploadedPath = (url) => {
    const normalized = String(url || '').replace(/^\/+/, '');
    if (!normalized || normalized.includes('..')) {
      throw new Error('上传路径异常');
    }
    return `${F50_FILES_DIR}/${normalized}`;
  };

  const uploadFileToDevice = async (file) => {
    const operation = activeCriticalOperation;
    const formData = new FormData();
    formData.append('file', file);
    const response = await fetch(`${KANO_baseURL}/upload_img`, {
      method: 'POST',
      headers: common_headers,
      body: formData,
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const result = await response.json();
    if (!result || typeof result.url !== 'string' || !result.url.trim()) {
      throw new Error((result && result.error) || '上传失败');
    }
    const uploadedPath = getUploadedPath(result.url);
    if (operation && operation.token.cancelled) {
      await hostRunShellWithRoot.call(globalThis, `rm -f ${shellQuote(uploadedPath)}`, 5000);
      throw operationCancelled();
    }
    return uploadedPath;
  };

  // ===== File and boot helpers =====

  // @f50-section:start config_package_files
  const configFile = path => ({ path, label: path.split('/').pop() });
  const configPackageBackupFiles = () => [
    ...[CLASH_CONFIG, CLASH_TEMPLATE, CLASH_TEMPLATE_BASE, CLASH_SUB_URLS, CLASH_OVERRIDE_JS,
      CLASH_RULE_OVERRIDE_JSON, CLASH_RULE_OVERRIDE_APPLIED_JSON, CLASH_SUB_RULE_MODE_FILE,
      CLASH_SUB_USER_AGENT_FILE, CLASH_CONFIG_SOURCE_FILE, CLASH_POLICY_OPTIONS_FILE, CLASH_MAC_BYPASS_FILE].map(configFile),
    ...[CLASH_DEVICE_BYPASS_FILE, CLASH_IPV6_BYPASS_SUFFIXES_FILE, CLASH_IPV6_SNAT_MAPPINGS_FILE, CLASH_DEVICE_NOTES_FILE,
      CLASH_DIRECT_DOMAIN_FILE, CLASH_DIRECT_IP_FILE, CLASH_PROXY_DOMAIN_FILE, CLASH_REJECT_DOMAIN_FILE]
      .map(path => ({ ...configFile(path), optional: true })),
  ];

  // @f50-section:end config_package_files
  const editableLocalFiles = () => [
    CLASH_CONFIG, CLASH_SUB_URLS, CLASH_TEMPLATE, CLASH_TEMPLATE_BASE, CLASH_OVERRIDE_JS,
    CLASH_RULE_OVERRIDE_JSON, CLASH_RULE_OVERRIDE_APPLIED_JSON, CLASH_SUB_RULE_MODE_FILE,
    CLASH_POLICY_OPTIONS_FILE, CLASH_CONFIG_SOURCE_FILE,
  ].map(path => ({ ...configFile(path), allowEmpty: !path.endsWith('.yaml') }));

  const findEditableLocalFile = (path = '') =>
    editableLocalFiles().find((fileInfo) => fileInfo.path == path) || null;
