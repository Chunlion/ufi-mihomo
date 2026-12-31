// @part template
  const prepareTemplateFromBase = async (
    sources = [],
    { templateBasePath = CLASH_TEMPLATE_BASE, templatePath = CLASH_TEMPLATE, backup = true } = {},
  ) => {
    const cleanSources = normalizeSubSourceList(sources);
    const candidate = `${templatePath}.kano_candidate_${Date.now()}_${createRandomString(6)}`;
    const baseCandidate = candidate + '.base';
    try {
      const pre = await runShellWithRoot(`set -e
umask 077
mkdir -p ${shellQuote(`${CLASH_DIR}/Tools`)}
[ ! -L ${shellQuote(templateBasePath)} ] && [ ! -L ${shellQuote(templatePath)} ] || exit 1
if [ -s ${shellQuote(templateBasePath)} ]; then
  cp ${shellQuote(templateBasePath)} ${shellQuote(candidate)}
  echo BASE_TEMPLATE_PRESENT
elif [ -s ${shellQuote(templatePath)} ]; then
  cp ${shellQuote(templatePath)} ${shellQuote(candidate)}
  cp ${shellQuote(templatePath)} ${shellQuote(baseCandidate)}
fi`, 20000);
      if (!pre.success) throw new Error(pre.content || '无法准备候选模板');
      if (!(await ensureTemplateForF50(cleanSources, { showToast: false, templatePath: candidate, backup: false }))) return false;
      const newBase = !/^BASE_TEMPLATE_PRESENT$/m.test(String(pre.content || ''));
      if (newBase) {
        const base = await runShellWithRoot(`[ -s ${shellQuote(baseCandidate)} ] || cp ${shellQuote(candidate)} ${shellQuote(baseCandidate)}`, 10000);
        if (!base.success) throw new Error(base.content || '无法准备基础模板');
      }
      if (!(await applyJsOverrideToTemplate(candidate))) return false;
      const committed = await commitStagedYaml({ targetPath: templatePath, stagePath: candidate,
        label: 'template.yaml', backup, backupTag: 'template',
        baseStagePath: newBase ? baseCandidate : null, basePath: templateBasePath });
      if (!committed.ok) throw new Error(committed.content || '模板事务提交失败');
      return true;
    } catch (error) {
      createToast(`准备模板失败；旧模板与运行配置已保留<br>${safeTextToHtml(error.message || error)}`, 'red', 9000);
      return false;
    } finally {
      await runShellWithRoot('rm -f ' + shellQuote(candidate) + ' ' + shellQuote(baseCandidate), 10000);
    }
  };

  const applyJsOverrideToTemplate = async (templatePath) => {
    const saved = await hasSavedJsOverride();
    const ruleOverrideConfig = await readRuleOverrideConfig();
    const hasUiOverride = hasActiveRuleOverride(ruleOverrideConfig);
    if (!saved && !hasUiOverride) return true;

    const read = await readYamlObject(templatePath, 'template.yaml');
    if (!read.ok) {
      createToast(`无法读取 template.yaml<br>${safeTextToHtml(read.message || '')}`, 'red', 9000);
      return false;
    }

    let outputObj = read.value;
    const preservedSecret = typeof read.value.secret == 'string' ? read.value.secret : '';
    const generated = await yamlHasGeneratedMarker(templatePath);
    if (generated === null) {
      createToast('无法读取 template.yaml 生成标记；操作已中止，原文件未改写。', 'red', 9000);
      return false;
    }
    try {
      if (hasUiOverride) outputObj = applyUiRuleOverridesToConfig(outputObj, ruleOverrideConfig);
      if (saved) {
        const code = await readJsOverrideText();
        outputObj = await runJsOverrideOnConfig(code, outputObj);
      }
      applyRequiredF50Fields(outputObj, { preservedSecret, preserveConfig: !generated });
      assertYamlRootMap(outputObj, 'template.yaml 覆写结果');
    } catch (e) {
      createToast(`覆写执行失败<br>${safeTextToHtml(e.message || e)}`, 'red', 9000);
      return false;
    }

    const write = await writeYamlObjectAtomic(templatePath, outputObj, {
      label: 'template.yaml',
      marker: generated ? GENERATED_TEMPLATE_MARKER : '',
      backup: false,
      backupTag: 'override',
    });
    if (!write.ok) {
      createToast(`覆写结果写入失败；原模板未被覆盖<br>${safeTextToHtml(write.content || '')}`, 'red', 10000);
      return false;
    }
    return true;
  };




  const writeRuntimeConfigFromTemplate = async (
    sources = [],
    {
      backup = true,
      showToast = false,
      forceTemplate = false,
      localProviderFiles = false,
    } = {},
  ) => {
    await loadProviderUserAgent();
    const cleanSources = normalizeSubSourceList(sources);
    appendTemplateFlowDebug(`enter writeRuntimeConfigFromTemplate json_bridge=1 forceTemplate=${forceTemplate ? '1' : '0'} sources=${cleanSources.length}`);

    const writeCheckStart = async () => {
      await runShellWithRoot(`
        cat > ${shellQuote(KANO_TEMPLATE_WRITE_CHECK)} <<'KANO_WRITE_CHECK_EOF'
mode=template
step=enter
sources_count=${cleanSources.length}
forceTemplate=${forceTemplate ? '1' : '0'}
template=${CLASH_TEMPLATE}
config=${CLASH_CONFIG}
yaml_bridge=${YAML_BRIDGE_VERSION}
KANO_WRITE_CHECK_EOF
        printf 'time=%s\\n' "$(date +%Y-%m-%dT%H:%M:%S%z 2>/dev/null)" >> ${shellQuote(KANO_TEMPLATE_WRITE_CHECK)}
        `, 10 * 1000);
    };

    let configCommitted = false;
    const fail = async (step, message) => {
      const detail = sanitizeSubscriptionSecrets(String(message || 'unknown error'));
      await runShellWithRoot(`
        {
          echo 'failed_rc=1'
          echo ${shellQuote(`failed_step=${step}`)}
          printf 'failed_time=%s\\n' "$(date +%Y-%m-%dT%H:%M:%S%z 2>/dev/null)"
        } >> ${shellQuote(KANO_TEMPLATE_WRITE_CHECK)}
        `, 10 * 1000);
      appendTemplateFlowDebug(`writeRuntimeConfigFromTemplate failed step=${step} detail=${detail.replace(/[\r\n]+/g, ' ').slice(0, 500)}`);
      const checkRes = await runShellWithRoot(`cat ${shellQuote(KANO_TEMPLATE_WRITE_CHECK)} 2>/dev/null || true`, 10 * 1000);
      createToast(
        `${configCommitted ? "配置已写入，但来源标记提交失败；本次应用失败" : "生成运行配置失败，config.yaml 未提交"}<br>${safeTextToHtml(detail)}<br><br>[kano_template_write_check.out]<br>${safeTextToHtml(checkRes.content || '')}`,
        'red',
        12000,
      );
      return false;
    };

    await writeCheckStart();

    if (cleanSources.length == 0) return fail('validate_sources', '没有订阅链接；无法生成运行配置');
    const invalidSource = cleanSources.find((source) => !isHttpUrl(source.url));
    if (invalidSource) return fail('validate_sources', `订阅链接格式不正确：${invalidSource.url}`);

    const storage = await ensurePolicyStorage();
    if (!storage.ok) return fail('prepare_policy_storage', storage.content || '策略文件目录准备失败');

    const read = await readYamlObject(CLASH_TEMPLATE, 'template.yaml', { generatedMarker: true });
    if (!read.ok) return fail('read_template', read.message || 'template.yaml 无法读取');

    const generated = read.generated;
    let normalized;
    try {
      normalized = normalizeManagedTemplateObject(read.value, cleanSources, {
        generated,
        emptyProviderUrls: false,
        localProviderFiles,
      });
    } catch (e) {
      return fail('normalize_runtime_object', e.message || String(e));
    }

    const runtimeOptions = await kprReadOptions().catch(() => null);
    if (runtimeOptions && typeof syncConfigIpv6Preference === 'function') syncConfigIpv6Preference(normalized.config, runtimeOptions, { force: true });

    const write = await writeYamlObjectAtomic(CLASH_CONFIG, normalized.config, {
      label: 'config.yaml',
      marker: generated ? GENERATED_TEMPLATE_MARKER : '',
      backup,
      backupTag: 'runtime',
      configSource: 'template.yaml',
      runtimeOptions,
    });
    if (!write.ok) return fail('validate_or_commit_runtime', write.content || '运行配置验证或提交失败');

    configCommitted = true;


    const oldSize = ((write.content.split('\n').find((line) => line.startsWith('YAML_OLD_SIZE=')) || '').replace(/^YAML_OLD_SIZE=/, '').trim());
    const newSize = ((write.content.split('\n').find((line) => line.startsWith('YAML_NEW_SIZE=')) || '').replace(/^YAML_NEW_SIZE=/, '').trim());
    await runShellWithRoot(`
        {
          echo ${shellQuote(`old_sha=${write.oldHash || ''}`)}
          echo ${shellQuote(`old_size=${oldSize || '0'}`)}
          echo ${shellQuote(`new_sha=${write.newHash || ''}`)}
          echo ${shellQuote(`new_size=${newSize || '0'}`)}
          echo 'step=committed'
          echo ${shellQuote(`provider_count=${cleanSources.length}`)}
          echo ${shellQuote(`provider_url_count=${cleanSources.length}`)}
          echo ${shellQuote(`runtime_rules_count=${normalized.rulesCount}`)}
          echo ${shellQuote(`runtime_group_count=${normalized.groupCount}`)}
          echo ${shellQuote(`providers=${normalized.providerNames.join(',')}`)}
          echo ${shellQuote(`commit_unchanged=${write.unchanged ? '1' : '0'}`)}
          printf 'committed_time=%s\\n' "$(date +%Y-%m-%dT%H:%M:%S%z 2>/dev/null)"
        } >> ${shellQuote(KANO_TEMPLATE_WRITE_CHECK)}
        `, 15 * 1000);

    appendTemplateFlowDebug(`writeRuntimeConfigFromTemplate committed json_bridge=1 providers=${normalized.providerNames.join(',')} unchanged=${write.unchanged ? '1' : '0'}`);
    if (showToast) {
      createToast(
        '运行配置已通过结构检查并写入',
        'green',
        8000,
      );
    }
    return true;
  };


  const inspectTemplateNodeSources = async () => {
    const res = await runShellWithRoot(`
        TEMPLATE=${shellQuote(CLASH_TEMPLATE_BASE)}
        [ -s "$TEMPLATE" ] || TEMPLATE=${shellQuote(CLASH_TEMPLATE)}
        YQ=${shellQuote(`${CLASH_DIR}/Tools/yq_linux_arm64`)}
        ${prepareYqRuntimeCmd()}
        if [ ! -s "$TEMPLATE" ]; then
          echo "TEMPLATE_NODE_CHECK=missing"
          exit 0
        fi
        if [ ! -x "$YQ" ]; then
          if grep -Eq '^[[:space:]]*-[[:space:]]*name[[:space:]]*:' "$TEMPLATE" 2>/dev/null || grep -Eq '^[[:space:]]*url[[:space:]]*:[[:space:]]*https?://' "$TEMPLATE" 2>/dev/null; then
            echo "TEMPLATE_NODE_CHECK=has_nodes"
          else
            echo "TEMPLATE_NODE_CHECK=no_nodes"
          fi
          exit 0
        fi
        "$YQ" e '.' "$TEMPLATE" >/dev/null 2>/data/kano_template_node_check.err || {
          echo "TEMPLATE_NODE_CHECK=invalid"
          cat /data/kano_template_node_check.err 2>/dev/null
          rm -f /data/kano_template_node_check.err
          exit 0
        }
        rm -f /data/kano_template_node_check.err
        proxy_count="$("$YQ" e '(.proxies // []) | length' "$TEMPLATE" 2>/dev/null)"
        provider_url_count="$("$YQ" e '[(."proxy-providers" // {})[] | (.url // "")] | .[]' "$TEMPLATE" 2>/dev/null | grep -Ec '^https?://' || true)"
        echo "$proxy_count" | grep -Eq '^[0-9]+$' || proxy_count=0
        echo "$provider_url_count" | grep -Eq '^[0-9]+$' || provider_url_count=0
        if [ "$proxy_count" -gt 0 ] || [ "$provider_url_count" -gt 0 ]; then
          echo "TEMPLATE_NODE_CHECK=has_nodes"
        else
          echo "TEMPLATE_NODE_CHECK=no_nodes"
        fi
        echo "proxy_count=$proxy_count"
        echo "provider_url_count=$provider_url_count"
        `);
    const status = ((String(res.content || '').split('\n').find((line) => line.startsWith('TEMPLATE_NODE_CHECK=')) || '')
      .replace(/^TEMPLATE_NODE_CHECK=/, '')
      .trim());
    return {
      ok: res.success,
      status,
      hasNodes: status == 'has_nodes',
      content: res.content || '',
    };
  };
// @part sanitize
  const sanitizeConfigForTProxy = async ({ showToast = false, errorToast = true } = {}) => {
    let runtimeOptions;
    try {
      runtimeOptions = await kprReadOptions();
    } catch (error) {
      if (errorToast) createToast(safeTextToHtml(error.message || String(error)), 'red', 9000);
      return false;
    }
    const runtimeRes = await runShellWithRoot(`
        echo "config_source=$(sed -n 's/^KANO_CONFIG_SOURCE=//p' ${shellQuote(CLASH_CONFIG_SOURCE_FILE)} 2>/dev/null | head -n 1)"
        `, 15 * 1000);
    if (!runtimeRes.success) {
      if (errorToast) createToast(`无法读取配置自检环境<br>${safeTextToHtml(runtimeRes.content || '')}`, 'red', 9000);
      return false;
    }
    const values = {};
    String(runtimeRes.content || '').split('\n').forEach((line) => {
      const index = line.indexOf('=');
      if (index > 0) values[line.slice(0, index).trim()] = line.slice(index + 1).trim();
    });
    const trafficMode = runtimeOptions.traffic_mode;
    const ipv6Enabled = runtimeOptions.ipv6 == 'on';
    const storage = await ensurePolicyStorage();
    if (!storage.ok) {
      if (errorToast) createToast(`配置自检失败<br>${safeTextToHtml(storage.content || '')}`, 'red', 9000);
      return false;
    }

    const read = await readYamlObject(CLASH_CONFIG, 'config.yaml');
    if (!read.ok) {
      if (errorToast) createToast(`配置自检与修复失败；原 config.yaml 未改写<br>${safeTextToHtml(read.message || '')}`, 'red', 10000);
      return false;
    }

    let config;
    try {
      config = cloneJsonValue(read.value);
      applyRequiredF50Fields(config, { preserveConfig: values.config_source === 'subscription_original' });
      if (typeof syncConfigIpv6Preference === 'function') {
        syncConfigIpv6Preference(config, runtimeOptions, {
          force: !['subscription_original', 'uploaded_config'].includes(values.config_source),
        });
      }

      const preserveUserRules = ['subscription_original', 'uploaded_config'].includes(values.config_source);
      if (config['rule-providers'] != null) {
        if (!isPlainYamlObject(config['rule-providers'])) throw new Error('rule-providers 必须是映射对象');
        const managedPaths = {
          kano_reject_domain: CLASH_SAFE_REJECT_DOMAIN_FILE,
          kano_direct_domain: CLASH_SAFE_DIRECT_DOMAIN_FILE,
          kano_direct_ip: CLASH_SAFE_DIRECT_IP_FILE,
          kano_proxy_domain: CLASH_SAFE_PROXY_DOMAIN_FILE,
        };
        if (!preserveUserRules) {
          Object.entries(managedPaths).forEach(([name, path]) => {
            if (isPlainYamlObject(config['rule-providers'][name])) config['rule-providers'][name].path = path;
          });
        }
      }
    } catch (e) {
      if (errorToast) createToast(`配置自检与修复失败；原 config.yaml 未改写<br>${safeTextToHtml(e.message || e)}`, 'red', 10000);
      return false;
    }

    let shaped;
    try { shaped = await kprShapeRuntimeConfig(config, runtimeOptions); }
    catch (error) { if (errorToast) createToast(safeTextToHtml(error.message || String(error)), 'red', 9000); return false; }
    if (!['subscription_original', 'uploaded_config'].includes(values.config_source)) {
      const wantIpv6 = runtimeOptions.ipv6 === 'on';
      const syncNotices = [];
      if (Object.prototype.hasOwnProperty.call(read.value, 'ipv6') && typeof read.value.ipv6 === 'boolean' && read.value.ipv6 !== wantIpv6) syncNotices.push('ipv6');
      if (isPlainYamlObject(read.value.dns) && Object.prototype.hasOwnProperty.call(read.value.dns, 'ipv6') && typeof read.value.dns.ipv6 === 'boolean' && read.value.dns.ipv6 !== wantIpv6) syncNotices.push('dns.ipv6');
      if (syncNotices.length) shaped['x-f50-overridden'] = [...new Set([...(shaped['x-f50-overridden'] || []), ...syncNotices])];
    }
    const write = JSON.stringify(shaped) === JSON.stringify(read.value)
      ? { ok: true }
      : await kprBaseWriteYamlObjectAtomic(CLASH_CONFIG, shaped, { label: 'config.yaml', backup: true, backupTag: 'f50_sanitize' });
    if (!write.ok) {
      if (errorToast) createToast(`配置自检与修复失败；原 config.yaml 未改写<br>${safeTextToHtml(write.content || '')}`, 'red', 12000);
      return false;
    }
    const overridden = shaped['x-f50-overridden'] || [];
    if (showToast || overridden.length) {
      createToast(
        `配置已整理<br>${escapeHtml(trafficMode.toUpperCase())} · IPv6 ${ipv6Enabled ? '已开启' : '已关闭'} · 端口 ${F50_PORTS.tproxy}`
          + (overridden.length ? `<br>已按接管要求纠正：${escapeHtml(overridden.join('、'))}` : ''),
        overridden.length ? 'yellow' : 'green',
        6000,
      );
    }
    return true;
  };
