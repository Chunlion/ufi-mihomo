  const startClashServiceClean = async ({stopFirst=false}={}) => {
    let response;
    try {
      if (!(await ensureCompatBackend())) response = {success:false, content:'F50_BACKEND_REQUIRED'};
      else response = await runShellWithRoot(buildF50StartScript(stopFirst ? 'restart' : 'start'), 120000);
    } catch (error) {
      if (error?.name === 'OperationCancelled') throw error;
      response = {success:false, content:error?.message || String(error)};
    }
    invalidateStatusSnapshot();
    return f50StartResult(response);
  };






  const createConfigRollbackPoint = async (label = 'runtime') => {
    const safeLabel = String(label || 'runtime').replace(/[^A-Za-z0-9_]/g, '_');
    const res = await runShellWithRoot(`
        CONFIG=${shellQuote(CLASH_CONFIG)}
        stamp="$(date +%Y%m%d%H%M%S 2>/dev/null)"
        [ -n "$stamp" ] || stamp="$(cat /proc/uptime 2>/dev/null | cut -d. -f1)"
        backup="$CONFIG.before_${safeLabel}_\${stamp}_$$"
        if [ -f "$CONFIG" ]; then
          cp "$CONFIG" "$backup" || exit 1
          rm -f "$backup.source" "$backup.source.absent" || exit 1
          if [ -f ${shellQuote(CLASH_CONFIG_SOURCE_FILE)} ]; then
            cp ${shellQuote(CLASH_CONFIG_SOURCE_FILE)} "$backup.source" || exit 1
          else
            touch "$backup.source.absent" || exit 1
          fi
          chmod 600 "$backup" || exit 1
          echo "CONFIG_ROLLBACK=$backup"
        else
          echo "CONFIG_ROLLBACK="
        fi
        `);
    if (!res.success) return null;
    const line = String(res.content || '').split('\n').find((item) => item.startsWith('CONFIG_ROLLBACK='));
    if (line === undefined) return null;
    return line.replace(/^CONFIG_ROLLBACK=/, '').trim();
  };

  const restoreConfigRollbackPoint = async (rollbackPath='',context='回滚',{showToast=true}={}) => {
  if (!rollbackPath) return false;
  const stagePath=CLASH_CONFIG+'.kano_rollback_'+Date.now()+'_'+createRandomString(6);
  const prepared=await runShellWithRoot(`set -e
umask 077
BACKUP=${shellQuote(rollbackPath)}
STAGE=${shellQuote(stagePath)}
[ -s "$BACKUP" ] && [ ! -L "$BACKUP" ] || exit 1
cp "$BACKUP" "$STAGE" && chmod 600 "$STAGE" || exit 1
if [ -f "$BACKUP.source" ]; then echo SOURCE_STATE=present
elif [ -f "$BACKUP.source.absent" ]; then echo SOURCE_STATE=absent
else echo SOURCE_STATE=unchanged; fi`,15000);
  let restored={ok:false,content:prepared.content};
  if (prepared.success) restored=await commitStagedYaml({targetPath:CLASH_CONFIG,stagePath,backup:false,
    preserveSecret:false,sourceStagePath:/^SOURCE_STATE=present$/m.test(prepared.content)?rollbackPath+'.source':null,
    removeSource:/^SOURCE_STATE=absent$/m.test(prepared.content)});
  if (showToast) createToast(escapeHtml(context)+(restored.ok?'失败；已恢复旧配置与来源标记':'失败，且配置未能回滚'),restored.ok?'yellow':'red',9000);
  return restored.ok;
};

  const restoreOrRemoveConfigAtRollback = async (rollbackPath = '', context = '回滚') => {
    if (rollbackPath) {
      return await restoreConfigRollbackPoint(rollbackPath, context, { showToast: false });
    }
    const removed = await runShellWithRoot(`
      rm -f ${shellQuote(CLASH_CONFIG)} 2>/dev/null || exit 1
      [ ! -e ${shellQuote(CLASH_CONFIG)} ] || exit 1
      echo CONFIG_ROLLBACK_RESTORED_ABSENT
    `, 15 * 1000);
    return !!removed.success && String(removed.content || '').includes('CONFIG_ROLLBACK_RESTORED_ABSENT');
  };

  const restartClashWithConfigRollback = async (rollbackPath = null, context = '重启') => {
    appendTemplateFlowDebug(`enter restartClashWithConfigRollback context=${context}`);
    const ok = await restartClashOk({ skipCheck: true });
    appendTemplateFlowDebug(`leave restartClashWithConfigRollback ok=${ok ? '1' : '0'} context=${context}`);
    if (ok) return true;

    if (rollbackPath === null) {
      createToast(
        `${escapeHtml(context)}失败，且没有可用的 config.yaml 回滚点；已清理运行规则以避免断网。`,
        'red',
        12000,
      );
      await isMMRunning();
      return false;
    }

    if (rollbackPath === '') {
      const removed = await restoreOrRemoveConfigAtRollback('', context);
      await networkRescue({ showOutput: false });
      createToast(
        removed
          ? `${escapeHtml(context)}失败；写入前没有 config.yaml，已移除新配置并清理网络规则。`
          : `${escapeHtml(context)}失败；写入前没有 config.yaml，且新配置移除失败。`,
        removed ? 'yellow' : 'red',
        12000,
      );
      await isMMRunning();
      return false;
    }

    appendTemplateFlowDebug(`restart failed, restoring config rollback=${rollbackPath}`);
    const restored = await restoreConfigRollbackPoint(rollbackPath, context, { showToast: false });
    if (!restored) {
      createToast(`${escapeHtml(context)}失败，且上一份 config.yaml 未能回滚。`, 'red', 12000);
      await isMMRunning();
      return false;
    }

    createToast('新配置启动失败，正在尝试用上一份 config.yaml 恢复核心…', 'yellow', 9000);
    const recoveryOk = await restartClashOk({ skipCheck: true });
    appendTemplateFlowDebug(`rollback recovery restart result=${recoveryOk ? '1' : '0'} context=${context}`);
    if (recoveryOk) {
      createToast(`${escapeHtml(context)}失败；上一份 config.yaml 已恢复，核心已重新启动。`, 'yellow', 12000);
    } else {
      await networkRescue({ showOutput: false });
      createToast(`${escapeHtml(context)}失败；旧配置也未能启动，已停止核心并清理 TProxy/DNS 规则。`, 'red', 12000);
    }
    await isMMRunning();
    return false;
  };


  const saveTemplate = async (file, opener) => {
    const txId = `${Date.now()}_${createRandomString(6)}`;
    const txBase = `/data/kano_template_upload_${txId}.base.yaml`;
    const txTemplate = `/data/kano_template_upload_${txId}.yaml`;
    let subRollbackPath = '';
    let subSourcesPersisted = false;
    let uploadedPath = '';
    try {
      const preserveSubscription = ['uploaded_config', 'subscription_original'].includes(await readConfigSource());
      uploadedPath = await uploadFileToDevice(file);
      const foundFile = await runShellWithRoot(`
                        [ -s ${shellQuote(uploadedPath)} ] && echo 1 || echo 0
                    `);
      if (String(foundFile.content || '').trim() != '1') {
        throw '上传失败';
      }

      const stageRes = await runShellWithRoot(`
        set -e
        mkdir -p /data ${shellQuote(`${CLASH_DIR}/Tools`)}
        mv ${shellQuote(uploadedPath)} ${shellQuote(txBase)}
        cp ${shellQuote(txBase)} ${shellQuote(txTemplate)}
        chmod 600 ${shellQuote(txBase)} ${shellQuote(txTemplate)}
        [ -s ${shellQuote(txBase)} ] && [ -s ${shellQuote(txTemplate)} ] && echo TEMPLATE_STAGED
      `);
      if (!stageRes.success || !String(stageRes.content || '').includes('TEMPLATE_STAGED')) {
        throw stageRes.content || '模板临时落盘失败';
      }
      const yamlCheckRes = await runShellWithRoot(`
        YQ=${shellQuote(`${CLASH_DIR}/Tools/yq_linux_arm64`)}
        ${prepareYqRuntimeCmd()}
        TEMPLATE=${shellQuote(txBase)}
        ${yqExecutableCheckCmd()}
        "$YQ" e '.' "$TEMPLATE" >/dev/null 2>/data/kano_template_upload_check.err || {
          echo "TEMPLATE_YAML_INVALID:"
          cat /data/kano_template_upload_check.err 2>/dev/null
          rm -f /data/kano_template_upload_check.err
          exit 1
        }
        upload_root_type="$("$YQ" e 'type' "$TEMPLATE" 2>/dev/null)"
        [ "$upload_root_type" = "!!map" ] || {
          echo "TEMPLATE_ROOT_NOT_MAP: 上传模板顶层必须是 YAML 映射，当前类型=$upload_root_type"
          exit 1
        }
        rm -f /data/kano_template_upload_check.err
        echo "TEMPLATE_YAML_OK"
      `, 30 * 1000);
      if (!yamlCheckRes.success) {
        throw yamlCheckRes.content || '模板 YAML 校验未通过；已保留原 template.base.yaml 与 template.yaml';
      }

      let savedSources = await readSavedSubSourcesForTemplate();
      let templateSubSourcesToPersist = [];
      let templateSubSyncMessage = '';
      const templateSources = await readTemplateProviderSubSources(txBase, txTemplate);
      if (preserveSubscription) {
        savedSources = templateSources;
      } else if (templateSources.length > 0) {
        const savedKey = normalizeSubSourceList(savedSources).map((source) => source.url).join('\n');
        const templateKey = normalizeSubSourceList(templateSources).map((source) => source.url).join('\n');
        if (savedSources.length == 0) {
          savedSources = templateSources;
          templateSubSourcesToPersist = templateSources;
          templateSubSyncMessage = '已从模板 proxy-providers 导入订阅链接，并统一命名为 Provider1、Provider2 等。';
        } else if (savedKey != templateKey) {
          const oldSources = normalizeSubSourceList(savedSources);
          const newSources = normalizeSubSourceList(templateSources);
          const confirmed = await askConfirm(
            `mm_template_sub_replace_confirm_${createRandomString(4)}`,
            '替换订阅链接？',
            `模板包含 ${newSources.length} 个订阅链接；将替换当前已保存的 ${oldSources.length} 个链接。`,
            '替换',
            '取消',
            opener,
          );
          if (!confirmed) return false;
          const oldCount = savedSources.length;
          savedSources = templateSources;
          templateSubSourcesToPersist = templateSources;
          templateSubSyncMessage = `已按新模板的 proxy-providers 替换订阅链接：${oldCount} 个 → ${templateSources.length} 个。`;
        } else {
          savedSources = templateSources;
        }
      }
      if (!(await prepareTemplateFromBase(savedSources, { templateBasePath: txBase, templatePath: txTemplate, backup: false }))) {
        throw '准备模板失败；已保留原 template.base.yaml 与 template.yaml';
      }
      if (templateSubSourcesToPersist.length > 0) {
        const subBackupRes = await runShellWithRoot(`
          SUB=${shellQuote(CLASH_SUB_URLS)}
          BACKUP=${shellQuote(`/data/kano_subscription_urls_before_template_${txId}.txt`)}
          if [ -f "$SUB" ]; then
            cp "$SUB" "$BACKUP" || exit 1
            echo "SUB_ROLLBACK=$BACKUP"
          else
            echo "SUB_ROLLBACK="
          fi
        `, 10 * 1000);
        if (!subBackupRes.success) {
          throw `备份旧订阅链接失败\n${subBackupRes.content || ''}`.trim();
        }
        subRollbackPath = ((String(subBackupRes.content || '').split('\n').find((line) => line.startsWith('SUB_ROLLBACK=')) || '')
          .replace(/^SUB_ROLLBACK=/, '')
          .trim());
        subSourcesPersisted = true;
        if (!(await persistSubSourcesForTemplate(
          templateSubSourcesToPersist,
          SUB_RULE_MODE_TEMPLATE,
          await readSavedSubConvertMode(),
        ))) {
          throw '订阅链接写入失败；已保留原 template.base.yaml 与 template.yaml';
        }
      }
      const committed = await commitStagedYaml({
        targetPath: CLASH_TEMPLATE,
        stagePath: txTemplate,
        label: 'template.yaml',
        backup: true,
        backupTag: 'template_upload',
        baseStagePath: txBase,
        basePath: CLASH_TEMPLATE_BASE,
      });
      if (!committed.ok) {
        throw committed.content || '模板提交失败；已尝试恢复原模板';
      }
      await runShellWithRoot(pruneKanoBackupsCmd(), 10 * 1000).catch(() => {});
      if (templateSubSyncMessage) {
        createToast(templateSubSyncMessage, 'yellow', 7000);
      }
      createToast('模板已保存；请在“配置与规则”中点击“应用模板”写入 config.yaml。', 'green');
      return true;
    } catch (e) {
      console.error(e);
      if (subSourcesPersisted) {
        await runShellWithRoot(`
          SUB=${shellQuote(CLASH_SUB_URLS)}
          BACKUP=${shellQuote(subRollbackPath)}
          mkdir -p ${shellQuote(CLASH_PROXY_DIR)}
          if [ -n "$BACKUP" ] && [ -f "$BACKUP" ]; then
            cp "$BACKUP" "$SUB" 2>/dev/null || true
          else
            : > "$SUB"
          fi
          chmod 600 "$SUB" 2>/dev/null || true
        `, 10 * 1000);
      }
      createToast(
        `模板上传失败<br>${textToHtml(sanitizeSubscriptionSecrets(e && e.message ? e.message : e || '未返回错误信息'))}`,
        'red',
        9000,
      );
      return false;
    } finally {
      if (uploadedPath) await hostRunShellWithRoot.call(globalThis, `rm -f ${shellQuote(uploadedPath)}`, 5000);
      await runShellWithRoot(`
        rm -f ${shellQuote(txBase)} ${shellQuote(txTemplate)} ${shellQuote(`${txBase}.new`)} ${shellQuote(`${txTemplate}.new`)} ${shellQuote(subRollbackPath)} 2>/dev/null || true
      `, 5000);
    }
  };
