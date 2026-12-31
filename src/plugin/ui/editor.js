    const readEditableLocalFile = async (fileInfo) => {
      const allowedFile = fileInfo && findEditableLocalFile(fileInfo.path);
      if (!allowedFile) return { ok: false, exists: false, content: '', message: '该文件不在允许编辑的列表中' };
      const res = await runShellWithRoot(`
        FILE=${shellQuote(allowedFile.path)}
        if [ -f "$FILE" ]; then
          timeout 8s cat "$FILE"
        else
          echo __KANO_FILE_MISSING__
        fi
      `, 12 * 1000);
      const content = String(res.content || '');
      const missing = content.trim() == '__KANO_FILE_MISSING__';
      return {
        ok: res.success,
        exists: res.success && !missing,
        content: missing ? '' : content,
        message: res.success ? '' : sanitizeSubscriptionSecrets(content),
      };
    };

    const uploadEditorContent = async (content, filename) => {
      const uploadedPath = await uploadFileToDevice(
        new File([content], filename, { type: 'text/plain;charset=utf-8' }),
      );
      try {
        const found = await runShellWithRoot(`[ -f ${shellQuote(uploadedPath)} ] && echo 1 || echo 0`);
        if (!found.success || String(found.content || '').trim() != '1') throw new Error('未找到已上传的文件');
        return uploadedPath;
      } catch (error) {
        await hostRunShellWithRoot.call(globalThis, `rm -f ${shellQuote(uploadedPath)}`, 5000);
        throw error;
      }
    };

    const commitUploadedConfigWithValidation = async (uploadedPath, controllerInfo = null) => {
      const rollbackPath = await createConfigRollbackPoint('uploaded_config');
      if (rollbackPath === null) {
        await runShellWithRoot(`rm -f ${shellQuote(uploadedPath)} 2>/dev/null || true`);
        createToast('无法创建 config.yaml 回滚点；写入已取消，原 config.yaml 未改动。', 'red', 9000);
        return false;
      }
      const rollbackUploadedConfig = (context) => restoreOrRemoveConfigAtRollback(rollbackPath, context);
      const stagePath = `${CLASH_CONFIG}.kano_upload_stage`;
      const stageRes = await runShellWithRoot(`
        set -e
        mkdir -p ${shellQuote(CLASH_PROXY_DIR)}
        rm -f ${shellQuote(stagePath)} 2>/dev/null || true
        mv ${shellQuote(uploadedPath)} ${shellQuote(stagePath)}
        chmod 600 ${shellQuote(stagePath)}
        [ -s ${shellQuote(stagePath)} ] && echo STAGE_OK
      `);
      if (!stageRes.success) {
        await runShellWithRoot(`rm -f ${shellQuote(stagePath)} ${shellQuote(uploadedPath)} 2>/dev/null || true`);
        createToast(`配置暂存失败；原 config.yaml 未改动<br>${safeTextToHtml(stageRes.content || '')}`, 'red', 9000);
        return false;
      }
      const committed = await commitStagedYaml({targetPath: CLASH_CONFIG, stagePath,
        label: 'config.yaml', backup: true, backupTag: 'uploaded_config', configSource: 'uploaded_config'});
      const commitRes = {success: committed.ok, content: committed.content};
      if (!commitRes.success) {
        await runShellWithRoot(`rm -f ${shellQuote(stagePath)} 2>/dev/null || true`);
        const restored = await rollbackUploadedConfig('上传配置');
        createToast(
          `config.yaml 写入失败，${restored ? '已恢复写入前状态' : '且写入前状态恢复失败'}<br>${safeTextToHtml(commitRes.content || '')}`,
          restored ? 'yellow' : 'red',
          10000,
        );
        return false;
      }
      if (!(await sanitizeConfigForTProxy({ showToast: false, errorToast: false }))) {
        const restored = await rollbackUploadedConfig('上传配置自检');
        createToast(
          restored ? '配置整理失败；已恢复写入前状态' : '配置整理失败，且写入前状态恢复失败',
          restored ? 'yellow' : 'red',
          10000,
        );
        return false;
      }
      const reloadRes = await reloadConfigHot(controllerInfo);
      if (reloadRes.success) {
        const rulesOk = await reapplyPolicyRulesSilent();
        if (rulesOk) {
          createToast('config.yaml 已加载，网络策略已应用', 'green', 7000);
          await isMMRunning();
          return true;
        }
        const restored = await rollbackUploadedConfig('上传配置运行态检查');
        const recoveryReload = restored ? await reloadConfigHot(controllerInfo) : { success: false };
        const recoveryOk = recoveryReload.success
          && await reapplyPolicyRulesSilent();
        if (!recoveryOk) {
          await networkRescue({ showOutput: false });
        }
        createToast(
          restored && recoveryOk
            ? '新配置运行态检查失败；已恢复写入前的配置与网络策略'
            : '新配置运行态检查失败，且写入前运行状态未能完整恢复',
          restored && recoveryOk ? 'yellow' : 'red',
          10000,
        );
        await isMMRunning();
        return false;
      }
      createToast('热加载失败；正在通过重启应用配置…', 'yellow', 7000);
      return await restartClashWithConfigRollback(rollbackPath, '上传配置后重启');
    };

    const saveConfig = async (content) => {
      try {
        const controllerInfo = await buildControllerInfo();
        const uploadedPath = await uploadEditorContent(content, 'config.yaml');
        return await commitUploadedConfigWithValidation(uploadedPath, controllerInfo);
      } catch (e) {
        createToast(`配置上传失败<br>${safeTextToHtml(e && e.message ? e.message : e)}`, 'red', 9000);
        return false;
      }
    };

    const writeEditableLocalFile = async (fileInfo, text, opener) => {
      const allowedFile = fileInfo && findEditableLocalFile(fileInfo.path);
      if (!allowedFile) {
        createToast('该文件不在允许编辑的列表中', 'red');
        return false;
      }
      const content = String(text || '');
      if (!allowedFile.allowEmpty && !content.trim()) {
        createToast(`${escapeHtml(allowedFile.label)} 不能为空`, 'red');
        return false;
      }
      if (allowedFile.path == CLASH_CONFIG) return await saveConfig(content);
      if (allowedFile.path === CLASH_TEMPLATE) {
        const staged = await stageTextBesideTarget(CLASH_TEMPLATE, content, 'template.yaml');
        const written = staged.ok
          ? await commitStagedYaml({ targetPath: CLASH_TEMPLATE, stagePath: staged.stagePath, label: 'template.yaml' })
          : staged;
        if (!written.ok) createToast(safeTextToHtml(written.content || written.message || '模板保存失败'), 'red', 9000);
        else createToast('template.yaml 已保存。应用模板时会从 template.base.yaml 重新生成。', 'green', 7000);
        return written.ok;
      }
      if (allowedFile.path === CLASH_TEMPLATE_BASE) {
        return await saveTemplate(new File([content], allowedFile.label, { type: 'text/yaml;charset=utf-8' }), opener);
      }
      if (allowedFile.path == CLASH_OVERRIDE_JS) return await saveJsOverrideText(content);
      if (allowedFile.path == CLASH_SUB_URLS) {
        const invalidLineIndex = content.split(/\r?\n/).findIndex((line) => {
          const value = line.trim();
          if (!value || (value.startsWith('#') && !value.startsWith(SUB_DISABLED_MARKER))) return false;
          const storedLine = value.startsWith(SUB_DISABLED_MARKER)
            ? value.slice(SUB_DISABLED_MARKER.length).trim()
            : value;
          return !isHttpUrl((storedLine.split(/\s+/)[0] || '').trim());
        });
        if (invalidLineIndex >= 0) {
          createToast(`subscription_urls.txt 第 ${invalidLineIndex + 1} 行不是有效的 HTTP(S) 订阅地址`, 'red', 9000);
          return false;
        }
        const sources = parseStoredSubSourcesFromText(content);
        if (sources.length == 0 && !content.trim()) return await clearSubSourceFile();
        return await saveSubSources(
          sources,
          parseSubRuleModeFromText(content),
          /^# KANO_SUB_CONVERT_MODE=/m.test(content)
            ? parseSubConvertModeFromText(content) : await readSavedSubConvertMode(),
        );
      }
      if ([CLASH_RULE_OVERRIDE_JSON, CLASH_RULE_OVERRIDE_APPLIED_JSON].includes(allowedFile.path) && content.trim()) {
        try {
          const parsed = JSON.parse(content);
          if (!isPlainYamlObject(parsed)) throw new Error('配置根节点必须是对象');
        } catch (e) {
          createToast(`${escapeHtml(allowedFile.label)} JSON 无效：${escapeHtml(e && e.message ? e.message : e)}`, 'red', 9000);
          return false;
        }
      }

      let uploadedPath = '';
      try {
        uploadedPath = await uploadEditorContent(content, allowedFile.label);
        const targetDir = allowedFile.path.replace(/\/[^/]+$/, '') || '/';
        const res = await runShellWithRoot(`
          set -e
          TARGET=${shellQuote(allowedFile.path)}
          [ ! -L "$TARGET" ] || { echo "TARGET_SYMLINK_REJECTED: $TARGET"; exit 1; }
          NEW="$TARGET.kano_new.$$"
          trap 'rm -f "$NEW" 2>/dev/null || true' EXIT
          mkdir -p ${shellQuote(targetDir)}
          mv ${shellQuote(uploadedPath)} "$NEW"
          chmod 600 "$NEW"
          mv -f "$NEW" "$TARGET"
          trap - EXIT
          echo FILE_SAVED
        `);
        if (res.success && typeof invalidateStatusSnapshot === 'function') invalidateStatusSnapshot();
        createToast(
          res.success ? `${escapeHtml(allowedFile.label)} 已保存` : `${escapeHtml(allowedFile.label)} 保存失败<br>${safeTextToHtml(res.content || '')}`,
          res.success ? 'green' : 'red',
          7000,
        );
        return res.success;
      } catch (e) {
        createToast(`${escapeHtml(allowedFile.label)} 保存失败<br>${safeTextToHtml(e && e.message ? e.message : e)}`, 'red', 9000);
        return false;
      } finally {
        if (uploadedPath) await hostRunShellWithRoot.call(globalThis, `rm -f ${shellQuote(uploadedPath)}`, 5000);
      }
    };

    const showEditableLocalFilesDialog = async (opener) => {
      const files = editableLocalFiles();
      const options = files
        .map((fileInfo) => `<option value="${escapeHtml(fileInfo.path)}">${escapeHtml(fileInfo.label)}</option>`)
        .join('');
      const { el, close: closeToast } = createFixedToast(
        'mm_local_file_editor',
        `
          <div style="pointer-events:all;width:auto;max-width:960px;">
            <div class="title" style="margin:0">配置文件</div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:10px 0;">
              <select id="mm_local_file_select" style="min-width:0;flex:1 1 220px;padding:8px;">${options}</select>
              <button type="button" id="mm_local_file_reload_btn" style="font-size:clamp(12px,.66rem,14px)">读取</button>
            </div>
            <textarea id="mm_local_file_text" spellcheck="false" style="width:100%;height:min(52vh,480px);min-height:180px;padding:10px;background:#050b16;font-family:monospace;font-size:clamp(12px,.66rem,14px);line-height:1.5;resize:vertical;"></textarea>
            <div id="mm_local_file_status" style="min-height:1.4em;margin-top:6px;font-size:clamp(11.5px,.62rem,13px);opacity:.78;overflow-wrap:anywhere;"></div>
            <div class="kano-dialog-actions kano-actions-2" style="--kano-action-count:2;margin-top:10px;">
              <button type="button" id="mm_local_file_save_btn" style="font-size:clamp(12px,.66rem,14px)">保存</button>
              <button type="button" id="mm_local_file_close_btn" style="font-size:clamp(12px,.66rem,14px)">关闭</button>
            </div>
          </div>
        `,
      );
      fitDialogWidth(el, el.firstElementChild, 960);
      const select = el.querySelector('#mm_local_file_select');
      const reloadBtn = el.querySelector('#mm_local_file_reload_btn');
      const saveBtn = el.querySelector('#mm_local_file_save_btn');
      const textarea = el.querySelector('#mm_local_file_text');
      const status = el.querySelector('#mm_local_file_status');
      bindTextareaTabIndent(textarea);
      let readGeneration = 0, editorClosed = false, readyPath = '', loadedContent = '', conflicted = false;
      const isEditorDirty = () => !!readyPath && textarea.value !== loadedContent.replace(/\r\n?/g, '\n');
      const loadSelected = async () => {
        const fileInfo = findEditableLocalFile(select.value);
        if (!fileInfo || editorClosed) return;
        const generation = ++readGeneration;
        readyPath = '';
        conflicted = false;
        saveBtn.disabled = true;
        setButtonBusy(reloadBtn, true, '读取中\u2026');
        textarea.disabled = true;
        try {
          const result = await readEditableLocalFile(fileInfo);
          if (editorClosed || generation !== readGeneration || select.value !== fileInfo.path) return;
          textarea.value = result.content;
          loadedContent = result.content;
          if (result.ok) readyPath = fileInfo.path;
          status.textContent = result.ok ? fileInfo.path : '无法读取：' + (result.message || 'unknown');
        } catch (error) {
          if (!editorClosed && generation === readGeneration) status.textContent = String(error.message || error);
        } finally {
          if (!editorClosed && generation === readGeneration) {
            textarea.disabled = !readyPath;
            saveBtn.disabled = !readyPath;
            setButtonBusy(reloadBtn, false);
          }
        }
      };
      select.onchange = async () => {
        if (isEditorDirty() && !(await askConfirm('mm_local_file_switch_confirm', '切换前放弃修改？', '当前文件有未保存的编辑内容；切换文件或重读后将丢失修改。', '放弃并切换', '留在此文件', select))) {
          select.value = readyPath;
          return;
        }
        await loadSelected();
      };
      reloadBtn.onclick = async () => {
        if (isEditorDirty() && !(await askConfirm('mm_local_file_reload_confirm', '重新读取并放弃修改？', '当前文件有未保存的编辑内容；重新读取后会覆盖编辑器内容。', '继续读取', '取消', reloadBtn))) return;
        await loadSelected();
      };
      const closeBtn = el.querySelector('#mm_local_file_close_btn');
      const close = bindDialogKeyboard(el, closeToast, opener, closeBtn, select);
      closeBtn.onclick = createDirtyCloseGuard(() => { editorClosed = true; readGeneration++; close(); }, isEditorDirty, closeBtn);
      saveBtn.onclick = async () => {
        const fileInfo = findEditableLocalFile(select.value);
        if (!fileInfo || editorClosed || conflicted || readyPath !== fileInfo.path) return;
        const content = textarea.value, expectedContent = loadedContent;
        const saved = await runCriticalButtonOperation(`保存 ${fileInfo.label}`, saveBtn, '保存中\u2026', async () => {
          select.disabled = true; reloadBtn.disabled = true; textarea.readOnly = true;
          try {
            const current = await readEditableLocalFile(fileInfo);
            if (!current.ok || current.content !== expectedContent) {
              conflicted = true;
              status.textContent = '文件已变化或无法读取，请重新读取后保存';
              createToast('文件已变化或无法读取；未覆盖原文件，请重新读取后编辑','yellow',9000);
              return false;
            }
            const saved = await writeEditableLocalFile(fileInfo, content, saveBtn);
            if (saved && !editorClosed) await loadSelected();
            return saved;
          } finally { select.disabled = false; reloadBtn.disabled = false; textarea.readOnly = false; }
        });
        if (conflicted) saveBtn.disabled = true;
        return saved;
      };
      await loadSelected();
    };

    const editBtn = createActionButton('配置文件');
    editBtn.onclick = async () => {
      try {
        if (!(await ensureReady({ readOnly: true }))) return;
        await showEditableLocalFilesDialog(editBtn);
      } catch (error) {
        createToast(`无法打开配置文件<br>${safeTextToHtml(error && error.message ? error.message : error)}`, 'red', 9000);
      }
    };
