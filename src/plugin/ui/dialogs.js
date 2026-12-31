  // 外层也需调整宽度，否则宿主默认的窄窗口会继续限制内容。
  const fitDialogWidth = (el, target, maxWidth = 760) => {
    if (!el || !target || target.nodeType !== 1) return;
    target.classList.add('kano-dialog');
    target.style.boxSizing = 'border-box';
    target.style.width = '100%';
    target.style.maxWidth = '100%';
    const apply = () => {
      try {
        const viewport = document.documentElement.clientWidth || window.innerWidth || 0;
        if (!viewport) return;
        const limits = [viewport - 32];
        const parent = el.parentElement?.id === 'toastContainer' ? el.parentElement.parentElement : el.parentElement;
        if (parent && parent.clientWidth) limits.push(parent.clientWidth - 32);
        const room = Math.min.apply(null, limits);
        if (room <= 0) return;
        el.style.boxSizing = 'border-box';
        el.style.width = Math.min(maxWidth, Math.floor(room)) + 'px';
        el.style.maxWidth = 'calc(100vw - 32px)';
      } catch (_) { /* 拿不到布局信息时保留默认宽度 */ }
    };
    apply();
    // 首次调用可能发生在弹窗插入文档之前（量到 0），下一帧布局完成后再校正一次。
    if (typeof requestAnimationFrame === 'function') requestAnimationFrame(apply);
  };

  const keyboardDialogs = [];
  const topKeyboardDialog = () => {
    while (keyboardDialogs.length && !keyboardDialogs[keyboardDialogs.length - 1].el.isConnected) {
      keyboardDialogs.pop();
    }
    return keyboardDialogs[keyboardDialogs.length - 1];
  };
  const ensureDialogButtonTypes = (root) => {
    if (!root || typeof root.querySelectorAll !== 'function') return;
    Array.from(root.querySelectorAll('button:not([type])')).forEach((btn) => { btn.type = 'button'; });
  };
  const getDialogFocusables = (el) => {
    if (!el || typeof el.querySelectorAll !== 'function') return [];
    const selector = 'button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), summary, a[href], [tabindex]:not([tabindex="-1"])';
    return Array.from(el.querySelectorAll(selector)).filter((node) => {
      if (!node || node.disabled || node.hidden) return false;
      const details = node.closest && node.closest('details');
      if (details && !details.open && node.tagName !== 'SUMMARY') return false;
      return true;
    });
  };
  const onDialogKeydown = (event) => {
    const dialog = topKeyboardDialog();
    if (!dialog) {
      document.removeEventListener('keydown', onDialogKeydown);
      return;
    }
    if (event.key === 'Tab') {
      const focusables = getDialogFocusables(dialog.el);
      if (!focusables.length) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;
      if (event.shiftKey) {
        if (!dialog.el.contains(active) || active === first) {
          event.preventDefault();
          last.focus({ preventScroll: true });
        }
      } else if (!dialog.el.contains(active) || active === last) {
        event.preventDefault();
        first.focus({ preventScroll: true });
      }
      return;
    }
    if (event.key !== 'Escape' || event.defaultPrevented || event.isComposing || event.repeat) return;
    event.preventDefault();
    event.stopPropagation();
    dialog.dismiss.click();
  };
  const bindDialogKeyboard = (el, close, opener, dismiss, initialFocus = dismiss) => {
    topKeyboardDialog();
    ensureDialogButtonTypes(el);
    if (el && typeof el.setAttribute === 'function') {
      if (!el.getAttribute('role')) el.setAttribute('role', 'dialog');
      if (!el.getAttribute('aria-modal')) el.setAttribute('aria-modal', 'true');
      if (!el.getAttribute('aria-label') && !el.getAttribute('aria-labelledby')) {
        const heading = typeof el.querySelector === 'function' && (el.querySelector('.title') || el.querySelector('.kp-title'));
        if (heading && heading.textContent) el.setAttribute('aria-label', String(heading.textContent).trim());
      }
    }
    const dialog = { el, dismiss };
    keyboardDialogs.push(dialog);
    document.addEventListener('keydown', onDialogKeydown);
    initialFocus.focus({ preventScroll: true });
    return () => {
      const restoreFocus = topKeyboardDialog() === dialog;
      const index = keyboardDialogs.indexOf(dialog);
      if (index < 0) return;
      keyboardDialogs.splice(index, 1);
      if (!topKeyboardDialog()) document.removeEventListener('keydown', onDialogKeydown);
      close();
      if (!restoreFocus || !opener?.isConnected) return;
      if (opener.dataset.kanoBusy !== '1') {
        opener.focus({ preventScroll: true });
        return;
      }
      const observer = new MutationObserver(() => {
        if (opener.dataset.kanoBusy === '1') return;
        observer.disconnect();
        const active = document.activeElement;
        if (opener.isConnected && (active === document.body || el.contains(active))) {
          opener.focus({ preventScroll: true });
        }
      });
      observer.observe(opener, { attributes: true, attributeFilter: ['disabled'] });
    };
  };

  const bindTextareaTabIndent = (textarea) => {
    if (!textarea || typeof textarea.addEventListener !== 'function') return;
    textarea.addEventListener('keydown', (event) => {
      if (event.key !== 'Tab' || event.ctrlKey || event.metaKey || event.altKey || textarea.readOnly || textarea.disabled) return;
      event.preventDefault();
      const start = textarea.selectionStart ?? 0;
      const end = textarea.selectionEnd ?? start;
      const value = textarea.value || '';
      let from = start, to = end, replacement = '  ';
      let nextStart = start + 2, nextEnd = nextStart;
      if (event.shiftKey || start !== end) {
        from = value.slice(0, start).lastIndexOf('\n') + 1;
        const lastSelected = end > start && value[end - 1] === '\n' ? end - 1 : end;
        const lineEnd = value.indexOf('\n', lastSelected);
        to = lineEnd === -1 ? value.length : lineEnd;
        const lines = value.slice(from, to);
        replacement = event.shiftKey ? lines.replace(/^ {1,2}/gm, '') : lines.replace(/^/gm, '  ');
        if (replacement === lines) return;
        const firstDelta = event.shiftKey ? -(lines.match(/^ {1,2}/)?.[0].length || 0) : 2;
        nextStart = Math.max(from, start + firstDelta);
        nextEnd = Math.max(nextStart, end + replacement.length - lines.length);
      }
      if (typeof textarea.setRangeText === 'function') {
        textarea.setRangeText(replacement, from, to);
      } else {
        textarea.value = value.slice(0, from) + replacement + value.slice(to);
      }
      textarea.selectionStart = nextStart;
      textarea.selectionEnd = nextEnd;
      textarea.dispatchEvent(new Event('input', { bubbles: true }));
    });
  };

  const askConfirm = (id, title, body, ok = '确认', cancel = '取消', opener = document.activeElement, options = {}) => new Promise((resolve) => {
    const progress = activeCriticalOperation && activeCriticalOperation.progress;
    if (progress) progress.pause(true);
    const dangerClass = options && options.danger ? ' kano-danger' : '';
    const { el, close: closeToast } = createFixedToast(
      id,
      `<div style="pointer-events:all;width:auto;max-width:520px;">
        <div class="title" style="margin:0">${escapeHtml(title)}</div>
        <div style="margin-top:10px;font-size:clamp(12px,.72rem,15px);line-height:1.75">${body}</div>
        <div class="kano-dialog-actions kano-actions-2" style="--kano-action-count:2;margin-top:14px;">
          <button type="button" class="ok${dangerClass}">${escapeHtml(ok)}</button>
          <button type="button" class="cancel">${escapeHtml(cancel)}</button>
        </div>
      </div>`,
    );
    fitDialogWidth(el, el.firstElementChild, 520);
    const okBtn = el.querySelector('.ok');
    const cancelBtn = el.querySelector('.cancel');
    const close = bindDialogKeyboard(el, closeToast, opener, cancelBtn);
    const done = (value) => {
      close();
      if (progress) progress.pause(false);
      resolve(value);
    };
    if (okBtn) okBtn.addEventListener('click', () => done(true));
    if (cancelBtn) cancelBtn.addEventListener('click', () => done(false));
  });
  activeUiConfirm = askConfirm;

  const createDirtyCloseGuard = (closeFn, isDirty, opener, { title = '放弃未保存的修改？', body = '当前窗口有未保存的修改；关闭后这些更改将丢失。' } = {}) => {
    let confirming = false;
    return async () => {
      if (confirming) return;
      if (!isDirty()) { closeFn(); return; }
      confirming = true;
      try {
        if (await askConfirm('mm_unsaved_close_confirm', title, body, '放弃修改', '继续编辑', opener)) closeFn();
      } finally { confirming = false; }
    };
  };

  // 单行文本输入框，返回输入内容；取消返回 null。备注编辑走这里。
  const askText = (id, title, body, defaultValue = '', opener = document.activeElement) => new Promise((resolve) => {
    const progress = activeCriticalOperation && activeCriticalOperation.progress;
    if (progress) progress.pause(true);
    const { el, close: closeToast } = createFixedToast(
      id,
      `<div style="pointer-events:all;width:auto;max-width:520px;min-width:0;">
        <div class="title" style="margin:0">${escapeHtml(title)}</div>
        <div style="margin-top:10px;font-size:clamp(12px,.7rem,15px);line-height:1.7;overflow-wrap:anywhere;">${body}</div>
        <input class="k-text-input" type="text" maxlength="40" spellcheck="false" autocomplete="off" value="${escapeHtml(defaultValue)}" style="width:100%;margin-top:10px;padding:9px;font-size:clamp(12px,.7rem,15px);background:rgba(15,23,42,.9);">
        <div class="kano-dialog-actions kano-actions-2" style="--kano-action-count:2;margin-top:12px;">
          <button type="button" class="ok">保存</button>
          <button type="button" class="cancel">取消</button>
        </div>
      </div>`,
    );
    fitDialogWidth(el, el.firstElementChild, 520);
    const input = el.querySelector('.k-text-input');
    const okBtn = el.querySelector('.ok');
    const cancelBtn = el.querySelector('.cancel');
    const close = bindDialogKeyboard(el, closeToast, opener, cancelBtn, input);
    const done = (value) => {
      close();
      if (progress) progress.pause(false);
      resolve(value);
    };
    if (okBtn) okBtn.addEventListener('click', () => done(input ? input.value : ''));
    if (cancelBtn) cancelBtn.addEventListener('click', () => done(null));
    if (input) {
      input.addEventListener('keydown', (event) => {
        if (event.key === 'Enter') { event.preventDefault(); done(input.value); }
      });
      input.select();
    }
  });
