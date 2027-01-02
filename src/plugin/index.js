//<script>
// GistSync 1.0.0-rc4; complete components; encrypted request protocol 1; RC2 baseline.
// Boot curl, final lease status and recovery concurrency fixes audit.5, 2026-10-11; based on audit.4; controller protocol unchanged.
// 猫猫TProxy v9.1.0-beta.1 - IPv4/IPv6 private routing; based on Chunlion/ufi-mihomo (AGPL-3.0-or-later)
((hostRunShellWithRoot) => {
// @f50-section:start all_plugin
  // @include constants.js
  // @include core/device.js

  // @include shell/lease.js
  // @include shell/transaction.js
  // @include shell/service-patch.js
  // @include shell/network.js
  // @include shell/tun6.js
  // @include shell/ipv6-dns.js
  // @include shell/boot.js
  // @include shell/preflight.js
  // @include shell/install.js
  // @include shell/recovery.js

  // @include core/diagnostics.js
  // @include core/files.js
  // @include core/file-transaction.js
  // @include core/yaml.js
  // @include core/subscription-sources.js
  // @include core/template.js
  // @include core/overrides.js
  // @include core/runtime-config.js
  // @include core/provider-updates.js
  // @include core/private-route.js
  // @include core/rollback.js

  // @f50-section:start gist_plugin_core
  // @include ../../gist-sync/plugin-gist.js

// @f50-section:end gist_plugin_core

  // @include ui/progress.js
  // @include ui/install.js
  // @include ui/panel-status.js
  // @include ui/dialogs.js
  // @include ui/controller.js
  // @include ui/settings-diagnostics.js
  // @include ui/policy-helpers.js
  // @include ui/policy-dialog.js

  // @include core/operations.js
  // @include core/backup.js

  (async () => {
    // @include ui/panel-bootstrap.js
    // @include ui/maintenance.js
    // @include core/legacy-sources.js
    // @include ui/subscription-check.js
    // @include ui/settings.js
    // @include ui/editor.js
    // @include ui/subscriptions.js
    // @include ui/overrides.js

    // @f50-section:start gist_ui
    // @include ../../gist-sync/ui-gist.js

// @f50-section:end gist_ui
    // @include ui/panel-actions.js
  })();
})(runShellWithRoot);
// @f50-section:end all_plugin
//</script >
