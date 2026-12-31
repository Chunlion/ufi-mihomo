//<script>
// GistSync 1.0.0-rc4; complete components; encrypted request protocol 1; RC2 baseline.
// Boot curl, final lease status and recovery concurrency fixes audit.5, 2026-10-11; based on audit.4; controller protocol unchanged.
// 猫猫TProxy v9.1.0-beta.1 - IPv4/IPv6 private routing; based on Chunlion/ufi-mihomo (AGPL-3.0-or-later)
((hostRunShellWithRoot) => {
// @f50-section:start all_plugin
  // @include constants.js
  // @include shell/recovery.js#emergency

  // @include shell/lease.js#lock

  // @include shell/transaction.js

  // @include core-legacy.js#health

  // @include shell/service-patch.js
  // @include core-legacy.js#diagnostics
  // @include shell/install.js#start
  // @include shell/recovery.js#uninstall

  // @include shell/lease.js#recover
  // @include shell/install.js#maintenance
  // @include shell/lease.js#process
  // @include shell/network.js#rules
  // @include shell/tun6.js
  // @include shell/ipv6-dns.js
  // @include shell/install.js#package
  // @include ui/install.js


  // @include core-legacy.js#routing




  // @include ui/progress.js

  // @include core-legacy.js#subscription-mode
  // @include shell/recovery.js#stages
  // @include core-legacy.js#paths

  // @f50-section:start gist_plugin_core
  // @include ../../gist-sync/plugin-gist.js

// @f50-section:end gist_plugin_core
  // @include shell/lease.js#receipts

  // @include core-legacy.js#file-helpers


  // @include shell/boot.js

  // @include shell/preflight.js#download
  // @include core-legacy.js#config

  // @include ui/controller.js






  // @include core-legacy.js#providers

  // @include ui/panel.js#status

  // @include ui/dialogs.js

  // @include shell/preflight.js#readiness





  // @include shell/network.js#ownership


  // @include shell/recovery.js#rescue

  // @include core-legacy.js#rollback

  // @include ui/settings-diagnostics.js



  // @include core-legacy.js#runtime


  // @include ui/policy-helpers.js

  // @include ui/policy-dialog.js


  // @include core-legacy.js#backup

  (async () => {
    // @include ui/panel-bootstrap.js

    // @include ui/maintenance.js

    // @include core-legacy.js#legacy-sources

    // @include ui/subscription-check.js

    // @include ui/settings.js

    // @include ui/editor.js

    // @include ui/subscriptions.js

    // @include ui/overrides.js

    // @f50-section:start gist_ui
    // @include ../../gist-sync/ui-gist.js

// @f50-section:end gist_ui
    // @include ui/panel.js#actions
  })();
})(runShellWithRoot);
// @f50-section:end all_plugin
//</script >
