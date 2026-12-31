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

  // @include core/diagnostics.js#health

  // @include shell/service-patch.js
  // @include core/diagnostics.js#diagnostics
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


  // @include core/private-route.js




  // @include ui/progress.js

  // @include core/subscription-sources.js#mode
  // @include shell/recovery.js#stages
  // @include core/device.js#paths

  // @f50-section:start gist_plugin_core
  // @include ../../gist-sync/plugin-gist.js

// @f50-section:end gist_plugin_core
  // @include shell/lease.js#receipts

  // @include core/files.js


  // @include shell/boot.js

  // @include shell/preflight.js#download
  // @include core/operations.js#commands

  // @include core/subscription-sources.js#user-agent

  // @include core/device.js#helpers

  // @include core/subscription-sources.js#sources

  // @include core/file-transaction.js

  

  // @include core/template.js#sources

  // @include core/overrides.js#rules


  // @include core/yaml.js


  // @include core/template.js#managed


  // @include core/overrides.js#dns-and-script

  // @include core/runtime-config.js#template


  // @include core/device.js#controller

  // @include ui/controller.js






  // @include core/provider-updates.js

  // @include ui/panel.js#status

  // @include ui/dialogs.js

  // @include shell/preflight.js#readiness





  // @include shell/network.js#ownership


  // @include shell/recovery.js#rescue

  // @include core/rollback.js

  // @include ui/settings-diagnostics.js



  // @include core/runtime-config.js#sanitize



  // @include core/operations.js#install


  // @include ui/policy-helpers.js

  // @include ui/policy-dialog.js


  // @include core/operations.js#service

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
    // @include ui/panel.js#actions
  })();
})(runShellWithRoot);
// @f50-section:end all_plugin
//</script >
