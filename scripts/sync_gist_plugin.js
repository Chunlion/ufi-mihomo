'use strict';
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const { declarations, profileInitializers } = require('../tests/tproxy/plugin_source');
const { buildPlugin } = require('./build_plugin');
const root = path.resolve(__dirname, '..');
const source = buildPlugin();
const context = vm.runInNewContext(declarations(source, `
  F50_ZASHBOARD_UI_URL F50_PORTS F50_PANEL_DIR_REL F50_DEFAULT_SECRET
  f50IsPlainObject f50DeepClone f50DeepMerge PROFILE_BASE PROFILE_DELTA F50_FIXED_PROFILES
  shellQuote prepareYqRuntimeCmd yqExecutableCheckCmd buildF50ConfigTransactionFunctions buildF50YamlCommitBody
`) + profileInitializers(source) + `
  ({
    body: buildF50YamlCommitBody(false, true),
    recover: buildF50ConfigTransactionFunctions(),
    profiles: F50_FIXED_PROFILES,
  })
`);
const dir=path.join(root,'build/gist-sync/clash/Scripts');fs.mkdirSync(dir,{recursive:true});
const header=`#!/system/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Generated from the repository's shared configuration transaction.
set -e
umask 077
ROOT=\${CLASH_ROOT:-/data/clash}
F50_OPERATION_LOCK=\${F50_OPERATION_LOCK:-/dev/kano_tproxy_operation.lock}
F50_RECOVERY_LOCK=\${F50_RECOVERY_LOCK:-/dev/kano_tproxy_recovery.lock}
[ -n "$KANO_TPROXY_TASK" ] && [ ! -L "$F50_OPERATION_LOCK" ] && [ ! -L "$F50_OPERATION_LOCK/owner" ] && [ "$(cat "$F50_OPERATION_LOCK/owner" 2>/dev/null)" = "$KANO_TPROXY_TASK" ] || { echo F50_ERROR=operation_busy; exit 1; }
if [ -e "$F50_OPERATION_LOCK/cancelled" ]; then
  [ "\${F50_GIST_RECOVERY:-0}" = 1 ] && [ -f "$F50_RECOVERY_LOCK/owner" ] || { echo F50_ERROR=operation_cancelled; exit 1; }
fi
[ "$TARGET" = "$ROOT/Proxy/config.yaml" ] && [ "$SOURCE_FILE" = "$ROOT/Tools/config_source.conf" ] || { echo F50_ERROR=invalid_target; exit 1; }
`;
fs.writeFileSync(path.join(dir,'Clash.ConfigCommit'),header+'if [ "$1" = recover ]; then\n'+context.recover+'\nf50_config_tx_recover "$TARGET" "$SOURCE_FILE"\nexit $?\nfi\n'+context.body.replace('KANO_YQ_RUNTIME=/data/kano_yq_runtime','KANO_YQ_RUNTIME=${F50_YQ_RUNTIME:-/data/kano_yq_runtime}'));
fs.copyFileSync(path.join(root,'gist-sync/Clash.GistSync'),path.join(dir,'Clash.GistSync'));
fs.writeFileSync(path.join(root,'gist-sync/native/profiles.json'),JSON.stringify(context.profiles,null,2)+'\n');
console.log('Shared transaction and profiles synchronized');
