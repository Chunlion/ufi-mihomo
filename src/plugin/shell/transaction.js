function buildF50ConfigTransactionFunctions() { return `f50_config_tx_recover() (
  target=$1; source_file=$2; tx="$target.kano_tx"
  [ -e "$tx" ] || [ -L "$tx" ] || exit 0
  [ -d "$tx" ] && [ ! -L "$tx" ] && [ ! -L "$target" ] && [ ! -L "$source_file" ] || { echo F50_ERROR=config_transaction_unsafe_path; exit 1; }
  [ "$(cat "$tx/format" 2>/dev/null)" = F50_CONFIG_TX_V1 ] || { echo F50_ERROR=config_transaction_unknown; exit 1; }
  if [ -f "$tx/ready" ] && [ ! -f "$tx/committed" ]; then
    f50_restore_pair_file() {
      name=$1; dest=$2
      [ ! -L "$tx/$name" ] && [ ! -L "$dest" ] || return 1
      if [ -f "$tx/$name.had" ] && [ -f "$tx/$name" ]; then
        cp -p "$tx/$name" "$dest.kano_recover.$$" && chmod 600 "$dest.kano_recover.$$" && mv -f "$dest.kano_recover.$$" "$dest" || return 1
      elif [ -f "$tx/$name.absent" ]; then rm -f "$dest" || return 1
      else return 1
      fi
    }
    restore_ok=1
    f50_restore_pair_file config "$target" || restore_ok=0
    if [ -f "$tx/with_source" ]; then f50_restore_pair_file source "$source_file" || restore_ok=0; fi
    [ "$restore_ok" = 1 ] || { echo "F50_RECOVERY_CONFIG=$tx"; echo F50_ERROR=config_transaction_restore_failed; exit 1; }
    echo F50_CONFIG_TRANSACTION_RESTORED=1
  fi
  rm -rf "$tx" || exit 1
)
`; }

function buildF50GistFence(root = '/data/clash') { return 'GIST_TX=' + shellQuote(root + '/Tools/gist-sync/activation') + '\n' + `if [ -e "$GIST_TX" ] || [ -L "$GIST_TX" ]; then
  [ ! -L "$GIST_TX" ] && [ -n "\${KANO_GIST_TRANSACTION:-}" ] &&
    [ "\${KANO_GIST_TRANSACTION:-}" = "$(cat "$GIST_TX/id" 2>/dev/null)" ] || { echo F50_ERROR=gist_transaction_pending; exit 1; }
fi
`; }

function buildF50YamlCommitBody(withBase = false, gistCommit = false) {
  const replaceStage = 'chmod 600 "$NORMALIZED" && mv -f "$NORMALIZED" "$STAGE" || exit 1';
  // Validate Gist rollback snapshots with yq, but commit the original bytes.
  const afterValidation = gistCommit ? `if [ "$STAGE" != "$ROOT/Tools/gist-sync/activation/restore.yaml" ] || [ "$PROTECT_SECRET" != 0 ]; then
  ${replaceStage}
fi` : replaceStage;
  return `${prepareYqRuntimeCmd()}
${buildF50ConfigTransactionFunctions()}
f50_config_tx_recover "$TARGET" "$SOURCE_FILE" || exit 1
TX="$TARGET.kano_tx"
PARSE_OUT="$STAGE.kano_parse.$$"
NORMALIZED="$STAGE.kano_secret.$$"
SOURCE_NEW="$SOURCE_FILE.kano_source.$$"
TX_OWNED=0
COMMITTED=0
finish_yaml_commit() {
  rc=$?; trap - EXIT HUP INT TERM
  if [ "$TX_OWNED" = 1 ]; then
    if ! f50_config_tx_recover "$TARGET" "$SOURCE_FILE"; then rc=1; fi
  fi
  rm -f "$PARSE_OUT" "$NORMALIZED" "$SOURCE_NEW"
  [ "$COMMITTED" = 1 ] || rm -f "$STAGE"
  exit "$rc"
}
trap finish_yaml_commit EXIT
trap 'exit 130' HUP INT TERM
[ -s "$STAGE" ] && [ ! -L "$STAGE" ] && [ ! -L "$TARGET" ] && [ ! -L "$SOURCE_FILE" ] || { echo F50_ERROR=yaml_path_invalid; exit 1; }
${yqExecutableCheckCmd()}
YAML_MERGE_FLAG=
if "$YQ" --help 2>/dev/null | grep -q -- '--yaml-fix-merge-anchor-to-spec'; then YAML_MERGE_FLAG=--yaml-fix-merge-anchor-to-spec; fi
"$YQ" e $YAML_MERGE_FLAG -e -P 'select(tag == "!!map") | select([.. | select(tag == "!!map") | keys | select(length != (unique | length))] | length == 0) | explode(.)' "$STAGE" > "$NORMALIZED" 2>"$PARSE_OUT" || { echo F50_ERROR=yaml_stage_parse_failed; exit 1; }
${afterValidation}
if [ "$PROTECT_SECRET" = 1 ]; then
  old_secret=
  if [ -s "$TARGET" ]; then old_secret=$("$YQ" e -r '.secret // ""' "$TARGET" 2>"$PARSE_OUT") || { echo F50_ERROR=live_secret_read_failed; exit 1; }; fi
  if [ -n "$old_secret" ]; then
    export F50_LIVE_CONFIG="$TARGET"
    "$YQ" e '.secret = load(strenv(F50_LIVE_CONFIG)).secret' "$STAGE" > "$NORMALIZED" || exit 1
    unset F50_LIVE_CONFIG
  else
    export F50_FIXED_SECRET=${shellQuote(F50_DEFAULT_SECRET)}
    "$YQ" e '.secret = ((.secret | select(. != "")) // strenv(F50_FIXED_SECRET))' "$STAGE" > "$NORMALIZED" || exit 1
    unset F50_FIXED_SECRET
  fi
  unset old_secret
  ${replaceStage}
fi
hash_file() { sha256sum "$1" 2>/dev/null | awk '{print $1}'; }
command -v sha256sum >/dev/null 2>&1 || { echo F50_ERROR=yaml_hash_tool_missing; exit 1; }
old_hash=$(hash_file "$TARGET")
old_size=0; [ ! -f "$TARGET" ] || old_size=$(wc -c < "$TARGET")
source_same=1
if [ "$WITH_SOURCE" = 1 ]; then
  mkdir -p "\${SOURCE_FILE%/*}"
  if [ "$SOURCE_DELETE" = 1 ]; then
    [ ! -e "$SOURCE_FILE" ] || source_same=0
  else
    if [ -n "$SOURCE_STAGE" ]; then
      [ -f "$SOURCE_STAGE" ] && [ ! -L "$SOURCE_STAGE" ] && cp -p "$SOURCE_STAGE" "$SOURCE_NEW" || exit 1
      ${withBase ? '"$YQ" e -e \'tag == "!!map"\' "$SOURCE_NEW" >/dev/null 2>&1 || exit 1' : ''}
    else
      printf 'KANO_CONFIG_SOURCE=%s\\n' "$SOURCE_VALUE" > "$SOURCE_NEW" || exit 1
    fi
    cmp -s "$SOURCE_FILE" "$SOURCE_NEW" || source_same=0
  fi
fi
if cmp -s "$TARGET" "$STAGE" && [ "$source_same" = 1 ]; then
  rm -f "$STAGE"
  echo YAML_COMMIT_UNCHANGED=1
  printf 'YAML_OLD_HASH=%s\\nYAML_NEW_HASH=%s\\n' "$old_hash" "$old_hash"
  exit 0
fi
mkdir "$TX" || { echo F50_ERROR=config_transaction_busy; exit 1; }
TX_OWNED=1
printf '%s\\n' F50_CONFIG_TX_V1 > "$TX/format" || exit 1
snapshot_pair_file() {
  name=$1; src=$2
  if [ -e "$src" ]; then cp -p "$src" "$TX/$name" && chmod 600 "$TX/$name" && touch "$TX/$name.had" || return 1
  else touch "$TX/$name.absent" || return 1; fi
}
snapshot_pair_file config "$TARGET" || exit 1
if [ "$WITH_SOURCE" = 1 ]; then snapshot_pair_file source "$SOURCE_FILE" && touch "$TX/with_source" || exit 1; fi
${withBase ? 'touch "$TX/with_base" || exit 1' : ''}
backup_path=
if [ "$BACKUP_REQUESTED" = 1 ] && [ -f "$TARGET" ]; then
  backup_path="$TARGET.before_\${BACKUP_TAG}_$(date +%Y%m%d%H%M%S)_$$"
  cp -p "$TX/config" "$backup_path" && chmod 600 "$backup_path" || exit 1
  if [ "$WITH_SOURCE" = 1 ]; then
    if [ -f "$TX/source.had" ]; then cp -p "$TX/source" "$backup_path.source" || exit 1
    else touch "$backup_path.source.absent" || exit 1; fi
  fi
fi
touch "$TX/ready" || exit 1
sync
chmod 600 "$STAGE" && mv -f "$STAGE" "$TARGET" || exit 1
if [ "$WITH_SOURCE" = 1 ]; then
  if [ "$SOURCE_DELETE" = 1 ]; then rm -f "$SOURCE_FILE" || exit 1
  else chmod 600 "$SOURCE_NEW" && mv -f "$SOURCE_NEW" "$SOURCE_FILE" || exit 1; fi
fi
new_hash=$(hash_file "$TARGET")
sync
touch "$TX/committed" || exit 1
sync
COMMITTED=1
printf 'YAML_COMMIT_OK=1\\nYAML_BACKUP=%s\\nYAML_OLD_HASH=%s\\nYAML_NEW_HASH=%s\\nYAML_OLD_SIZE=%s\\nYAML_NEW_SIZE=%s\\n' "$backup_path" "$old_hash" "$new_hash" "$old_size" "$(wc -c < "$TARGET")"
`; }
