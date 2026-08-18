#!/usr/bin/env bash
#
# integrity.sh - full write/read/update round trip against a REAL instance,
#                checked with sha256 at every stage.
#
# realtest.sh answers "does it talk to the server". This answers "do the bytes
# survive" — three payloads whose size AND content change between generations,
# a credential value containing a single quote, a double quote, a backtick, a
# dollar, a backslash, a tab, a newline and non-ASCII, and a 1 MiB blob.
#
# It WRITES. Point it only at a folder you are allowed to dirty.
#
# Every artifact is named
#
#     <YYMMDDHHMMSS>-donotuse-itsatest-<what>-<cluster>
#
# so a colleague browsing the vault can see at a glance what it is and how old
# it is, and delete it without having to ask. The timestamp makes each run's
# entries unique: two runs must never collide on a name, and a stale artifact
# must never be mistaken for a live secret. A signed-in user can delete them
# afterwards; an API key identity may not, so the suite never assumes it can.
#
# Uniqueness is ACROSS runs. Within a run, generation 2 deliberately reuses
# generation 1's names, so the in-place update path — the case
# store-secrets.sh depends on — is still exercised end to end.
#
#   DVLS_SERVER_URL_REAL   e.g. https://gateway.hdi.at/dvls
#   DVLS_VAULT_REAL        vault name
#   DVLS_INTEGRITY_FOLDER  writable folder, e.g. k8s-secrets/cloud-dev
#   DVLS_API_KEY, or a signed-in session (dvls-cli.sh -login)
#
# Never prints a secret value — only checksums.
set -uo pipefail
cd "$(dirname "$0")/.."

# Capture the caller's real credential BEFORE lib.sh is sourced: lib.sh
# exports the mock's fixture value under the same name.
_real_api_key="${DVLS_API_KEY:-}"
# No API key in the environment? Use the signed-in person's token. These
# suites are run by a human, and dvls-cli hands one out with -token.
if [ -z "$_real_api_key" ]; then
    _real_api_key="$("$(dirname "${BASH_SOURCE[0]}")/../dvls-cli.sh" -token 2>/dev/null || true)"
fi
# shellcheck source=lib.sh
. tests/lib.sh
unset DVLS_APP_KEY DVLS_APP_SECRET DVLS_VAULT DVLS_SERVER_URL
[ -n "$_real_api_key" ] && export DVLS_API_KEY="$_real_api_key"

: "${DVLS_SERVER_URL_REAL:?set DVLS_SERVER_URL_REAL}"
: "${DVLS_VAULT_REAL:?set DVLS_VAULT_REAL}"
: "${DVLS_INTEGRITY_FOLDER:?set DVLS_INTEGRITY_FOLDER (a WRITABLE folder)}"
export DVLS_SERVER_URL="$DVLS_SERVER_URL_REAL" DVLS_VAULT="$DVLS_VAULT_REAL"

S=$(mktemp -d); trap 'rm -rf "$S"' EXIT
FOLDER="$DVLS_INTEGRITY_FOLDER"
CLUSTER="${FOLDER##*/}"
BACKSLASHED="${FOLDER//\//\\}"

# Seconds, not just minutes: two runs a few seconds apart are normal while
# iterating, and a collision would silently turn a "create" test into an
# "update" one — which is the opposite of what section 2 is checking.
RUN=$(date -u +%y%m%d%H%M%S)
MARK="$RUN-donotuse-itsatest"
STAMP="DO NOT USE - dvls-cli integrity test artifact from run $RUN - safe to delete"

FAIL=0
ok()  { pass "$1"; }
bad() { fail "$1"; FAIL=$((FAIL+1)); }
same(){ if [ "$2" = "$3" ]; then ok "$1"; else bad "$1"; printf '        want %s\n        got  %s\n' "$2" "$3"; fi; }
h()   { sha256sum "$1" | cut -d' ' -f1; }

KUBE="$MARK-kubeconfig-$CLUSTER"
TALOS="$MARK-talos-secrets-$CLUSTER"
BLOB="$MARK-big-blob-$CLUSTER"
CREDNAME="$MARK-roundtrip-key"
# Derived exactly the way env_var_name() does, so the assertion breaks if the
# tool's naming rule ever changes. Note the leading digits of the timestamp
# survive into the variable name, which is why the composed file is checked
# with grep rather than sourced blind — see below.
CREDVAR=$(printf '%s' "$CREDNAME" | tr -c 'A-Za-z0-9' '_' | tr 'a-z' 'A-Z')
# The mark starts with the timestamp, so the derived name starts with a digit
# and the tool prefixes an underscore to keep it a legal shell identifier.
case "$CREDVAR" in [0-9]*) CREDVAR="_$CREDVAR" ;; esac

# The direct API calls below use the same bearer token dvls-cli does — a
# signed-in person's, or an admin-issued API key. There is no login exchange
# any more: the application identity it needed is gone.
[ -n "${DVLS_API_KEY:-}" ] || {
    echo "no bearer token — run './dvls-cli.sh -login', or set DVLS_API_KEY" >&2; exit 1; }
AUTHH="Authorization: Bearer $DVLS_API_KEY"
VID=$(curl -sS -H "$AUTHH" "$DVLS_SERVER_URL/api/v1/vault?pageNumber=1&pageSize=100" \
      | jq -r --arg n "$DVLS_VAULT" '.data[]|select(.name==$n)|.id')
[ -n "$VID" ] || { echo "vault $DVLS_VAULT not found" >&2; exit 1; }

# gen <dir> <generation> — payloads whose size AND content change between
# generations, so a partial overwrite cannot pass unnoticed.
gen() {
  local d="$1" g="$2"; mkdir -p "$d"
  printf 'apiVersion: v1\nkind: Config\ngeneration: %s\nrun: %s\ncontexts: []\n' "$g" "$RUN" > "$d/$KUBE"
  python3 -c "
import sys
g=int('$g'); n=1024+g*271
b=bytes((i*37+11*g)%256 for i in range(n))
sys.stdout.buffer.write(b[:100]+b'\x00\x00\x00'+b[100:]+b'\xff\xfe\x00gen$g')" > "$d/$TALOS"
  python3 -c "
import sys
g=int('$g'); n=(1<<20)+g
sys.stdout.buffer.write(bytes((i*g*7+i)%256 for i in range(n)))" > "$d/$BLOB"
}

printf '\n\033[1m======== run %s ========\033[0m\n' "$RUN"
note "artifacts are named ${MARK}-* and are safe to delete"

# ---- 1. a credential holding everything that breaks naive quoting ---------
printf 't3st%s' "'v\"al\$X\`id\`\\back space" > "$S/secret.txt"
# Ends with a NEWLINE, deliberately. Every PEM private key does, and "$(...)"
# strips trailing newlines — so a value that crosses a command substitution
# unprotected anywhere in the chain comes back one byte short of what the
# vault holds. Nothing downstream notices; it just never checksums equal
# again. This test only means anything if the sentinel below is kept.
printf '\nline2\twith-tab\nÄÖÜ-ß-日本\n' >> "$S/secret.txt"
SECRET="$(cat "$S/secret.txt"; printf x)"; SECRET="${SECRET%x}"
CRED_ID=$(jq -n --arg s "$SECRET" --arg fp "$BACKSLASHED" --arg n "$CREDNAME" --arg d "$STAMP" \
  '{name:$n, description:$d, path:$fp, type:"Credential", subType:"AccessCode", data:{password:$s}}' \
  | curl -sS -X POST -H "$AUTHH" -H 'Content-Type: application/json' --data-binary @- \
    "$DVLS_SERVER_URL/api/v1/vault/$VID/entry" | jq -r '.id // .data.id // empty')
[ -n "$CRED_ID" ] || { bad "could not create the credential entry"; exit 1; }
printf '  credential %s -> %s (value sha256 %s)\n' "$CREDNAME" "$CRED_ID" "$(h "$S/secret.txt")"

# ---- 2. generation 1 ------------------------------------------------------
gen "$S/g1" 1
for f in "$KUBE" "$TALOS" "$BLOB"; do
  printf '  %8s bytes  %s  %s\n' "$(wc -c < "$S/g1/$f")" "$(h "$S/g1/$f")" "$f"
done
"$DX" -import "$FOLDER" "$S/g1" 2>&1 | sed 's/^/  /'

# ---- 3. export and verify generation 1 ------------------------------------
"$DX" "$FOLDER" "$S/out1" >/dev/null 2>&1 || bad "export of generation 1"
for f in "$KUBE" "$TALOS" "$BLOB"; do
  same "$f round trips" "$(h "$S/g1/$f")" "$(h "$S/out1/$f" 2>/dev/null)"
done
envfile="$S/out1/credentials-$CLUSTER.env"
if [ -f "$envfile" ] && grep -q "^export $CREDVAR=" "$envfile"; then
    ( set -a; . "$envfile"; printf '%s' "${!CREDVAR}" > "$S/back1.txt" )
    same "credential survives source(1)" "$(h "$S/secret.txt")" "$(h "$S/back1.txt")"
else
    bad "\$$CREDVAR is not in the composed env file"
fi
badmode=0
for f in "$S"/out1/*; do
  m=$(stat -c '%a' "$f"); [ "$m" = 600 ] || { bad "mode of ${f##*/} is $m, not 600"; badmode=1; }
done
[ "$badmode" = 0 ] && ok "every exported file is mode 0600"

# ---- 4. generation 2: same names, different bytes -------------------------
# Reusing generation 1's names on purpose: this is the store-secrets.sh case,
# and it must edit in place rather than duplicate.
gen "$S/g2" 2
for f in "$KUBE" "$TALOS" "$BLOB"; do
  printf '  %8s bytes  %s  %s\n' "$(wc -c < "$S/g2/$f")" "$(h "$S/g2/$f")" "$f"
done
out=$("$DX" -import "$FOLDER" "$S/g2" 2>&1); printf '%s\n' "$out" | sed 's/^/  /'
same "all three took the in-place update path" "3" "$(printf '%s\n' "$out" | grep -c updated)"

# ---- 5. export and verify generation 2 ------------------------------------
"$DX" "$FOLDER" "$S/out2" >/dev/null 2>&1 || bad "export of generation 2"
stale=0
for f in "$KUBE" "$TALOS" "$BLOB"; do
  same "$f reflects generation 2" "$(h "$S/g2/$f")" "$(h "$S/out2/$f" 2>/dev/null)"
  [ "$(h "$S/g1/$f")" = "$(h "$S/out2/$f" 2>/dev/null)" ] && { bad "$f still holds generation 1"; stale=1; }
done
[ "$stale" = 0 ] && ok "no stale generation-1 bytes remain"

# ---- 6. stamp the attachments so the UI says what they are ----------------
# The attachment title is the only field on a document that CAN be refreshed:
# a Document entry has no update path at all — v1 PUT answers 422, and
# partial/save ignores a supplied id and creates a duplicate.
stamped=0
while IFS= read -r eid; do
  [ -n "$eid" ] || continue
  while IFS=$'\t' read -r aid fn; do
    [ -n "$aid" ] || continue
    case "$fn" in "$MARK"-*) ;; *) continue ;; esac
    jq -n --arg i "$aid" --arg c "$eid" --arg fn "$fn" --arg t "$STAMP" \
          --argjson sz "$(wc -c < "$S/g2/$fn")" \
      '{id:$i, idString:$i, connectionID:$c, filename:$fn, title:$t, size:$sz, isPrivate:false}' \
    | curl -sS -o /dev/null -X POST -H "$AUTHH" -H 'Content-Type: application/json' --data-binary @- \
      "$DVLS_SERVER_URL/api/attachment/save?=&private=false&useSensitiveMode=true"
    stamped=$((stamped + 1))
  done < <(curl -sS -H "$AUTHH" -H 'Content-Type: application/json' \
             "$DVLS_SERVER_URL/api/attachment/$eid" \
           | jq -r '.data // [] | .[] | "\(.idString // .id)\t\(.filename)"')
done < <(curl -sS -H "$AUTHH" -H 'Content-Type: application/json' \
  "$DVLS_SERVER_URL/api/v1/vault/$VID/entry?path=$(jq -rn --arg p "$BACKSLASHED" '$p|@uri')&pageNumber=1&pageSize=100" \
  | jq -r '.data[] | select(.type=="Document") | .id')
same "all three attachments carry the disposable marker" "3" "$stamped"

# ---- 7. nothing this run created was duplicated ---------------------------
# Counts only THIS run's artifacts: the folder legitimately holds entries from
# earlier runs, and a total-count assertion would turn that into a failure.
listing=$("$DX" -list "$FOLDER" 2>&1)
for want in "$KUBE" "$TALOS" "$BLOB"; do
  same "$want appears exactly once" "1" "$(printf '%s\n' "$listing" | awk -v w="$want" '$NF==w' | wc -l)"
done
same "the credential entry appears exactly once" "1" \
     "$(printf '%s\n' "$listing" | awk -v w="\$$CREDVAR" '$NF==w' | wc -l)"
for want in "$KUBE" "$TALOS" "$BLOB" "credentials-$CLUSTER.env"; do
  [ -f "$S/out2/$want" ] || bad "$want missing from the export"
done
ok "every file this run created was exported"

printf '\n'
if [ "$FAIL" = 0 ]; then printf '\033[1;32mLIVE INTEGRITY: ALL CHECKS PASSED\033[0m\n'
else printf '\033[1;31mLIVE INTEGRITY: %s CHECK(S) FAILED\033[0m\n' "$FAIL"; fi
printf '\nthis run created 4 entries, all named %s-* — safe to delete:\n' "$MARK"
printf '%s\n' "$listing" | awk -v m="$MARK" 'NR==1 || index($0,m)' | sed 's/^/  /'
exit "$FAIL"
