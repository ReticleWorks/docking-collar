#!/bin/sh
# Add a pack to a Docking Collar folder. Run it again at any time: it adds what
# is missing and keeps what you changed.
#
#   packs/install.sh PACK DIRECTORY [AGENT]
#
# AGENT gets the grants that the pack gives to "writer". It is created if needed.
set -eu
umask 077

[ $# -ge 2 ] || { echo "usage: $0 PACK DIRECTORY [AGENT]" >&2; exit 2; }
pack=$(dirname "$0")/$1 dir=$2 agent=${3:-writer}
for n in "$1" "$agent"; do case $n in ''|*[!A-Za-z0-9_-]*) echo "invalid name: $n" >&2; exit 2;; esac; done
[ -f "$pack/policy.json" ] || { echo "no pack named $1" >&2; exit 2; }
for tool in jq openssl; do
  command -v "$tool" >/dev/null || { echo "install.sh needs $tool" >&2; exit 1; }
done
[ -e "$dir/collar.json" ] || collar init "$dir" >/dev/null
dir=$(CDPATH= cd -- "$dir" && pwd)

grants=$(jq --arg agent "$agent" '.agents
  | if has("writer") then .writer as $w | del(.writer) | .[$agent] = $w else . end' "$pack/policy.json")

# A folder with the same name and another root or read_only is not the folder of
# the pack. Stop before anything changes if an agent would get new access to it.
conflicts=$(jq -rn --arg dir "$dir/" --argjson add "$grants" --slurpfile have "$dir/collar.json" \
  --slurpfile pack "$pack/config.json" --slurpfile policy "$dir/policy.json" '
  def place: [(.root | sub("^\\./"; "") | rtrimstr("/") | if startswith("/") then . else $dir + . end), .read_only // false];
  [$pack[0].tracks[]? as $new | $have[0].tracks[]? | select(.name == $new.name and place != ($new | place)) | .name] as $other
  | [$add | to_entries[] | .key as $agent | .value as $new | ($policy[0].agents[$agent] // {}) as $old
     | (($new.tracks // []) - ($old.tracks // []))[],
       (($new.writes // [])[] | . as $path | select(any($old.writes[]? | strings; . as $held | $path == $held or ($path | startswith($held + "/"))) | not) | split("/")[0])
     | . as $folder | select(any($other[]; . == $folder)) | "the folder \"\($folder)\" has another root or read_only in collar.json, and \"\($agent)\" lacks access that this pack would give"]
  | unique[]')
if [ -n "$conflicts" ]; then
  printf '%s\n' "$conflicts" "Nothing was installed. Rename that folder, or add the access to policy.json yourself." >&2
  exit 1
fi

# Replace a JSON file in one step, and keep the previous version beside it.
replace() {
  cp -p "$dir/$1" "$dir/$1.bak"
  cat >"$dir/$1.new" && [ -s "$dir/$1.new" ] && mv "$dir/$1.new" "$dir/$1"
}

# Catalogs. The token goes into keys/SERVICE.key, which works for every client.
connected=$(jq -r '.http_services[]?' "$dir/collar.json" | while IFS= read -r file; do
  case $file in (/*) ;; (*) file=$dir/$file ;; esac
  jq -r --arg file "$file" '.provider.id + " " + $file' "$file" || exit 1
done)

# The server does not start if an HTTP and an MCP service have the same name. Stop
# before anything changes.
shared=$({ jq -r '.mcp_services[]?.name' "$dir/collar.json"
  for file in "$pack"/*.catalog.json; do [ ! -e "$file" ] || jq -r .provider.id "$file"; done; } | sort | uniq -d
  { printf '%s\n' "$connected" | cut -d' ' -f1; jq -r '.mcp_services[]?.name' "$pack/config.json"; } | sort | uniq -d)
if [ -n "$shared" ]; then
  echo "collar.json already has another kind of service named" $shared >&2
  echo "Nothing was installed. Rename that service first." >&2
  exit 1
fi

catalogs=
for file in "$pack"/*.catalog.json; do
  [ -e "$file" ] || continue
  copy=$dir/$(basename "$file") id=$(jq -r .provider.id "$file")
  same=$(printf '%s\n' "$connected" | sed -n "s|^$id ||p")
  if [ -n "$same" ]; then echo "kept    $same, which already connects $id"; continue; fi
  catalogs="$catalogs $(basename "$file")"
  if [ -e "$copy" ]; then echo "kept    $copy"; continue; fi
  jq --arg keys "$dir/keys/" 'if .provider.credential
    then .provider.credential.ref = "file:" + $keys + .provider.id + ".key" else . end' "$file" >"$copy"
  echo "added   $copy"
  key=$(jq -r 'if .provider.credential then .provider.id + ".key" else "" end' "$file")
  if [ -n "$key" ] && [ ! -e "$dir/keys/$key" ]; then
    : >"$dir/keys/$key"
    echo "TOKEN   put it in $dir/keys/$key"
  fi
done

merged=$(jq -s --arg catalogs "$catalogs" '
  def missing($have; $add): $have + [$add[] | select(.name as $n | all($have[]; .name != $n))];
  .[0] as $have | .[1] as $add | $have
  | .tracks = missing($have.tracks // []; $add.tracks // [])
  | .mcp_services = missing($have.mcp_services // []; $add.mcp_services // [])
  | .http_services = ($have.http_services // []) + ($catalogs | split(" ") - [""])
  | if $add.messaging and ($have.messaging.nats_url // "") == "" then .messaging = $add.messaging else . end
' "$dir/collar.json" "$pack/config.json")
printf '%s\n' "$merged" | replace collar.json
jq -r '.tracks[]?.root' "$pack/config.json" | while read -r root; do mkdir -p "$dir/$root"; done

merged=$(printf '%s' "$grants" | jq --slurpfile policy "$dir/policy.json" '. as $add | $policy[0]
  | reduce ($add | to_entries[]) as $row (.;
      reduce ($row.value | to_entries[]) as $grant (.;
        .agents[$row.key][$grant.key] |= if ($grant.value | type) == "array"
          then (. // []) + ($grant.value - (. // [])) else $grant.value end))')
printf '%s\n' "$merged" | replace policy.json

# A key for each new agent.
for name in $(printf '%s' "$grants" | jq -r 'keys[]'); do
  jq -e --arg name "$name" 'any(.keys | to_entries[]; (.value.agent // .key) == $name)' "$dir/policy.json" >/dev/null && continue
  bearer=$(openssl rand -hex 32)
  printf '%s\n' "$bearer" >"$dir/keys/$name.token"
  digest=$(printf %s "$bearer" | openssl dgst -sha256 -r | cut -d' ' -f1)
  merged=$(jq --arg name "$name" --arg digest "$digest" \
    '.keys[$name] = {agent: $name, sha256: $digest, network: "loopback"}' "$dir/policy.json")
  printf '%s\n' "$merged" | replace policy.json
  echo "agent   $name, with its key in $dir/keys/$name.token"
done
echo "Installed $1. Check it with: collar doctor --config $dir/collar.json"
