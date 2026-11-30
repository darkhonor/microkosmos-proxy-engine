#!/usr/bin/env bash
# The out-of-process comparison in docs/benchmarks.md.
#
#   [NGINX=/path/to/nginx] [SQUID=1] [ROUNDS=2] [PAUSE=60] benches/compare/run.sh
#
# Always measures direct and the engine; NGINX when NGINX names a binary built with
# ngx_http_proxy_connect_module; Squid when SQUID=1 (started with sudo -n, so it never prompts).
set -uo pipefail

if ((BASH_VERSINFO[0] < 4)); then
  echo "run.sh: needs bash 4 or later" >&2
  exit 1
fi
if ! ulimit -n 65536; then
  echo "run.sh: cannot raise the open-file limit to 65536" >&2
  exit 1
fi

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$here/target}"
bin="$CARGO_TARGET_DIR/release"
rounds="${ROUNDS:-2}"
pause="${PAUSE:-60}"
nginx="${NGINX:-}"
squid="${SQUID:-}"
squid_conf="$here/squid.conf"
halfclose_sink=127.0.0.1:9000
framed_sink=127.0.0.1:9001
declare -A proxy=([engine]=127.0.0.1:3128 [nginx]=127.0.0.1:3129 [squid]=127.0.0.1:3130)

pids=()
tmp=""
nginx_started=""
squid_started=""

cleanup() {
  if [[ -n "$nginx_started" ]]; then
    "$nginx" -p "$tmp/" -c "$here/nginx.conf" -s stop
  fi
  if [[ -n "$squid_started" ]]; then
    sudo -n squid -k shutdown -f "$squid_conf"
    for _ in $(seq 1 60); do
      pgrep -x squid >/dev/null || break
      sleep 1
    done
    if pgrep -x squid >/dev/null; then
      echo "run.sh: squid still running after 60 s" >&2
    fi
  fi
  if ((${#pids[@]} > 0)); then
    kill "${pids[@]}" 2>/dev/null
  fi
  if [[ -n "$tmp" ]]; then
    rm -rf "$tmp"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_for() {
  local port=${1##*:}
  for _ in $(seq 1 60); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  echo "run.sh: nothing listening on $1 after 30 s" >&2
  return 1
}

cargo build --release --locked --manifest-path "$here/Cargo.toml" --bins || exit 1

"$bin/xb-sink" "$halfclose_sink" halfclose &
pids+=($!)
"$bin/xb-sink" "$framed_sink" framed &
pids+=($!)
"$bin/xb-engine" "${proxy[engine]}" &
pids+=($!)
targets=(direct engine)

if [[ -n "$nginx" ]]; then
  tmp=$(mktemp -d)
  mkdir -p "$tmp/logs"
  "$nginx" -p "$tmp/" -c "$here/nginx.conf" || exit 1
  nginx_started=1
  targets+=(nginx)
fi
if [[ "$squid" == 1 ]]; then
  sudo -n squid -f "$squid_conf" || exit 1
  squid_started=1
  targets+=(squid)
fi

wait_for "$halfclose_sink" || exit 1
wait_for "$framed_sink" || exit 1
for target in "${targets[@]}"; do
  if [[ "$target" != direct ]]; then
    wait_for "${proxy[$target]}" || exit 1
  fi
done

ran=""
between() {
  if [[ -n "$ran" ]]; then
    sleep "$pause"
  fi
  ran=1
}

for target in "${targets[@]}"; do
  [[ "$target" == direct ]] && continue
  between
  if out=$("$bin/xb-load" "$halfclose_sink" "${proxy[$target]}" 2>&1); then
    echo "HALFCLOSE $target ok: ${out%%$'\n'*}"
  else
    echo "HALFCLOSE $target failed: ${out%%$'\n'*}"
  fi
done

status=0
for ((round = 1; round <= rounds; round++)); do
  for target in "${targets[@]}"; do
    between
    echo "ROUND $round $target"
    if [[ "$target" == direct ]]; then
      "$bin/xb-load" --framed "$framed_sink" || status=1
    else
      "$bin/xb-load" --framed "$framed_sink" "${proxy[$target]}" || status=1
    fi
  done
done
exit "$status"
