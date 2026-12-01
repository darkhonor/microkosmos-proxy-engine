#!/usr/bin/env bash
# The out-of-process comparison in docs/benchmarks.md.
#
#   [NGINX_BIN=/path/to/nginx] [SQUID=1] [ROUNDS=2] [PAUSE=60] tools/compare/run.sh
#
# Always measures direct and the engine; NGINX when NGINX_BIN names a binary built with
# ngx_http_proxy_connect_module; Squid when SQUID=1 (started with sudo -n, so it never prompts).
# SQUID_PID names Squid's pid file (default /run/squid.pid, the EL9 package's).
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
nginx="${NGINX_BIN:-}"
# nginx reads NGINX as inherited listening sockets during a binary upgrade.
unset NGINX
squid="${SQUID:-}"
squid_conf="$here/squid.conf"
squid_pidfile="${SQUID_PID:-/run/squid.pid}"
halfclose_sink=127.0.0.1:9000
framed_sink=127.0.0.1:9001
declare -A proxy=([engine]=127.0.0.1:3128 [nginx]=127.0.0.1:3129 [squid]=127.0.0.1:3130)

declare -A names=()
pids=()
child=""
work=""
nginx_pid=""
nginx_started=""
squid_pid=""
squid_started=""

listening() {
  (exec 3<>"/dev/tcp/127.0.0.1/${1##*:}") 2>/dev/null
}

gone_within() {
  local pid=$1 seconds=$2
  for _ in $(seq 1 "$seconds"); do
    ps -p "$pid" >/dev/null || return 0
    sleep 1
  done
  ! ps -p "$pid" >/dev/null
}

cleanup() {
  if [[ -n "$child" ]]; then
    kill "$child" 2>/dev/null
  fi
  if [[ -n "$nginx_started" ]]; then
    timeout 30 "$nginx" -p "$work/" -c "$here/nginx.conf" -s stop
    if [[ -n "$nginx_pid" ]] && ! gone_within "$nginx_pid" 30; then
      echo "run.sh: nginx ($nginx_pid) still running after 30 s" >&2
    fi
  fi
  if [[ -n "$squid_started" ]]; then
    timeout 30 sudo -n squid -k shutdown -f "$squid_conf"
    if [[ -z "$squid_pid" ]]; then
      echo "run.sh: no squid pid from $squid_pidfile; not waiting for it to stop" >&2
    elif ! gone_within "$squid_pid" 60; then
      echo "run.sh: squid ($squid_pid) still running after 60 s" >&2
    fi
  fi
  if ((${#pids[@]} > 0)); then
    kill "${pids[@]}" 2>/dev/null
  fi
  if [[ -n "$work" ]]; then
    rm -rf "$work"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_for() {
  for _ in $(seq 1 60); do
    if listening "$1"; then
      return 0
    fi
    sleep 0.5
  done
  echo "run.sh: nothing listening on $1 after 30 s" >&2
  return 1
}

# Runs a command in the background and waits for it, so a signal reaches the trap at once.
in_background() {
  "$@" &
  child=$!
  wait "$child"
  local status=$?
  child=""
  return "$status"
}

for port in "$halfclose_sink" "$framed_sink" "${proxy[@]}"; do
  if listening "$port"; then
    echo "run.sh: $port already accepts connections; stop whatever holds it" >&2
    exit 1
  fi
done

work=$(mktemp -d)

in_background cargo build --release --locked --manifest-path "$here/Cargo.toml" --bins || exit 1

"$bin/xb-sink" "$halfclose_sink" halfclose &
pids+=($!)
names[$!]="xb-sink $halfclose_sink"
"$bin/xb-sink" "$framed_sink" framed &
pids+=($!)
names[$!]="xb-sink $framed_sink"
"$bin/xb-engine" "${proxy[engine]}" &
pids+=($!)
names[$!]="xb-engine ${proxy[engine]}"
targets=(direct engine)

if [[ -n "$nginx" ]]; then
  mkdir -p "$work/logs"
  # Both daemons must detach; one that stays in the foreground fails the run here instead of hanging it.
  timeout 30 "$nginx" -p "$work/" -c "$here/nginx.conf" || { echo "run.sh: nginx did not start and detach within 30 s" >&2; exit 1; }
  nginx_started=1
  targets+=(nginx)
fi
if [[ "$squid" == 1 ]]; then
  timeout 30 sudo -n squid -f "$squid_conf" || { echo "run.sh: squid did not start and detach within 30 s" >&2; exit 1; }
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
for pid in "${pids[@]}"; do
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "run.sh: ${names[$pid]} (pid $pid) exited" >&2
    exit 1
  fi
done
if [[ -n "$nginx_started" && -r "$work/nginx.pid" ]]; then
  nginx_pid=$(<"$work/nginx.pid")
fi
if [[ -n "$squid_started" && -r "$squid_pidfile" ]]; then
  squid_pid=$(<"$squid_pidfile")
fi

ran=""
between() {
  if [[ -n "$ran" ]]; then
    in_background sleep "$pause"
  fi
  ran=1
}

for target in "${targets[@]}"; do
  [[ "$target" == direct ]] && continue
  between
  if in_background "$bin/xb-load" "$halfclose_sink" "${proxy[$target]}" >"$work/probe" 2>&1; then
    verdict=ok
  else
    verdict=failed
  fi
  first=$(head -n 1 "$work/probe")
  echo "HALFCLOSE $target $verdict: $first"
done

status=0
for ((round = 1; round <= rounds; round++)); do
  for target in "${targets[@]}"; do
    between
    echo "ROUND $round $target"
    if [[ "$target" == direct ]]; then
      in_background "$bin/xb-load" --framed "$framed_sink" || status=1
    else
      in_background "$bin/xb-load" --framed "$framed_sink" "${proxy[$target]}" || status=1
    fi
  done
done
exit "$status"
