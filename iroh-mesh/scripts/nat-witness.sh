#!/usr/bin/env bash
# Rendezvous across two simulated NATs, in throwaway network namespaces.
#
#   nat-witness.sh BIN CASE OUT
#
# BIN is a built `rendezvous-node` example. CASE is one of:
#   eim        masquerade with port preservation, conntrack filtering and a
#              WAN firewall that drops unsolicited new inbound (the receipt)
#   eim-nofw   the same without the WAN firewall
#   symmetric  masquerade fully-random: a fresh random port per destination
#   cold       eim NATs, B dials A's observed address with no rendezvous
# OUT is a directory; the run writes OUT/CASE-<stamp>/.
#
# Topology (all inside namespaces named rdv<pid>-*; nothing on the host):
#
#   hostA 192.168.1.2 -- natA 192.168.1.1 | 11.1.0.2 --+
#                                                      br0 11.1.0.1  pub (introducer)
#   hostB 192.168.2.2 -- natB 192.168.2.1 | 11.1.0.3 --+
#
# 11.0.0.0/8 is used because the nodes run with the global scope, which
# refuses private and documentation ranges; the namespaces are not routed
# anywhere. hostA registers with the introducer; hostB asks the introducer
# for hostA and dials it; after a few echoes the introducer is killed and
# hostB keeps echoing over the direct connection.
#
# Root is used only through `S`, which logs each command to sudo.log: to
# create and delete the namespaces, configure links, addresses, routes,
# forwarding and nft rulesets inside them, and to start the nodes there. The
# nodes themselves run as the invoking user via setpriv. The host's
# namespaces list, addresses, nft tables and ip_forward are recorded before
# and after and compared; kernel modules the namespaces caused to autoload
# (nft masquerade, for instance) are listed, since that is not undone.
set -euo pipefail

BIN=$(readlink -f "$1"); CASE=$2; OUT=$3
case "$CASE" in eim|eim-nofw|symmetric|cold) ;; *) echo "unknown case $CASE" >&2; exit 64;; esac
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
R=$(readlink -f "$OUT")/$CASE-$STAMP
mkdir -p "$R"
P="rdv$$"
NS=("$P-pub" "$P-natA" "$P-natB" "$P-hostA" "$P-hostB")
ME_U=$(id -u); ME_G=$(id -g)
SECONDS_DIAL=14

S() { printf '%s sudo %s\n' "$(date -u +%T)" "$*" >> "$R/sudo.log"; sudo -n "$@"; }
log() { printf '%s %s\n' "$(date -u +%T)" "$*" | tee -a "$R/run.log"; }

host_state() {
  {
    echo "## ip netns list"; ip netns list
    echo "## ip -br addr"; ip -br addr
    echo "## nft list tables"; S nft list tables
    echo "## net.ipv4.ip_forward"; cat /proc/sys/net/ipv4/ip_forward
  } > "$R/host-$1.txt" 2>&1
  lsmod | awk 'NR > 1 {print $1}' | sort > "$R/host-modules-$1.txt"
}

PIDS=()
cleanup() {
  set +e
  for f in "$R"/*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; done
  sleep 0.3
  for side in A B; do
    if ip netns list | grep -q "^$P-nat$side\b"; then
      in_ns "$P-nat$side" nft list ruleset > "$R/nat$side.ruleset-at-end" 2>&1
      log "NAT$side left with a remapped source port: $(grep 'remapped' "$R/nat$side.ruleset-at-end" | grep -o 'packets [0-9]*')"
      log "NAT$side unsolicited inbound dropped: $(grep 'ct state new' "$R/nat$side.ruleset-at-end" | grep -o 'packets [0-9]*' || echo 'no firewall rule')"
    fi
  done
  for ns in "${NS[@]}"; do
    ip netns list | grep -qx "$ns\( .*\)\?" && S ip netns del "$ns"
  done
  host_state after
  if diff -u "$R/host-before.txt" "$R/host-after.txt" > "$R/host.diff"; then
    log "HOST unchanged (netns list, addresses, nft tables, ip_forward)"
  else
    log "HOST CHANGED: see host.diff"
  fi
  local loaded
  loaded=$(comm -13 "$R/host-modules-before.txt" "$R/host-modules-after.txt" | tr '\n' ' ')
  log "MODULES autoloaded by the kernel during the run: ${loaded:-none}"
}

host_state before
trap cleanup EXIT

in_ns() { local ns=$1; shift; S ip netns exec "$ns" "$@"; }

# Start a node in a namespace as the invoking user; its pid lands in NAME.pid.
node() {
  local name=$1 ns=$2; shift 2
  S ip netns exec "$ns" setpriv --reuid="$ME_U" --regid="$ME_G" --clear-groups \
    env -i PATH=/usr/bin:/bin RDV_PID_FILE="$R/$name.pid" RUST_LOG="${RUST_LOG:-warn}" \
    "$BIN" "$@" > "$R/$name.log" 2>&1 &
}

wait_for() { # FILE REGEX SECONDS
  local i
  for ((i = 0; i < $3 * 10; i++)); do
    grep -qE "$2" "$1" 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

# --- topology -------------------------------------------------------------
for ns in "${NS[@]}"; do S ip netns add "$ns"; S ip -n "$ns" link set lo up; done
S ip -n "$P-pub" link add br0 type bridge
S ip -n "$P-pub" addr add 11.1.0.1/24 dev br0
S ip -n "$P-pub" link set br0 up

MASQ=""
FW=1
case "$CASE" in symmetric) MASQ="fully-random";; eim-nofw) FW=0;; esac

nat() { # SIDE WAN_IP LAN_NET HOST_PORT
  local side=$1 wan=$2 lan=$3 port=$4 nat="$P-nat$1" host="$P-host$1"
  S ip -n "$nat" link add wan type veth peer name "p$side" netns "$P-pub"
  S ip -n "$P-pub" link set "p$side" master br0 up
  S ip -n "$nat" addr add "$wan/24" dev wan
  S ip -n "$nat" link set wan up
  S ip -n "$nat" link add lan type veth peer name eth0 netns "$host"
  S ip -n "$nat" addr add "$lan.1/24" dev lan
  S ip -n "$nat" link set lan up
  S ip -n "$host" addr add "$lan.2/24" dev eth0
  S ip -n "$host" link set eth0 up
  S ip -n "$host" route add default via "$lan.1"
  in_ns "$nat" sysctl -qw net.ipv4.ip_forward=1
  {
    echo "table ip rdv {"
    echo "  chain post {"
    echo "    type nat hook postrouting priority srcnat; policy accept;"
    echo "    oifname \"wan\" masquerade $MASQ"
    echo "  }"
    # After masquerade (priority 300 > srcnat): count the host's packets
    # that leave with a source port other than the one the host bound.
    echo "  chain watch {"
    echo "    type filter hook postrouting priority 300; policy accept;"
    echo "    oifname \"wan\" udp sport != $port counter comment \"remapped\""
    echo "  }"
    if [ "$FW" = 1 ]; then
      echo "  chain in {"
      echo "    type filter hook input priority filter; policy accept;"
      echo "    iifname \"wan\" ct state new counter drop"
      echo "  }"
    fi
    echo "}"
  } > "$R/nat$side.nft"
  in_ns "$nat" nft -f "$R/nat$side.nft"
}
nat A 11.1.0.2 192.168.1 4001
nat B 11.1.0.3 192.168.2 4002
log "TOPOLOGY prefix=$P case=$CASE masquerade='${MASQ:-port-preserving}' wan_firewall=$FW"
for h in A B; do
  if in_ns "$P-host$h" ping -c1 -W2 11.1.0.1 > /dev/null; then
    log "PING host$h -> introducer address ok"
  else
    log "FAIL host$h cannot reach 11.1.0.1"; exit 1
  fi
done

# --- run ------------------------------------------------------------------
node introducer "$P-pub" introducer 11.1.0.1:7000 1 "$R/introducer.invite"
wait_for "$R/introducer.log" '^INTRODUCER' 20 || { log "FAIL introducer did not start"; exit 1; }
INVITE=$(cat "$R/introducer.invite")

node listen "$P-hostA" listen 192.168.1.2:4001 3 "$INVITE" "$R/hostA.handle"
wait_for "$R/listen.log" '^REGISTERED' 20 || { log "FAIL hostA did not register"; exit 1; }
OBSERVED=$(grep -oE 'observed=[^ ]+' "$R/listen.log" | head -1 | cut -d= -f2)
log "REGISTERED hostA observed=$OBSERVED"

if [ "$CASE" = cold ]; then
  node cold "$P-hostB" cold 192.168.2.2:4002 2 "$(cat "$R/hostA.handle")@$OBSERVED" 10
  wait_for "$R/cold.log" '^COLD_' 30 || true
  if grep -q '^COLD_FAILED' "$R/cold.log"; then
    log "VERDICT cold: unsolicited dial to $OBSERVED failed, as a filtering NAT should ($(grep '^COLD_' "$R/cold.log"))"
  else
    log "VERDICT cold: UNEXPECTED $(grep '^COLD_' "$R/cold.log" || echo 'no result')"
  fi
  exit 0
fi

node dial "$P-hostB" dial 192.168.2.2:4002 2 "$INVITE" "$(cat "$R/hostA.handle")" "$SECONDS_DIAL"
wait_for "$R/dial.log" '^(CONNECTED|CONNECT_FAILED)' 40 || true
if ! grep -q '^CONNECTED' "$R/dial.log"; then
  sleep 1
  log "VERDICT $CASE: no direct connection ($(grep '^CONNECT_FAILED' "$R/dial.log" || echo 'no result'))"
  grep '^PUNCHED' "$R/listen.log" | sed 's/^/  listen: /' | tee -a "$R/run.log" || true
  exit 0
fi
log "$(grep '^CONNECTED' "$R/dial.log")"
wait_for "$R/dial.log" '^ECHO n=3 ' 10 || true

kill "$(cat "$R/introducer.pid")"
KILL_MS=$(date +%s%3N)
log "INTRODUCER killed ms=$KILL_MS"
wait_for "$R/dial.log" '^DONE' $((SECONDS_DIAL + 10)) || true
grep '^PUNCHED' "$R/listen.log" | sed 's/^/  listen: /' | tee -a "$R/run.log" || true

AFTER_OK=$(awk -v k="$KILL_MS" '/^ECHO .* ok /{split($NF,a,"="); if (a[2] > k + 1000) n++} END{print n+0}' "$R/dial.log")
FAILS=$(grep -c '^ECHO .* fail=' "$R/dial.log" || true)
TOTAL_OK=$(grep -c '^ECHO .* ok ' "$R/dial.log" || true)
PATHS=$(grep -oE '^ECHO .* ok path=[^ ]+' "$R/dial.log" | awk '{print $NF}' | sort -u | tr '\n' ' ')
log "ECHOES ok=$TOTAL_OK fail=$FAILS ok_more_than_1s_after_introducer_killed=$AFTER_OK paths=$PATHS"
if [ "$AFTER_OK" -ge 5 ] && [ "$FAILS" = 0 ]; then
  log "VERDICT $CASE: direct connection through both NATs, alive without the introducer"
else
  log "VERDICT $CASE: connected but the direct path did not hold"
fi
