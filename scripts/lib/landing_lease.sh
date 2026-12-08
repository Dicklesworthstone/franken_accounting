# shellcheck shell=bash
# =============================================================================
# landing_lease.sh — the LANDING lease: hold landings, never hold panes
# =============================================================================
# Adopted from frankengraphdb (bead fa-u7u).

FA_TOKEN_SH="${FA_TOKEN_SH:-${FGDB_TOKEN_SH:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/token.sh}}"
FA_TOKEN_DIR="${FA_TOKEN_DIR:-${FGDB_TOKEN_DIR:-${TMPDIR:-/tmp}/fa_swarm/tokens}}"

LANDING_LOCK="$FA_TOKEN_DIR/landing.lock"
LANDING_META="$LANDING_LOCK/holder"

# shellcheck disable=SC2034
LANDING_STATE=""
LANDING_HOLDER=""
LANDING_AGE_MIN=""
LANDING_TTL_MIN=""
LANDING_PID=""
LANDING_LIVENESS=""
LANDING_EVIDENCE=""

_ll_linux_starttime() {
  local pid="$1" stat rest
  [ -r "/proc/$pid/stat" ] || return 1
  stat="$(cat "/proc/$pid/stat" 2>/dev/null)" || return 1
  rest="${stat##*) }"
  # shellcheck disable=SC2086
  set -- $rest
  [ "$#" -ge 20 ] || return 1
  printf '%s\n' "${20}"
}

# Return 0 for an observed process, 1 for an absent one, and 2 when unknown.
# A live process can have an empty start witness if the host cannot read it.
landing_process_start() {
  local pid="$1" processes started epoch
  case "$pid" in ''|0*|*[!0-9]*) return 2 ;; esac

  if [ -r /proc/self/stat ]; then
    [ -d "/proc/$pid" ] || return 1
    _ll_linux_starttime "$pid" || true
    return 0
  fi

  [ "$(uname -s)" = Darwin ] || return 2
  processes="$(LC_ALL=C TZ=UTC0 ps -A -o pid= -o lstart=)" || return 2
  started="$(printf '%s\n' "$processes" | awk -v holder="$pid" -v observer="$$" '
    $1 == observer { saw_observer = 1 }
    $1 == holder {
      saw_holder = 1
      if (NF == 6) start = $2 " " $3 " " $4 " " $5 " " $6
    }
    END {
      if (!saw_observer) print "unknown"
      else if (!saw_holder) print "absent"
      else if (start != "") print start
    }
  ')" || return 2
  case "$started" in unknown) return 2 ;; absent) return 1 ;; esac
  if [ -n "$started" ] && epoch="$(LC_ALL=C date -j -u -f '%a %b %e %H:%M:%S %Y' "$started" '+%s')"; then
    printf 'darwin:%s\n' "$epoch"
  fi
  return 0
}

landing_holder_liveness() {
  local pid="$1" recorded="$2" observed
  if observed="$(landing_process_start "$pid")"; then
    # Compare only witnesses from the same clock. Keep Linux's original format.
    case "$observed" in
      darwin:*)
        case "$recorded" in darwin:*) recorded="${recorded#darwin:}" ;; *) recorded="" ;; esac
        observed="${observed#darwin:}"
        ;;
    esac
    case "$recorded" in ''|*[!0-9]*) recorded="" ;; esac
    if [ -n "$recorded" ] && [ -n "$observed" ] && [ "$recorded" != "$observed" ]; then
      LANDING_LIVENESS=dead
      LANDING_EVIDENCE="pid $pid has a different process start time from the holder record"
    else
      LANDING_LIVENESS=alive
      LANDING_EVIDENCE="pid $pid is present in the host process table"
    fi
  else
    case "$?" in
      1)
        LANDING_LIVENESS=dead
        LANDING_EVIDENCE="pid $pid is absent from the host process table"
        ;;
      *)
        LANDING_LIVENESS=indeterminate
        LANDING_EVIDENCE="the recorded holder process could not be checked"
        ;;
    esac
  fi
}

# shellcheck disable=SC2034
landing_lease_state() {
  LANDING_STATE=""; LANDING_HOLDER=""; LANDING_AGE_MIN=""; LANDING_TTL_MIN=""
  LANDING_PID=""; LANDING_LIVENESS=""; LANDING_EVIDENCE=""

  if [ ! -d "$LANDING_LOCK" ]; then
    LANDING_STATE=FREE; printf 'FREE\n'; return 0
  fi
  if [ ! -r "$LANDING_META" ]; then
    LANDING_STATE=UNREADABLE
    LANDING_EVIDENCE="lock directory exists at $LANDING_LOCK but its holder file is unreadable"
    printf 'UNREADABLE\n'; return 0
  fi

  local who epoch ttl pid start now age
  who="$(sed -n 1p "$LANDING_META" 2>/dev/null)"
  epoch="$(sed -n 2p "$LANDING_META" 2>/dev/null)"
  ttl="$(sed -n 3p "$LANDING_META" 2>/dev/null)"
  pid="$(sed -n 4p "$LANDING_META" 2>/dev/null)"
  start="$(sed -n 5p "$LANDING_META" 2>/dev/null)"

  case "$epoch" in ''|*[!0-9]*) epoch=0 ;; esac
  now="$(date +%s)"
  if [ "$epoch" -gt 0 ]; then age=$(( ( now - epoch ) / 60 )); else age="?"; fi

  LANDING_HOLDER="${who:-?}"
  LANDING_AGE_MIN="$age"
  LANDING_TTL_MIN="${ttl:-?}"
  LANDING_PID="${pid:-}"

  landing_holder_liveness "$pid" "$start"
  if [ "$LANDING_LIVENESS" = dead ]; then
    LANDING_STATE=BREAKABLE
  else
    LANDING_STATE=BINDING
  fi
  printf '%s\n' "$LANDING_STATE"
}

landing_lease_acquire() {
  local who="$1" ttl="${2:-45}"
  [ -x "$FA_TOKEN_SH" ] || return 1
  "$FA_TOKEN_SH" acquire landing "$who" "$ttl" "$$" >/dev/null 2>&1 || return 1
  export FA_LANDING_HOLDER="$who"
  return 0
}

landing_lease_release() {
  local who="$1"
  [ -x "$FA_TOKEN_SH" ] || return 0
  "$FA_TOKEN_SH" release landing "$who" >/dev/null 2>&1 || true
  unset FA_LANDING_HOLDER
  return 0
}
