#!/bin/sh
set -eu
umask 077
cd -P "$(dirname "$0")"
export XDG_DATA_HOME="$PWD/state"
case "${1:-start}" in
  stop) exec ./FlClashHost --quit ;;
  start) ;;
  *) echo "Usage: $0 [start|stop]" >&2; exit 2 ;;
esac

exec ./FlClashHost <<'JSON'
{
  "home": {"data":"state/FlClash", "files":"state/FlClash", "cache":"state/cache"},
  "app":"./FlClash", "programs":".", "device":null,
  "version":"0.9.7", "build":"headless-probe", "resumes":false
}
JSON
