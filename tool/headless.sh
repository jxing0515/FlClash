#!/bin/sh
set -eu
umask 077
cd -P "$(dirname "$0")"
export XDG_DATA_HOME="$PWD/state"
case "${1:-start}" in
  stop) exec ./FlClashHost --quit ;;
  cli) shift; exec ./bin/flc "$@" ;;
  start) set -- ./FlClashHost ;;
  startup-info) set -- cat ;;
  *) echo "Usage: $0 [start|stop|cli ...]" >&2; exit 2 ;;
esac

exec "$@" <<'JSON'
{
  "home": {"data":"state/FlClash", "files":"state/FlClash", "cache":"state/cache"},
  "app":"./FlClash", "programs":".",
  "device": {
    "os":"linux", "developer_build":true, "debug":false,
    "user_agent":"FlClash/0.9.7", "device_names":["headless"],
    "language":"en", "system_version":"Linux", "own_app":"FlClash", "roots":""
  },
  "version":"0.9.7", "build":"headless-probe", "resumes":false
}
JSON
