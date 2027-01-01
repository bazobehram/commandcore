#!/bin/sh
set -eu
complete=no
remove_identity=no
remove_helper=no
while [ "$#" -gt 0 ]; do
  case "$1" in
    --complete) complete=yes; remove_identity=yes; remove_helper=yes; shift;;
    --remove-identity) remove_identity=yes; shift;;
    --remove-helper) remove_helper=yes; shift;;
    *) printf 'Unknown option: %s\n' "$1" >&2; exit 2;;
  esac
done

install_root=${XDG_DATA_HOME:-$HOME/.local/share}/commandcore-agent
state_root=${XDG_CONFIG_HOME:-$HOME/.config}/commandcore
if [ -f "$install_root/.commandcore-install" ]; then
  [ "$(cat "$install_root/.commandcore-install")" = commandcore-agent ] || exit 2
  service_name=$(python3 - "$install_root" <<'PY'
import json,pathlib,re,sys
p=pathlib.Path(sys.argv[1])/'installation.json'
name=json.loads(p.read_text())['service_name'] if p.exists() else 'commandcore-agent.service'
if not re.fullmatch(r'commandcore-agent[A-Za-z0-9_.-]*\.service',name): raise SystemExit('Invalid managed service name')
print(name)
PY
  )
  systemd_config_home=$(python3 - "$install_root" <<'PY'
import json,os,pathlib,sys
p=pathlib.Path(sys.argv[1])/'installation.json'
print(json.loads(p.read_text())['systemd_config_home'] if p.exists() else os.environ.get('XDG_CONFIG_HOME',str(pathlib.Path.home()/'.config')))
PY
  )
  bin_root=$(python3 - "$install_root" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])/'installation.json'
print(json.loads(p.read_text())['bin_root'] if p.exists() else str(pathlib.Path.home()/'.local/bin'))
PY
  )
  unit=$systemd_config_home/systemd/user/$service_name
  bin=$bin_root/commandcore-agent
  if [ -e "$unit" ]; then
    [ "$(head -n 1 "$unit")" = '# Managed by CommandCore' ] || { echo 'Refusing to remove an unrelated service.' >&2; exit 2; }
    XDG_CONFIG_HOME="$systemd_config_home" systemctl --user disable --now "$service_name" || true
    rm -f "$unit"
    rm -f "$unit.d/30-signed-python-release.conf" 2>/dev/null || true
    rmdir "$unit.d" 2>/dev/null || true
    XDG_CONFIG_HOME="$systemd_config_home" systemctl --user daemon-reload || true
  fi
  if [ -L "$bin" ] && [ "$(readlink "$bin")" = "$install_root/current/commandcore-agent" ]; then rm -f "$bin"; fi
  python3 - "$install_root" <<'PY'
import os,pathlib,shutil,sys
target=pathlib.Path(sys.argv[1])
expected=pathlib.Path(os.environ.get('XDG_DATA_HOME',str(pathlib.Path.home()/'.local/share')))/'commandcore-agent'
if target.is_symlink() or target.resolve()!=expected.absolute() or target.name!='commandcore-agent': raise SystemExit('Unsafe uninstall target')
if (target/'.commandcore-install').read_text().strip()!='commandcore-agent': raise SystemExit('Not a managed installation')
shutil.rmtree(target)
PY
elif [ "$complete" != yes ]; then
  echo 'No managed CommandCore installation found.' >&2
  exit 2
fi

if [ "$remove_identity" = yes ] && [ -e "$state_root" ]; then
  python3 - "$state_root" <<'PY'
import os,pathlib,shutil,sys
target=pathlib.Path(sys.argv[1])
expected=pathlib.Path(os.environ.get('XDG_CONFIG_HOME',str(pathlib.Path.home()/'.config')))/'commandcore'
if target.is_symlink() or target.resolve()!=expected.absolute() or target.name!='commandcore':
    raise SystemExit('Unsafe state removal target')
shutil.rmtree(target)
PY
fi

if [ "$remove_helper" = yes ]; then
  if [ -e /etc/systemd/system/commandcore-helper.service ] || [ -e /etc/commandcore/agent-policy.json ] || [ -e /etc/commandcore/helper.key ] || [ -e /run/commandcore/helper.sock ]; then
    if command -v sudo >/dev/null 2>&1; then
      echo 'Requesting sudo to remove CommandCore privileged helper and /etc/commandcore policy/key...'
      if ! sudo sh -eu -c '
        systemctl disable --now commandcore-helper.service 2>/dev/null || true
        if systemctl is-active --quiet commandcore-helper.service 2>/dev/null; then
          exit 1
        fi
        rm -f /etc/systemd/system/commandcore-helper.service
        systemctl daemon-reload 2>/dev/null || true
        rm -f /etc/commandcore/agent-policy.json /etc/commandcore/helper.key /run/commandcore/helper.sock
      '; then
        echo 'Partial uninstall: privileged helper removal did not complete. Retry with administrator approval.' >&2
        exit 1
      fi
      if [ -e /etc/systemd/system/commandcore-helper.service ] || [ -e /etc/commandcore/agent-policy.json ] || [ -e /etc/commandcore/helper.key ] || [ -e /run/commandcore/helper.sock ]; then
        echo 'Partial uninstall: CommandCore helper files remain after cleanup.' >&2
        exit 1
      fi
    else
      echo 'Partial uninstall: sudo unavailable; remove CommandCore privileged helper as root before retrying.' >&2
      exit 1
    fi
  fi
fi

if [ "$complete" = yes ]; then
  echo 'Complete CommandCore Linux uninstall finished (Agent, user service, local identity, and helper cleanup complete).'
elif [ "$remove_identity" = yes ]; then
  echo 'Agent and local device identity removed.'
else
  echo 'Agent removed. Device identity remains in the CommandCore configuration directory for deliberate recovery. Revoke the device in the panel before deleting its identity.'
fi
