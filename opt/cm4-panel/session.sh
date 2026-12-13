#!/bin/sh
set -eu
/usr/bin/xset s off || :
/usr/bin/xset -dpms || :
exec /usr/bin/dbus-run-session -- /usr/bin/python3 -u /opt/cm4-panel/panel.py
