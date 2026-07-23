# Capture Engine Provenance

YKAPhone currently derives its Android VPN forwarding and packet-capture engine
from PCAPdroid 1.9.1:

- upstream: https://github.com/emanuele-f/PCAPdroid
- pinned commit: `fc9fe0c56908846c9f1817ed3a50618ab6fb5556`
- license: GNU General Public License v3 or later (`COPYING`)

The vendored native dependencies keep their upstream copyright and license
notices under `submodules/` and `ICONS_LICENSE/`. YKAPhone-specific protocol,
report, and export code lives under the `yka` Java package.
