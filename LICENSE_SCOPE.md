# License Scope

This repository contains code under more than one license. A file's own
copyright and license notice takes precedence.

- Code derived from PCAPdroid and YKAPhone files carrying a GNU GPL notice are
  licensed under GPL-3.0-or-later. The complete text is in `COPYING`.
- The asset-page HTML, CSS and JavaScript under `app/src/main/assets/yka/assets/`
  are GPL-3.0-or-later. The page credits tulis123 for the original design.
- YKA-specific files carrying a GNU Affero GPL notice are licensed under
  AGPL-3.0-only. Unless a file carries a different notice, this also covers
  `deployment/yka-assets/`, `deployment/ykaphone-pcap-collector/`, `deployment/ykaphone-pcap-web/`,
  `verification/collector_https_e2e.py`,
  and new YKA-specific parser, diagnostics, upload, and compatibility code.
  The complete text is in `LICENSES/AGPL-3.0-only.txt`.
- Git submodules, Maven dependencies, fonts, icons, and other third-party
  material remain under their respective upstream terms. See
  `THIRD_PARTY_NOTICES.md`, `ICONS_LICENSE/`, and the notices inside each
  submodule.
- The mini-program SDK's bundled pako 3.0.1 is MIT-licensed. Its notice is
  in `LICENSES/pako-3.0.1-LICENSE.txt`. The corresponding C2 SDK source is
  provided in `sdk/miniprogram/dev/`.
- The two bundled audio files are not covered by GPL or AGPL. See
  `AUDIO_LICENSES.md`.

No license in this repository grants rights to the Life Makeover game,
service, trademarks, artwork, or other third-party content.
