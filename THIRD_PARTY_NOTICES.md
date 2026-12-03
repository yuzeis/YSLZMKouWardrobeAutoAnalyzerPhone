# Third-Party Notices

YKAPhone is based on PCAPdroid 1.9.1 at commit
`fc9fe0c56908846c9f1817ed3a50618ab6fb5556`. PCAPdroid is licensed under
GPL-3.0-or-later; see `COPYING` and `UPSTREAM.md`.

The repository retains PCAPdroid's pinned Git submodules and their original
license notices:

| Component | Pinned commit | Primary license location |
| --- | --- | --- |
| MaxMind DB Reader for Java | `1f96affe0f6c37021526ebfd8993298a0f67370f` | `submodules/MaxMind-DB-Reader-java/LICENSE` |
| PCAPdroid ushark binaries | `debf1ad9b31fdb4c56bfa3cb28fe39c5a3cf9503` | submodule notices |
| libpcap | `a999701dca5c873779281938baee6bc185a8d4dc` | `submodules/libpcap/LICENSE` |
| nDPI | `20832156595ed1420f574c17b24d713f8ce925bf` | `submodules/nDPI/COPYING` |
| zdtun | `c2a2674a411efdd71f7595e5395d8b49c52ab347` | `submodules/zdtun/COPYING` |
| zstd | `f8745da6ff1ad1e7bab384bd1f9d742439278e99` | `submodules/zstd/LICENSE` and `COPYING` |

Android and JVM dependencies are declared with versions in `build.gradle` and
`app/build.gradle`; their upstream notices and license metadata remain
authoritative. Icon and font attributions are retained under `ICONS_LICENSE/`
and in the app's open-source licenses screen. Audio terms are documented in
`AUDIO_LICENSES.md`.

The mini-program SDK bundles the inflate-only UMD build of pako 3.0.1
at `sdk/miniprogram/pako_inflate.umd.min.js`. Its upstream MIT notice is
in `LICENSES/pako-3.0.1-LICENSE.txt`.

The native asset-sharing client includes the public ISRG Root X1 certificate
for older Android trust stores. It is distributed by Internet Security Research
Group. [Let's Encrypt root certificates](https://letsencrypt.org/certificates/).
