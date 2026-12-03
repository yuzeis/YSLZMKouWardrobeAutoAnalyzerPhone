# YKAPhone PCAP Web Viewer

Private authenticated dashboard for completed diagnostic bundles stored by the
YKAPhone HTTPS collector.

The collector persists canonical timestamps in UTC. The dashboard renders those
timestamps as `Asia/Shanghai` (`UTC+8`) and polls the authenticated case list every
eight seconds. A visible live region reports the current package count and changes
to the newest completed case.

## Install or upgrade on the collector host

1. Stop the old web service if it is installed. Run the updated collector
   installer first. It creates the dedicated `ykapcap-cases` group and grants
   group read access to the two artifacts in each completed case. New cases gain
   that access before publication. The collector's private state, in-progress
   uploads and TLS configuration remain in its private paths.
2. Create the dedicated viewer account with
   `useradd --system --user-group --no-create-home --home-dir /var/lib/ykaphone-pcap-web --shell /usr/sbin/nologin ykapweb`
   if it does not already exist. Its primary group is `ykapweb`. Grant it the
   `ykapcap-cases` group through the supplied unit. Keep the collector account
   and group separate.
3. Install `server.py` to `/opt/ykaphone-pcap-web/server.py` and the supplied
   unit to `/etc/systemd/system/ykaphone-pcap-web.service`. Keep credentials in
   the existing root-owned, mode-`0600` `/etc/ykaphone-pcap-web.env` file.
   Remove any legacy overrides of `YKAPWEB_CASE_DIR`, `YKAPWEB_RESULT_DIR`
   and `YKAPWEB_WORK_DIR` when using the standard paths.
4. Reload systemd and enable/start the replacement web service. Its read-only
   cases mount is `/run/ykaphone-pcap-web-cases` inside the unit. Systemd creates
   the private `/var/lib/ykaphone-pcap-web` state directory and migrates ownership
   of its existing cache to the reader account. New cache and working files use
   a private umask. For a nonstandard collector root, configure the same
   owner/group and setgid mode on its `cases` directory and replace the source of
   the read-only bind in a unit override.

The built-in HTTP server defaults to loopback and must not be exposed directly to
an untrusted network: HTTP Basic credentials and diagnostic downloads are otherwise
cleartext. Put it behind an authenticated HTTPS reverse proxy or an audited private
tunnel before allowing remote access.

The viewer reads device, app, game and effective configuration metadata from the
published bundle. Analyze runs at most one case at a time. For scripted clients,
the authenticated `POST /api/cases/<code>/analyze` request requires
`X-YKAPWEB-Action: analyze`. An HTTP 503 indicates the analysis slot is currently
in use.

After upgrade, use a normal completed case to verify the dashboard, metadata,
bundle download and analysis on the target Linux host. Verify in the viewer
service namespace that the case is readable, write access to it is denied and the
collector's private configuration is inaccessible.

Run the focused tests with:

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
```
