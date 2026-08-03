# YKAPhone PCAP Web Viewer

Private authenticated dashboard for completed diagnostic bundles stored by the
YKAPhone HTTPS collector.

The collector persists canonical timestamps in UTC. The dashboard renders those
timestamps as `Asia/Shanghai` (`UTC+8`) and polls the authenticated case list every
eight seconds. A visible live region reports the current package count and changes
to the newest completed case.

The service must run as the same unprivileged `ykapcap` account as the collector.
It reads `/var/lib/ykaphone-pcap/cases` without loosening the diagnostic directory
permissions. Credentials remain in `/etc/ykaphone-pcap-web.env`; do not commit that
file.

The built-in HTTP server defaults to loopback and must not be exposed directly to
an untrusted network: HTTP Basic credentials and diagnostic downloads are otherwise
cleartext. Put it behind an authenticated HTTPS reverse proxy or an audited private
tunnel before allowing remote access.

Run the focused tests with:

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
```
