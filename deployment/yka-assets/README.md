# YKA 公开资产快照

服务只监听本机 IPv4。反向代理原样转发 YKA 的路径前缀，TLS、域名和证书由代理处理。运行目录包含 `app.py` 和一份 APK 同源的静态目录。

生产域名通过阿里云 DNS 指向 AWS。访问根路径会进入资产页。旧 IP 入口与新域名共用数据库，服务返回的分享链接使用新域名。[生产资产页](https://yslzm.nyarot.com/yka/)

在 Linux 的 systemd 主机上，从源码仓库运行 `sudo env YKA_ASSETS_PUBLIC_BASE_URL=https://your-host.example/yka/ sh deployment/yka-assets/install.sh`。通过页脚下载的同版本源码包也可以安装，在解压目录运行同一命令并将脚本路径改为 `./install.sh`。脚本配置服务和每日备份定时器，首次安装写入环境文件，升级时复用它。反向代理配置参考同目录的 `Caddyfile.example`。

公网运行版在 `/yka/source.tar.gz` 提供安装时生成的源码包，包含实际页面、服务代码、安装脚本、随附目录及许可文本。安装包只从发布文件生成。

在 `/etc/yka-assets.env` 配置部署值。变量和默认值如下。

| 变量 | 值 |
| --- | --- |
| `YKA_ASSETS_PUBLIC_BASE_URL` | 生产使用 `https://<域名>/yka/`，本机默认 `http://127.0.0.1:23140/yka/` |
| `YKA_ASSETS_STATIC_DIR` | `/opt/yka-assets/current/static` |
| `YKA_ASSETS_STATE_DIR` | `/var/lib/yka-assets` |
| `YKA_ASSETS_PORT` | `23140` |
| `YKA_ASSETS_TRUST_PROXY` | 默认关闭。代理覆盖 `X-Real-IP` 时设为 `1` |
| `YKA_ASSETS_MAX_RECORDS` | `1000`，包含删除回执 |
| `YKA_ASSETS_MAX_PAYLOAD_BYTES` | `33554432`，活动快照 JSON 字节数上限 |
| `YKA_ASSETS_C2_CATALOG_DIR` | 默认关闭。开启时指向经过审查的同版本 `YKACompactCatalog*.json`，并提供项目的 C2 解码器 |

Caddy 仅向本地后端转发对应路径，覆盖请求的客户端来源头，并关闭这些路径的访问日志。这个片段可放在已有 HTTPS 站点中。若站点没有访问日志，省略 `log_skip`。

```caddy
@yka path /yka/*
log_skip @yka
reverse_proxy @yka 127.0.0.1:23140 {
    header_up X-Real-IP {remote_host}
}
```

静态目录需要 `index.html`、`style.css`、`app.js` 和 `catalog.json`。展示目录的 `version` 是其余字段的 SHA-256，编码使用 UTF-8 JSON、按键排序、无缩进及分隔符空白。启动时保存每次发布的静态目录版本至状态目录下的 `catalogs`。对旧快照，前端按其版本访问 `/yka/catalogs/<version>.json`。

开启可选 C2 时，将 `reference/yka_c2.py`、`yka_c2_codec.py`、`yka_c2_f2.py`、`yka_c2_rc.py` 四个文件放到 `app.py` 同级的 `reference/`。将发布中已经校验的紧凑目录作为只读配置安装。服务验证目录内容摘要、C2 内的目录号、请求声明的紧凑目录摘要和解码结果。C2 的启用由客户端每次发布明确选择。

## API

- `GET /yka/healthz` 返回 `status`、当前目录版本 `assets_catalog_version`，以及不可变目录文件原始字节的 `assets_catalog_sha256`。客户端手动更新时按版本下载文件并验证摘要。分享页始终使用创建或更新时选定的目录。
- `GET /yka/` 打开入口，`GET /yka/s/<share_id>` 打开已发布快照。链接只展示最新一次更新，没有闲置到期日。撤销后页面和 API 均返回 404，浏览器会显示链接已失效。
- 对 `/yka/v1/assets/snapshots` 发 `POST`，携带 32 字节随机管理令牌的无填充 base64url 表示（`Authorization: Bearer …`），以及 22–64 位 URL 安全字符的 `Idempotency-Key`。客户端应在开始网络操作前保存凭证及创建标识。首次返回 201，相同凭证、标识和结构化 JSON 的重试返回 200，内容不符返回 409。
- 对 `/yka/v1/assets/snapshots/<share_id>` 发 `GET`，返回 `{revision,snapshot}`。发 `PUT` 时提供相同管理令牌和 `If-Match: "当前修订号"`，更新成功返回 200，修订号落后返回 412。创建与更新响应皆为 `{share_id,share_url,revision}`。
- 发 `DELETE` 时提供管理令牌。请求成功后返回 204，活动数据移除，公开路由均返回 404。在 14 日删除回执窗口内，使用相同管理令牌重试仍返回 204，原始创建操作重试返回 410。
- JSON 使用固定 `Content-Length`。Gzip 传输上限为 512 KiB，展开及未压缩 JSON 上限为 2 MiB。快照按白名单接受衣柜、卡池、场景、可选的拍照观测计数及明确允许的 C2 字段，管理令牌只储存摘要。拍照与装饰 ID 只用于设备本地去重。未版本化入口、分享页和 JSON 接口禁止缓存。每个 IP 每小时最多尝试 10 次创建及 60 次更新或删除，全局最多尝试 240 次写入。

## 备份和恢复

- 通过实际服务用户在配置生效、状态目录可写的环境执行 `python3 -B app.py backup`。运行中的 SQLite 由在线备份接口取快照。计划日备份应与服务共享状态目录、使用该目录实际所有者，运行频率为每天一次。可用文件位于 `backups/`，最多保留 7 个且最长 7 天，活动代码及已删除链接的撤销记录单独保存在 `revocations.sqlite3`。
- 恢复前停止 Web 服务，保留当前 `revocations.sqlite3` 及 `catalogs/`，用同配置和实际状态目录所有者执行 `python3 -B app.py restore assets-<时间戳>.sqlite3`，然后启动服务验证分享。恢复只接受 7 天内由工具创建的备份，先把撤销遮盖应用到副本，再原子地导入 SQLite。旧备份可能含当时公开过的内容，应保存在受保护的目录。恢复整机时保留最新的撤销数据库，恢复后少量快照可能回到备份时的版本。
- 代理不缓存分享数据。已经复制出去的文本、导入码或页面内容无法远程撤回。

使用 `python -B -m unittest discover -s deployment/yka-assets/tests -v` 在仓库根目录运行回归测试。
