# 微信小程序 C2 解码 SDK

## 接入

```js
const yka = require('./sdk/miniprogram/yka-c2.js');

await yka.ready();
const rows = input.trim()[0] === '[' ? JSON.parse(input) : await yka.decode(input);
```

`decode` 接受格式 1 和格式 2 的 C2 导入码，返回现有原生 JSON 行数组。普通池行是 `[key, draw, status]` 或 `[key, draw, status, '', coordinates]`，背景行是 `[key, enabled]`。目录给出默认坐标输出宽度，`await yka.decode(code, {width: 480})` 可覆盖为 120 至 1200 的整数。`inspect` 返回 `{formatVersion, catalogId, rowCount, outOfScope}`，当前 `outOfScope` 为 `['xmcl5']`。两个入口都以 Promise 返回结果或错误，并在查找目录前校验完整的 Base64、版本及 CRC。

Ver1.7.0-beta2 Gratwanderung 随附的离线字典为 v10，包含目录 1 至 7，默认目录为
7（223 个普通池、144 个背景）。解码按导入码头部选择目录，旧目录 1
（209 个普通池、126 个背景）仍可离线使用。衣柜结果以 APP 侧为准。

## 文件与构建

| 运行期文件 | 职责 |
| --- | --- |
| `pako_inflate.umd.min.js` | pako 3.0.1 的解压构建。 |
| `yka-c2.js` | C2 格式 1 与格式 2 解码、规范性校验、行数组恢复和公开 API。 |
| `catalog-store.js` | 内置、缓存和远程字典路由、摘要与版本校验。 |
| `dictionary.js` | 内置字典 v10。gzip 为 9,309 B，Base64 为 12,412 个字符。 |

`tools/build_mp_sdk.sh` 用 Terser 5.39.0 将 `dev/*.src.js` 构建为两个运行期文件，并打印文件大小。可向脚本传入本地 Terser CLI 的路径。小程序包只需表中的四个文件。

`dictionary.js` 由构建脚本生成。它保存完整目录历史，按 `pool_table`、`bg_table` 和目录本地引用组织，整体经过 JSON 序列化、gzip 压缩与 Base64 编码。加载时复核 pack 的 `payload_sha256`，展开时复核对应目录的 `content_sha256`。当前 SDK 仅支持空 priors。

SDK 解码时逐次核对 RangeCoder 归一化输出和结尾字节，并验证抽数字母表的分支选择。开发检查使用仓库中的冻结向量和 Python 参考实现。

```sh
node sdk/miniprogram/dev/check_vectors.js
node sdk/miniprogram/dev/check_catalog_store.js
python tools/make_cross_cases.py cases.json --count 250
node sdk/miniprogram/dev/run_cases.js cases.json
```

## 更新与缓存

仅使用随包目录时直接调用 `ready()`。启用远程更新需调用 `ready({updateUrl, verifySignature, autoUpdate: true})`。当前仓库未提供远程 MP pack 地址。

`updateUrl` 必须使用 HTTPS，服务返回 gzip 后 Base64 C2 MP pack 的原始文本。`verifySignature(pack, input, source)` 由接入方提供，使用该发布源信任的身份验签，返回或 resolve 为 `true` 才会接收更新与持久缓存。`source` 为 `refresh` 或 `persisted`。内置包通过摘要验证，`signatureVerified` 为 `false`。同版本必须具有相同内容，更新须保留已接受的目录 ID 和摘要。

目录按内置、持久缓存、远程的顺序查找，找不到时拒绝 Promise，错误码为 `UNKNOWN_CATALOG`。缓存使用 `wx.getFileSystemManager()` 在用户数据目录保存两套分片，每次先写非活跃一套的分片再写提交清单。下次启动会验签并核对清单和摘要，写入中断时可读取之前提交的一套。一次自动刷新失败后可再次调用 `ready({autoUpdate: true})`。启用自动更新时，将发布源使用的域名配置到小程序请求白名单。

仓库验收使用 Node 和本地 `wx` 模拟。正式接入前还需在目标微信运行时核验 HTTPS 和文件系统。
