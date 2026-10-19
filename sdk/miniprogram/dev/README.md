# 微信小程序 C2 解码 SDK

## 接入

```js
const yka = require('./sdk/miniprogram/yka-c2.js');

await yka.ready({updateUrl, autoUpdate: true});
const rows = input.trim()[0] === '[' ? JSON.parse(input) : await yka.decode(input);
```

`decode` 返回现有原生 JSON 行数组；不改渲染层。普通池行是 `[key, draw, status]` 或 `[key, draw, status, '', coordinates]`，背景行是 `[key, enabled]`。C2 wire 的默认宽度来自 catalog；`await yka.decode(code, {width: 120..1200})` 可覆盖坐标输出宽度。`inspect` 返回 `{formatVersion, catalogId, rowCount, outOfScope}`，当前 `outOfScope` 为 `['xmcl5']`。

小程序展示结果不作为权威来源，权威在 APP 侧。

## 文件与体积

运行期文件合计 77,037 B：

| 文件 | 实际体积 | 职责 |
| --- | ---: | --- |
| `pako_inflate.umd.min.js` | 32,233 B | npm `pako@3.0.1` 的 inflate-only UMD 构建。 |
| `yka-c2.js` | 17,477 B | C2 Base64 头路由、RC-1、行数组恢复和公开 API。 |
| `catalog-store.js` | 16,087 B | bundled/persisted/refresh 路由、`payload_sha256`/`content_sha256` 校验、分片文件缓存与自动更新。 |
| `dictionary.js` | 11,240 B | 单一 Base64 字符串；当前 pack 为 8,403 B gzip、11,204 个 Base64 字符。 |

交付开发材料不进小程序包：`vectors.json` 54,743 B，示例 `demo.js` 689 B、`demo.wxml` 387 B、`demo.wxss` 505 B，构建脚本 `tools/build_mp_dictionary.py` 10,926 B。

`dictionary.js` 由构建脚本生成，不手工维护。它保存完整 catalog 历史，按 `pool_table`、`bg_table` 与 catalog 本地引用组织，整体 `JSON.stringify -> gzip -> Base64`。加载时复核 pack 的 `payload_sha256`，展开时复核对应 catalog 的 `content_sha256`；priors 只能为空，非空会拒绝。

## 更新与缓存

`updateUrl` 不硬编码。更新源必须返回 gzip 后 Base64 C2 MP pack 的原始文本，而不是 `dictionary.js` 的 CommonJS 源码，也不是签名原子字典 JSON。`verifySignature(pack)` 是可选钩子，默认返回 `true`；提供时必须返回或 resolve 为 `true`。冷启动的 `autoUpdate: true` 只触发一次，下载或校验失败时静默继续使用已有内容。

catalog 路由顺序为内置 pack、`wx.env.USER_DATA_PATH` 下持久分片、刷新、`UNKNOWN_CATALOG`。缓存只使用 `wx.getFileSystemManager()` 的 `manifest.json` 与 `dictionary.N.txt`，不使用 `wx.setStorage`。

启用自动更新时，需要把实际更新源涉及的域名加入小程序 request 合法域名。Gitee 当前 `main` 路径会从 `gitee.com` 跳转到 `raw.giteeusercontent.com`，两个域名都需要加入；若换成不跳转的 HTTPS 静态源，只需加入该源的实际域名。当前公开的 `YKAC1Dictionary.json` 是签名原子字典 JSON，不是本 SDK 的 refresh pack，不能直接填作 `updateUrl`。

## 验证结果

1. 向量逐字节：PASS。`vectors.json` 含五份样本和一条真码；五份 canonical JSON 均严格相等。真码解出 335 行、`JSON.stringify` 后 9,714 B，`inspect` 为 format 1/catalog 1。
2. 兜底字典可逆：PASS。`dictionary.js` 展开后与 `data/YKACompactCatalog.json` 严格相等，catalog 1 为 209 个普通池和 126 个背景。
3. 多版本容量：PASS。16/48/150 个合成版本均按 oracle 重算各自 `content_sha256`，再由 SDK 实际展开并复核 pack `payload_sha256`；`dictionary.js` 分别为 12,592 B、15,200 B、22,876 B，对应 gzip 为 9,416 B、11,372 B、17,128 B。
4. 分片缓存：PASS。host fake `wx.getFileSystemManager()` 覆盖 builtin 命中、persisted 分片命中、refresh 写回和 `UNKNOWN_CATALOG` 拒绝四条路径；另以延迟 `mkdir` 与既有目录的 `EEXIST` 回调复核刷新写回。
5. Gitee 直连：PARTIAL。主机实测 `https://gitee.com/yuzeis/yka/raw/main/config/YKAC1Dictionary.json` 为 `302 -> raw.giteeusercontent.com -> 200`；`master` 同路径为 `404`。该响应是签名原子字典 JSON，不能直接供本 SDK refresh。未找到微信开发者工具的标准安装路径或卸载注册信息，故未把主机 HTTP 结果冒充为 `wx.request` 运行证明。备选是发布 gzip+Base64 C2 MP pack 到不重定向的 HTTPS 静态源。
6. 代码包 `readFileSync` 二进制：BLOCKED。没有微信开发者工具/运行时，不能证明代码包内路径的真实 `wx.getFileSystemManager().readFileSync` 行为；SDK 保留 Base64 路径，不依赖此优化。

内置 dictionary 的离线解码没有产品交付阻塞。运行时自动更新的真实阻塞是尚无已发布的 gzip+Base64 C2 MP pack 更新源；其后还需配置该源的 request 白名单。第 5、6 项的真实微信运行时结论另受本机缺少开发者工具阻塞。
