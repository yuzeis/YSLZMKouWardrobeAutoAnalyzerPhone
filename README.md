# YSLZMKouWardrobeAutoAnalyzerPhone

《以闪亮之名》衣柜数据手机端抓包与解析工具。手机端唯一官方源码仓库：

https://github.com/yuzeis/YSLZMKouWardrobeAutoAnalyzerPhone

电脑版源码：

https://github.com/yuzeis/YSLZMKouWardrobeAutoAnalyzer

## 使用

1. 安装官方发布的 APK，打开应用并同意启动提示。
2. 自动识别不正确时，在“目标应用”中手动选择当前《以闪亮之名》渠道包；旧版留下的自定义目标会要求重新选择一次，防止沿用误选的美团等应用。
3. 点击开始，随后打开或重新进入游戏。
4. 解析成功后应用会自动断开本地 VPN、恢复游戏网络，并在后台尝试复制原始 JSON；回到 YKAPhone 后会在得到窗口焦点后进行最多 5 次延迟读回校验，仍失败时保留结果并提供“复制导入码”重试。

侧栏中的爱发电赞助通过外部浏览器打开，所有功能免费。

设置中的“YKA 兼容模式”默认开启：已捕获到真实衣柜证据时，冲突项采用最后一次成功解析的值，缺失项在导出层填 `0`；账号冲突、目录不兼容或协议不可读仍会拒绝导出。

选择「上传到服务器」后，确认框会说明接收方和要发送的数据。官方诊断服务可展开查看地址，手动指定的地址直接显示。上传通知会显示服务器已接收的比例和大小。分片传完后还需等待校验，手机收到案例编号即表示上传完成。上传中断时，可以通过通知或重新打开应用重试同一个待传包。升级前留有旧线路待传包的用户，可以在侧栏「YKA 错误日志」中逐份确认接收方后重试。

默认“无转储”只在本机边捕获边解析，成功后断开 VPN，不保留 PCAP。“PCAP 文件”会把所选 Android UID 的原始 PCAPNG 写入 Downloads。“上传到服务器”只在用户另行勾选当次风险告知后启用，会上传完整且不脱敏的 PCAPNG、设备/游戏/配置身份、协议帧、日志和异常；分析成功包还包含原始 canonical JSON 与 C2 Base64 导入码，分析失败包明确记录失败原因且不伪造这两项结果。上传完成后，应用会持久显示服务器分配的 `YKA-...` 名称、大小、时间、剩余次数和 SHA-256，并允许经校验后复制该名称。其中可能含有隐私信息，仅应在需要作者协助时使用。单个上传 ZIP 与未压缩内容均不超过 128 MiB，其中 PCAPNG 最多 112 MiB，其余文件（含清单）合计保留 16 MiB；超限时不会上传，也不会静默裁剪诊断证据，应用会发出通知并删除暂存的抓包。客户端未完成会话不再按固定时长清理，但仍受应用私有存储容量上限约束；服务器已接收分片和完成诊断包不设置 24/72 小时自动到期，维护人员仍可按容量、合规或故障处理需要管理数据。用户不能通过 APP、单次码或接口删除服务器数据。

YKAPhone 不读取联系人、短信或相册，也不安装系统 CA；内置 collector CA 只作为本应用 HTTPS 连接的私有信任锚。抓包范围由 Android 的应用 UID 决定，通常只包含明确选择的目标应用，但所选应用与其他包共用 UID 时可能同时包含该 UID 下其他包的流量，程序会在开始时明确提示。远程解析配置会经签名/哈希校验，读取失败不影响内置配置与内容分析。错误日志只保存在本地，只有用户主动点击复制或分享才会离开应用，可用于确定是否卡在 VPN、目标应用、协议帧或导出阶段。

## 导出数据

抓包成功后点「查看导入码」，或在抓包分析里点「生成导出」，会打开「导出数据」页：

- **荔枝**：小程序使用的导入码，有 JSON 和 C2 两种格式。
- **原始数据**：从抓包报告整理出的游戏数据，包括服装、DIY、各卡池抽数、拍照和场景锁，以及动作、相框、场景、萌拍、特效、头像、头像框、气泡和家具，供其他工具使用。里面不包含账号 ID、渠道和服务器。充值记录默认不包含，需要时勾选「包含充值记录」。物品和充值记录是实验功能，只支持国服。字段说明见 [`docs/yka_data_export.md`](docs/yka_data_export.md)。
- **喵喵**：《以闪限时阁汇总》网页可以导入的备份。应用内置的网页目录 `YKAWebExportCatalog.json` 由 tulis123 整理，经网页作者同意后收录。动作、头像框、家具等非服装分解物会一起写入。充值档位默认不写，需要时勾选「喵喵备份也包含充值记录」；目前能认出 18 元礼包（39 个）和节日充值（5 个）；限时累充和潮流密码只有在活动进行期间抓包才认得出，其余档位留空，导入后请自己在网页上补。网页的套装、图鉴或分解物有更正和补充而应用还没有更新时，可以用「导入喵喵目录」选择一份同格式的 JSON 目录，其他工具生成的也可以；「恢复内置目录」换回应用自带的那一份。应用的在线配置里还没有的卡池，换目录也不会出现。

家具要在游戏里进入自己的家园后才会收到。需要家具时，先在设置里打开「同时抓取家具」，再开始抓包：衣柜完成后，应用会提示你进入家园，收到家具后自动结束。

有数据没有抓全时，「原始数据」和「喵喵」会写明是哪几类。要导入别人的 JSON 或 C2，请点页面底部的「导入其他 JSON 或 C2」。

## C2 导入和导出

App 和随仓库提供的小程序 SDK 可以读取格式 1 和格式 2 的 C2 码。App 按已验签字典声明的格式导出。内置字典 v10 使用目录 7，默认写格式 1，已有接收端可以继续使用。若日后签名字典声明格式 2，请先更新接收端。历史结果保留保存时的 C2 码。

可用 Python 参考实现对照格式 2。运行 `python c2.py encode examples/catalog7.json catalog7.b64` 编码合成样例，运行 `python c2.py decode catalog7.b64 decoded.json` 解码。编码时加 `--format 1` 可生成旧格式。字典验签依赖 `cryptography`。[线格式规范](spec/C2-WIRE-SPEC.md) · [小程序接入说明](sdk/miniprogram/dev/README.md)

## 从源码构建

本项目基于 PCAPdroid 1.9.1，固定上游提交见 `UPSTREAM.lock`。请使用 Git 递归克隆，或在克隆后执行：

```powershell
git submodule update --init --recursive
```

构建环境：

- JDK 17
- Android SDK 35
- Android NDK 28.2.13676358
- CMake 3.22.1
- Gradle Wrapper 8.13

Windows 下可运行：

```powershell
.\gradlew.bat testStandardDebugUnitTest testStandardReleaseUnitTest
.\gradlew.bat lintStandardRelease assembleStandardRelease
```

自行构建时可在未纳入 Git 的 `local.properties` 中设置 `yka.collector.host`，或传入 Gradle 属性 `-PykaCollectorHost=collector.example.invalid` 并替换为自己的接收域名。接收方证书须与应用内的诊断 CA 匹配。省略此设置时，官方诊断线路不可用，本机抓包和导出仍可使用。

公开测试使用仓库中的合成数据。发布验收时为单测命令加上 `"-Dyka.integration.requireEvidence=true"`，缺少所需私有历史样本会使测试失败。需要三端逐字节比对时，用 `python tools/make_cross_cases.py cases.json` 生成用例，将同一个文件交给 `node sdk/miniprogram/dev/run_cases.js cases.json`，并为 Gradle 单测加上 `"-Dyka.c2.cases=cases.json"`。

项目仅保留带 uShark 的 `standard` 变体，构建时需要 `PCAPdroid-ushark-bin` 子模块。

## 发布边界

仓库只保存可复现所需源码、资源、构建脚本、子模块固定引用和公开校验脚本，不保存 APK、Gradle 缓存、私人/真实抓包、真实账号、剪贴板内容、设备日志、签名材料或机器本地原始验证输出；上游项目自带的合成测试 PCAP 仍按其测试套件保留。APK 应通过 GitHub Releases 单独发布并附 SHA-256。

许可证范围见 `LICENSE_SCOPE.md`，上游与第三方信息见 `UPSTREAM.md`、`UPSTREAM.lock` 和 `THIRD_PARTY_NOTICES.md`，媒体资源条款见 `AUDIO_LICENSES.md` 与 `ICONS_LICENSE/`。
