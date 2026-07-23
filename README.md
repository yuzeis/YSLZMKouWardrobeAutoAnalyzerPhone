# YSLZMKouWardrobeAutoAnalyzerPhone

《以闪亮之名》衣柜数据手机端抓包与解析工具。手机端唯一官方源码仓库：

https://github.com/yuzeis/YSLZMKouWardrobeAutoAnalyzerPhone

电脑版源码：

https://github.com/yuzeis/YSLZMKouWardrobeAutoAnalyzer

## 使用

1. 安装官方发布的 APK，打开应用并同意启动提示。
2. 在目标应用处选择《以闪亮之名》，确认本地 VPN 抓包授权。
3. 点击开始，随后打开或重新进入游戏。
4. 解析成功后应用会自动断开本地 VPN、恢复游戏网络，并把原始 JSON 复制到剪贴板。

应用只通过 Android 本地 VPN 捕获用户明确选择的目标应用流量，抓包、解析和导出均在设备本地完成；PCAP、报告和导出数据不会由程序自动上传。应用会从 Gitee 拉取经过校验的可选解析配置，远程配置不可用时继续使用内置配置和内容分析算法。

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
.\gradlew.bat testStandardDebugUnitTest testWithoutUsharkDebugUnitTest
.\gradlew.bat assembleStandardRelease assembleWithoutUsharkRelease
```

`standard` 变体需要 `PCAPdroid-ushark-bin` 子模块；不需要 ushark 时可只构建 `withoutUshark`。

## 发布边界

仓库只保存可复现所需源码、资源、构建脚本和子模块固定引用，不保存 APK、Gradle 缓存、PCAP、真实账号、剪贴板内容、设备日志、签名材料或内部验证证据。APK 应通过 GitHub Releases 单独发布并附 SHA-256。

许可证范围见 `LICENSE_SCOPE.md`，上游与第三方信息见 `UPSTREAM.md`、`UPSTREAM.lock` 和 `THIRD_PARTY_NOTICES.md`，媒体资源条款见 `AUDIO_LICENSES.md` 与 `ICONS_LICENSE/`。
