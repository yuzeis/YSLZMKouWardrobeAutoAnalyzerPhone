# Changelog

## YKAPhone Ver1.9-beta4-experimental - GesegneteWeihnachten - 2026-12-26

实验版：物品和充值记录目前只用一个国服账号核对过，结果可能不完整。新马服暂时没有这两部分。

- 「原始数据」新增物品：动作、相框、场景、萌拍、特效、头像、头像框、气泡和家具，每项都有游戏 ID 和名称。以前只有服装、DIY 和没有分类的拍照编号。没有抓全的类型会在状态里写明。
- 「原始数据」新增充值记录，默认不包含，勾选「包含充值记录」后才会写入，每次打开页面都要重新勾选。内容有礼包的购买次数、当期限时累充的进度、节日充值、月卡、通行证、首充和 VIP 等级。游戏没有提供逐笔的购买记录，所以没有金额，也没有购买时间。以前这一项完全没有。
- 新增设置「同时抓取家具（实验性）」，默认关闭。游戏在进入自己的家园后才会发送家具，打开后抓包会在衣柜完成后继续，收到家具后自动结束；中途点「停止」时，已经抓到的内容会保存。以前衣柜一完成抓包就会结束，抓不到家具。
- 「保存报告」「分享报告」和诊断上传里的分析报告不会写出充值记录。诊断上传里的原始抓包仍然包含游戏发送的全部数据，和以前一样。
- 「导出数据」页的「喵喵」标签下新增「导入喵喵目录」，由 tulis123 提供。以前只能使用应用内置的网页目录，网页的套装、图鉴或分解物有更正和补充时，要等应用更新。现在可以选择一份同格式的 JSON 目录，应用会检查它、用当前结果试着生成一次，成功后才保存并使用；文件不能用时，原来的目录不变。
- 使用导入的目录时，按钮变为「更换喵喵目录」，旁边出现「恢复内置目录」。状态文字会写明正在使用哪一份目录和它的日期，应用内置的目录更新时也会提示。
- 「喵喵」生成失败时，标签仍然可以打开并写明原因。以前这个标签会变灰，看不到原因。
- 「喵喵」备份补上非服装分解物，由 tulis123 提供：动作、头像框、相框、场景、气泡、家具、头像、萌拍和特效，共 354 项。以前这些在备份里是空的。没有抓全的类型、没有抓到的家具，以及旧版本保存的结果，状态里会写明。
- 「喵喵」备份补上充值档位，由 tulis123 提供，默认不写，勾选「喵喵备份也包含充值记录」后才有，和「原始数据」的选项分开，每次打开页面都要重新勾选。网页共有 115 个档位，目前能认出的是 18 元礼包（39 个）和节日充值（5 个）。限时累充和潮流密码，游戏只发送正在进行的那一期，已经结束的认不出来；6 元连衣裙没有记录。这些都留空，需要自己在网页上补。以前这一项全部是空的。
- 「喵喵」备份补上免费套装和免费散件两份列表，由 tulis123 提供。以前只写了合并后的图鉴。
- 在「导出数据」页点「保存」，JSON 内容会存成 `.json` 文件。以前有些系统会在后面加上 `.txt`，变成 `YKAPhone-raw.json.txt`。
- 修复系统字号放大到 1.5 倍时，「原始数据」标签显示不全的问题。

## YKAPhone Ver1.9-beta3 - GesegneteWeihnachten - 2026-12-25

- 抓包成功后的「查看导入码」和抓包分析的「生成导出」，现在打开新的「导出数据」页，由 tulis123 提供。页面可以在「荔枝」「原始数据」和「喵喵」之间切换。「荔枝」就是原来的导入码，JSON 和 C2 的内容都没有变。
- 新增「原始数据」：把抓到的服装、DIY、各卡池抽数、拍照和场景锁整理成一份 JSON，方便其他工具使用。里面不包含账号 ID、渠道和服务器。
- 新增「喵喵」：生成《以闪限时阁汇总》网页可以导入的备份，包括期数、套装、部件、齐套、扩色、千幻、特姿、背景、图鉴和分解服装。充值记录和非服装分解物还没有抓取，备份里是空的。网页还没有收录的 4.6.2 卡池也暂时不会出现。
- 有数据没有抓全时，「原始数据」和「喵喵」会写明是哪几类，这几类里缺少的部分不代表没有。
- 内容很长时，页面只显示开头一段。保存和分享仍是全文。
- 要粘贴或打开别人的 JSON、C2，请点「导出数据」页底部的「导入其他 JSON 或 C2」。以前是在「导入码」页面直接操作。
- 1.6 及更早版本保存的抓包结果只能导出「荔枝」，需要原始数据或喵喵请重新抓包。
- Android 版本号为 `10903`。

## YKAPhone Ver1.9-beta2 - GesegneteWeihnachten - 2026-12-24

- 「无转储」抓包不再受 512 MiB 的流量限制。以前游戏下载资源的流量也算在里面，下载超过 512 MiB 后抓包会自动停止，还会误报「导入结果保存或校验失败」。
- 「PCAP 文件」和「上传到服务器」仍然最多记录 512 MiB。达到上限还没有读到衣柜数据时，提示会说明原因和处理办法。
- 从 1.3 或 1.4 升级后，可以打开以前保存的抓包结果，提供 JSON 格式。C2 格式需要重新抓包。以前升级后「导入码」页面是空的。
- Android 版本号为 `10902`。

## YKAPhone Ver1.9-beta1 - GesegneteWeihnachten - 2026-12-24

- 移除「我的资产」：侧栏入口、导出页的「查看本次资产」、展示目录更新和公开分享链接都不再提供。公开资产站同时停止服务，以前创建的分享链接全部失效。升级后首次启动会删除本机留下的分享管理密钥和展示目录。抓包、导入码导出和已保存的抓包结果不受影响。
- 修复新马服（SEA）抓包时间较长后重新登录，仍然得不到导出结果的问题。以前要停止并重新开始抓包才能恢复。现在实时抓包按所选的目标应用判断是否为新马服，不再依赖只在抓包开头写入一次的应用标记。
- 「抓包分析」可以打开超过 64 MiB 的抓包文件。以前超过这个大小会直接拒绝，应用自己保存的长时间抓包也打不开。现在只读取其中游戏服务端口的数据，64 MiB 上限按这部分计算，分析结果会注明。
- 「抓包分析」可以打开末尾没有写完整的抓包文件，例如存储空间写满或应用被系统结束时留下的文件。以前这样的文件整个打不开。现在跳过末尾没写完的部分，分析前面完整的数据，并注明跳过了多少字节。中间损坏的文件仍然不会分析。
- 上传诊断包时，运行日志只包含本次抓包开始之后的内容。以前会带上应用启动以来的全部日志，之前没有授权上传的抓包留下的日志也在里面。诊断记录里的日志同样按会话分开。
- 诊断包没能生成时会发出通知。抓包超过上传上限时，暂存的数据会从手机删除。遇到存储空间不足等情况时，数据会保留，下次打开应用再自动试一次。以前这两种情况只写进诊断记录，数据留在手机里，也没有办法重传。
- 连续完成几次上传后，回执会逐张显示。以前只能看到最后一张。
- 自动抓包的结果暂时读不出来时，成功提示会保留到下次打开应用。以前会当成抓取失败清掉。
- 自动写入导入码后，如果马上复制了别的内容，后续的补写会停止。Android 10 起，应用在后台看不到剪贴板的变化，这时仍会在 1 秒内完成补写。
- 系统字号调大后，侧栏顶部的应用名、版本号和字典信息不再重叠。
- 在线配置可以携带限时阁数据，由 tulis123 提供。应用目前只校验这份数据，还没有显示它的页面。1.8 及更早的版本会拒收带这份数据的配置，继续使用上一次的有效配置。
- 服务端的诊断查看器启动时，会清理上次分析中断留下的抓包副本。Android 版本号为 `10901`。

## YKAPhone Ver1.8-beta3 - Menschwerdung - 2026-12-13

- 修复新马服（SEA）部分卡池未返回抽数时，自动抓包和离线导入都无法导出衣柜的问题。
- 兼容模式保留已获取的抽数。缺少抽数的卡池在报告中标为未知，导入码用 0 占位并提示，避免沿用旧快照的数值。
- 仅在包名和连接归属均确认为 SEA 时启用这项适配。国服和来源不明的抓包沿用原有校验。Android 版本号为 `10803`。

## YKAPhone Ver1.8-beta2 - Menschwerdung - 2026-12-12

- 侧栏新增「设置」，集中管理应用语言、捕获音效、兼容模式和诊断上传线路。首页音效开关与设置页同步。
- 应用语言可选「跟随系统」、简体中文、English 等。手动选择后立即生效，重启应用后保留，切换抓包目标也不会改变语言偏好。
- 修复部分旧版 Android 在中文（新加坡）环境下回退到英文的问题，抓包和诊断上传通知也会使用所选语言。Android 版本号为 `10802`。

## YKAPhone Ver1.8-beta1 - Menschwerdung - 2026-12-12

- 在错误日志中点「分享」可预览并分享最近一次的诊断摘要，只包含阶段、相对耗时、计数和结果。仍可单独选择分享完整日志。
- 上传通知显示正在发送的分片、服务器确认进度和当地重试时间。连续五次临时失败后，可在诊断记录里确认并再试一次。
- 配套接收端按 UTC 零点计算每日限额重置时间，固定每次上传的分片大小。会话超时后重新校验已收到的部分，符合条件时从断点继续。
- 自动抓包记录最终采用的候选、输入进度和超时重试次数，保留兼容模式及丢包和身份冲突保护。
- 手动导入的文件在页面恢复时失效，会提示重新选择并停用旧结果操作。在线字典可单独检查是否有更新，继续校验配置和字典配对。Android 版本号为 `10801`。

## YKAPhone Ver1.7.0-rc1 - Gratwanderung - 2026-12-04

- 合入 tulis123 的六标签资产页，恢复卡池筛选、礼包、场景、拍照和文本导出。页面默认浅色，并记住主题选择。
- 公开分享链接可以直接打开六标签页面，按分享时的目录版本读取快照。已撤销的分享会显示提示。
- 卡池未观测到抽数时显示「未知」。快照中明确记录的 0 抽和正数抽数仍按各自的收集状态展示。Android 版本号为 `10707`。

## YKAPhone Ver1.7.0-beta6 - Gratwanderung - 2026-12-03

- 诊断上传通知显示服务器已确认的进度。分片收齐后显示正在校验，收到匹配回执后才显示案例编号。分片写入长时间没有进展时会断开当前请求，保留待传包并提示可重试的时间。
- 新版服务端会返回已保存的字节数和下一个分片序号。手机重试时校验本地归档，从服务端确认的位置继续发送。
- 上传前默认显示官方服务名称，点开详情可核对实际地址。手动指定的接收地址直接显示。轻量诊断的查看、复制和分享会以服务名称代替已识别的官方域名。
- 正式接收域名改由私有构建配置提供，公开部署示例使用保留域名。Android 版本号为 `10706`。

## YKAPhone Ver1.7.0-beta5 - Gratwanderung - 2026-12-03

- 修复游戏 1074 的一类抓取失败。拍照响应使用整数列表且带有完整部件记录时，实时抓取和离线解析现在都能继续导出衣柜 JSON 和 C2 导入码。新安装默认开启兼容模式，升级时保留手动选择。
- 实时分析收到带数据的客户端包后会及时复查衣柜候选，单纯的 TCP 确认包继续合并处理。诊断记录增加最近一次分析结果，便于区分等待数据与解析失败。
- 「上传到服务器」迁至新的官方诊断服务，使用独立私有证书。每次上传前会显示实际接收地址。旧主备线路均已退役。
- 修复收齐所有分片后，服务器写入案例目录时因权限设置返回 502 的问题。中断的上传可复用服务器已收到的分片，成功后取回案例编号。
- 升级后可在「YKA 错误日志」逐份确认，将已保存的旧线路 v4 待传包提交到新服务器。应用核验原包、更新授权记录，收到匹配的服务器回执后显示案例编号。Android 版本号为 `10705`。

## YKAPhone Ver1.7.0-beta3 - Gratwanderung - 2026-12-03

- 新增「我的资产」与「查看本次资产」。衣柜、卡池、场景、套装、礼包部件和拍照观测可离线查看、筛选、复制或保存为文本。展示目录支持在资产页单独更新。
- 通过 `yslzm.nyarot.com` 创建、更新和撤销公开快照。公开备注由用户填写，C2 导入码默认关闭。升级后可继续管理旧 IP 创建的分享。公开页面按快照的目录版本展示。
- 公开资产服务和诊断面板各自运行。资产库支持定时备份及带撤销记录的恢复。侧栏增加爱发电赞助入口。Android 版本号为 `10703`。

## YKAPhone Ver1.7.0-beta2 - Gratwanderung - 2026-12-03

- Android 版本号升至 `10702`。App 和小程序 SDK 支持导入 C2 格式 1 和格式 2。App 随附的配置 v13、签名字典 v10 继续按目录 7 导出格式 1，历史结果保留保存时的 C2 原码。Python 工具可指定导出格式。
- 目标应用搜索支持混合大小写，单选重排后保留唯一选中项。停止抓包时，本次会话的文件头和尾块由同一写入流程保存，空抓包也可读回文件头。
- 抓包分析根据已验证的帧选择连接，区分端口复用、乱序尾段和合法空快照。发现账号冲突时终止导出，并对候选解码数据、协议字段和 PCAPNG 接口数量设置上限。
- 大份导出和诊断分享使用受限的文件 URI。上传进度与最终回执分别显示，遇到限流按服务端给出的时间重试，Android 15 的后台上传超时后保留待传文件。
- 采集端核对归档压缩方式和实际解压字节数，并能识别已发布的重复上传。Web 面板以独立用户只读访问案例。小程序的远程字典更新校验签名、版本和历史目录，缓存写入中断后可恢复上一份完整字典。

## YKAPhone Ver1.7.0-beta1 - Gratwanderung - 2026-12-03

- 版本身份升级为 `versionCode 10701`、`versionName "Ver1.7.0-beta1-Gratwanderung"`。内置 Gitee 已签名的配置 v13 和字典 v10。新导出使用 C2 目录 7，含 223 个普通池和 144 个背景。字典保留目录 1 至 7，可离线解码历史 C2。
- 自动抓包：实时数据块损坏时，只要本次会话已经收到过游戏数据或已有候选结果，就终止本轮并提示重新抓包。此前只看损坏位置之前有没有游戏包，损坏位置之后的游戏包会被当作无关流量丢掉，丢包前的旧衣柜照常报告成功。还没收到任何游戏数据时的损坏仍然忽略。
- 自动抓包：分段文件创建、追加、封存、读取失败时终止本轮并说明原因，旧候选不再在数据缺失的情况下发布。
- 自动抓包：分析直接读取当前分段已写入的部分，分段写满 8 MiB 才滚动到下一段。此前每一轮分析都会封存当前分段，并把最多 4 MiB 的衔接数据重新写进新分段。改动后登录后第一条连接可分析的范围从约 4 MiB 扩大到整个 8 MiB 分段。
- 自动抓包：分段的 SHA-256 随数据增长累加，每轮只计算新增字节；此前每轮都对整个窗口重新计算。只有客户端上行数据或纯确认包到达时不立刻开始分析，等服务器数据、连接变化或结束计时到来时一并处理，最长等待 2 秒。
- 自动抓包：连接到游戏服务器 60 秒后仍没有衣柜数据时，提示在游戏内打开衣柜；所有游戏连接的开头都已滑出可分析范围时，提示停止后重新开始抓包，并写入诊断（`traffic.wardrobe_hint_shown`、`traffic.decodable_range_exceeded`）。此前这两种情况没有任何提示。
- 结果保存：报告、警告、元数据、原始 JSON 和 C2 先写进同一个私有临时文件，同步并回读校验后在同目录原子更名。准备失败、取消或更名失败时，上一次的完整结果保持可用。此前是五个文件分别写入。
- 结果保存：成功提示与结果内容绑定，首页只在提示对应的正是当前这份结果时才弹出成功窗口；不匹配时清除提示并说明。此前提示只是一个标志，结果文件与标志不一致时会对着另一份衣柜显示成功。
- 结果保存：准备导出期间停止抓包时明确提示“本次结果没有保存”，此前结果被直接丢弃且没有任何提示。结果已保存但成功提示登记失败时仍按成功处理，结果可从首页的最近结果打开；此前这种情况会报告为保存失败。
- 在线更新：配置和字典的签名与版本下限都先验完再落盘；同版本重试必须与已保留的签名内容一致，再补写配对清单。只升配置、只升字典、两者都升时，在任一落盘步骤被打断后重启都能恢复。
- 导入：无论目录是否可用，都先校验衣柜行结构，只有通过校验的 JSON 才能走“仅原始格式”的降级路径；输入出错时，上一份有效输出的按钮不再可用。
- 解析：探测压缩边界改用游标，候选位置上限 256 个，选中边界后才创建输出帧；单条流超过 262,144 个完整帧时明确拒绝，不再无上限地占用内存。
- 历史结果：历史目录取不到时仍校验原始 JSON 摘要、行结构和账号绑定，无法再核验的 C2 不显示。抓包目标按所选包名和已安装版本固定，远程配对缓存会重新检查有效期。
- 导出页：旋转屏幕时保留手动选择的文件、草稿和格式；已提交的手动输入存到应用私有缓存，系统状态里只保存短引用。
- 诊断：清空历史后，旧会话的回调只能更新仍在历史里的条目；序列化、分享文件生成、导出准备和回读移到后台线程；诊断分享副本最多保留五份。

## YKAPhone Ver1.6-beta2 - Erlosung - 2026-10-19

- 版本身份升级为 `versionCode 10602`、`versionName "Ver1.6-beta2-Erlosung"`。
- 内置数据更新到小程序「抠池记录」rev27 与游戏 89224 / 351856：新增卡池 lx31「云蝶」、pp31「恋心」、cl32「夜色序曲」；cl31 在小程序里改名为「暗鸦巡令」后与游戏套装精确对应，加入 C2；背景 bg123–bg126、bg130 补上场景映射；wxz31 部件数随小程序改为 10。C2 目录 3（218 个普通池、132 个背景），配置 v9，字典 v6；Ver1.5-beta1 及以上版本可在线收到同一份数据。
- 配置与字典验签结果按原始字节的 SHA-256 缓存，命中时只重查有效期；解析好的 compact catalog 随配置一起复用。桌面 JVM 上配对快照从约 500 ms 降到约 10 ms，一次真实更新的激活从约 1.9 s 降到约 0.25 s，稳定期的 304 检查从约 1.3 s 降到约 40 ms。
- 内置配置与字典资产每个进程只读取一次。
- 修复点“开始”时界面卡住、数秒后才开始抓包：抓包服务直接复用本进程已验签的配置/字典配对，不再在主线程上重新验签并等待后台更新检查持有的文件锁；刚打开 App 尚未验签完成时，改在后台线程验签，界面保持“正在启动”而不冻结；下载的新配置在加锁前完成验签，锁只用于写文件；诊断历史在打开 App 时于后台预读。诊断会话新增 `startup.config_snapshot_ms`。
- 修复在线更新卡死：服务器配置与当前生效的配对相同时，只要没有已提交的配对清单就补写一份，之后的 304 和单独的字典更新都能正常生效；304 无法在本地解析时清除 ETag，下次检查改为完整下载。
- 修复被拒的更新候选抬高回滚下限：写入任何文件前先同时检查配置和字典的下限，旧字典被拒时不再把 App 打回内置数据。
- 配置文件改用 AtomicFile 读取，Android 5–10 上写入中断后能从备份恢复，不再读到截断文件。
- ETag 不再要求本地存在远端配置文件，服务器内容与内置相同时也能使用条件请求。
- 自动抓包的内置兜底候选改用已验签配置的目录，不再每次分析都对约 0.9 MB 的目录文本计算哈希。

## YKAPhone Ver1.6-beta1 - Erlosung - 2026-10-19

- 版本身份升级为 `versionCode 10601`、`versionName "Ver1.6-beta1-Erlosung"`。
- 自动抓包：已验证的候选在后续窗口暂时无法验证时，安静一个稳定期后直接导出该候选，不再反复重放同一窗口导致永不结束；最终分析连续超时时，已稳定的候选照常导出；capacity 结果不再清零超时计数；启动时清理被杀进程残留的 spool 文件。
- 抓包期间抽卡（737 op=2/4）或照片操作（740 op≠1）不再判为 `opcode_mapping_unvalidated`；快照之后的抽卡记为 `draws_after_snapshot`，按“抽数证据不完整”处理（兼容模式可放宽）。
- 配置了 opcode 但 protobuf 不完整的服务端帧不再被静默丢弃，衣柜批次正确判为不完整，不会把残缺快照当完整导出。
- 内置兜底 profile 不再写死 catalog id，远端升级到新 catalog 后兜底候选仍可用；解码缓存键加入 wrapper 与业务 opcode。
- C2 投影失败时保留原始 JSON 导出，不再让整次自动抓包失败。
- 侧栏字典状态改在后台线程计算；抓包开始时先取配置快照再触发在线更新检查，主线程不再等待更新线程的文件锁。
- 诊断记录改为后台合并写盘，不再每 2 秒在 VPN 包线程上重写整个文件；诊断页分享改为文件、显示截断、“清空”真正生效；成功弹窗的“复制导入码”在剪贴板被覆盖后可再次复制。

## YKAPhone Ver1.4-beta2 - Tiefseezorn - 2026-08-27

- 版本身份升级为 `versionCode 10402`、`versionName "Ver1.4-beta2-Tiefseezorn"`。
- 继续仅保留 `standard` flavor，发布边界为 Standard-only。
- 自动分析候选首次五秒超时时，仅在同一会话已经到达新流量时重试一次；同一快照不重跑，第二次超时仍终止，并记录耗时、快照字节数和世代。
- 首包超时诊断增加 native dump 回调数、非空回调数、回调字节数和首次目标端口命中标记，可区分 native 回调前失败与后续协议失败。
- C2 公开线格式冻结为 `format_version = 1`、catalog `1`、dictionary v4；未签名配置与字典材料单独交付，现有签名配置不会被伪造替换。
- Standard Debug/Release 各 748 项单元测试、C1 20 项测试、collector 47 项测试和 Release lint 全部通过；MuMu 中完成游戏 `2.4.8 (345057)` 实际登录抓包，8.5 秒自动停止，成功弹窗与前台剪贴板回读校验通过。

## YKAPhone Ver1.3-rc4 - Geschlossenheit - 2026-08-04

- 设置中新增默认开启的“兼容模式”：在已经捕获到真实衣柜证据、但部分衣柜或卡池证据缺失/冲突时，优先取最后一个成功解码的有效值，缺失值在导出层填 `0`。
- 兼容导出会在报告和导出警告中标记降级结果，不会改写内部原始证据；账号身份冲突、目录不兼容、opcode 歧义和协议不可读仍然拒绝导出。
- 自动抓包与离线 PCAPNG 分析共用同一兼容规则；版本代码升级为 `10305`，版本名为 `Ver1.3-rc4-Geschlossenheit`，仍仅发布 Standard APK。
- 运行时冒烟发现设置页依赖的“连接断开时重启”项被误删，已恢复该项并增加设置键完整性回归，避免打开设置时闪退。

## YKAPhone Ver1.3-rc3 - Geschlossenheit - 2026-08-04

- 修复高密度衣柜 protobuf 的内存放大：`uint64` varint 改为原生 `long` 累加，并为配置解析与内容回退共享有界 protobuf 结果缓存；保留完整无符号 64 位语义和畸形第 10 字节拒绝规则。
- 手动导入不再把完整分析报告写入 saved state 或在主线程恢复多 MiB JSON；PCAP 采用已知长度单次分配的有界读取，报告保存/分享改为流式写出，内存错误会转为明确失败而不是瞬间闪退。
- 配置候选与内置候选共享 PCAP/TCP 重组、MPPC 解码和 protobuf 事实；解析取消链增加检查点，竞速槽位耗尽与真正超时分开处理，避免一次卡死后后续轮次永久立即超时。
- 登录身份帧改为可选证据：断线重连只要同一 TCP 流内的衣柜、抽卡与背景快照完整即可导出，未捕获身份时以“未绑定账号”提示而不再强制彻底重启游戏；已关闭四元组的无 SYN 后续载荷会独立为新连接，完整 MPPC 块之后的实时尾部截断可在业务门禁全部通过时安全导出。
- 未知端口的有界内容探测改为优先最新活跃流；多条重连流同时包含衣柜时，先选择传输健康且语义完整的单流，最后载荷时间仅作同质候选的次级判据，不会跨连接拼接身份与衣柜。
- 诊断报告的协议帧证据限制为 4096 条并记录原始总数与截断数；保留完整业务结果和规范导入 JSON，不再让长会话的审计帧列表无界增长。
- 20 份隔离 JVM 离线回放（14 份历史超时、5 份历史成功和 1 份用户瞬崩 PCAP）分别在 128 MiB、256 MiB 堆下全部完成，5/5 历史成功样本均在五秒竞速阶段得到结果；版本代码升级为 `10304`，版本名为 `Ver1.3-rc3-Geschlossenheit`，仍仅发布 Standard APK。

## YKAPhone Ver1.3-rc2 - Geschlossenheit - 2026-08-04

- 自动导入码交接改为前后台双层有界流程：抓包服务持久化原始 JSON 后立即写入剪贴板，并在 150/350/750 ms 补强写入，停 VPN 前保留 900 ms 窗口；回到 APP 后先逐字回读现有内容，未匹配时再按 150/350/750/1500 ms 退避重试，最多 5 次且总窗口小于 5 秒；失败仍保留已校验结果和手动复制入口。
- 上传完成后持久显示服务端分配的 `YKA-<24 位大写十六进制>` 名称、接收状态、ZIP 大小、本地完成时间、当日剩余额度和归档 SHA-256；通知被关闭、后台完成或进程重启后仍可在应用内查看。
- “复制 YKA 名称”与“复制导入码”统一使用写入后延迟回读和有界重试；回执对话框被系统复制浮层短暂抢焦点时会在焦点恢复后继续校验，只有逐字一致才提示成功；Android 13 及以上交由系统复制浮层确认，原始 JSON 同时标记为敏感剪贴板内容。
- 更新开发期目录对应的历史抓包金样本门禁：同一抓包只允许 `lx29` 与 `pp29` 两行因新增部件映射而变化，其余 327 行必须与旧金样本完全一致。
- 版本代码升级为 `10303`，Android 版本名统一为 `Ver1.3-rc2-Geschlossenheit`，继续仅发布 Standard APK。

## YKAPhone Ver1.3-rc1 - Geschlossenheit - 2026-08-04

- 修复 Android 后台切回应用时导入码自动写入剪贴板的时序问题：成功弹窗取得窗口焦点后才写入并读回校验，失败时保留待复制结果，并继续提供“复制导入码”按钮。
- 补齐最新六星“修罗”14 个部件和五星“占心契”10 个部件的不可变 ID、顺序、坐标与勾选映射；内置紧凑目录、字典和签名配置同步升级。
- 增加大于 1 MiB 的 PCAPNG 打包与分片上传回归覆盖；服务端现存诊断包逐项核对后确认 ZIP 条目、清单长度和 SHA-256 一致，界面显示 `1.0 MiB` 属于近似换算，不是固定截断上限。
- 将目标应用选择、共享 UID 风险披露及高版本 iQOO/红米兼容加固纳入本次候选发布身份。
- 在线诊断上传统一为 128 MiB 总上限，PCAPNG 使用 112 MiB，配置、日志、清单等其余证据共享 16 MiB；服务端不再把清单的 1 MiB 限制误用于有效配置文件。
- 自动完成改为跟踪已校验导入结果的语义稳定性；候选稳定后冻结分析水位并重跑冻结前尾流量，持续游戏流量不再导致永不提交，也不会绕过已经到达的数据。瞬时不可解析尾帧不再清空候选，协议解仍高于内容回退；竞速超时会取消受管解析线程并终止本轮，避免线程池活锁。
- 配置解析与内置内容回退分别使用真实退出占用槽和有界候选线程池；任一慢任务忽略取消时不再重复排队，另一条线路仍可继续，协议字段复制、衣柜/抽卡业务构建及报告证据循环也会周期响应取消。
- 修复启动失败、首包超时或 native loop 已退出时空 PCAP 无法生成诊断包的问题；会话现在预先冻结合法 PCAPNG 头，并以明确的 header-only 状态上报，绝不伪称已捕获游戏流量。
- 移除 `withoutUshark` 产品变体，源码、测试与发行仅保留带 uShark 的 `standard` 版本。
- 版本代码升级为 `10302`，Android 版本名统一为 `Ver1.3-rc1-Geschlossenheit`，保留原包名与发布签名以支持覆盖安装。
- 在线诊断授权页与内置线路选择不再显示主、备用服务器地址；客户端待传会话及服务端已收分片/完成包取消 24/72 小时自动到期，用户端不提供服务器数据删除入口，容量与合规处置仅由维护人员执行；旧授权待传包不会重复请求新服务端，服务端启动时会保留发布中断产物并恢复可重试状态。

## YKAPhone Ver1.2-Einmütigkeit - 2026-08-02

- 新增单应用自定义目标选择；旧自动过滤若误指美团等无关应用，会先清理再重新识别，不会静默升级成自定义授权。
- 旧版遗留的自定义目标必须在本版目标选择器中重新确认；共享 Android UID 的包现在会全部显示，明确手选后给出流量可能混合的警告并继续，不再硬性拒绝启动。
- 版本号、签名差异降为兼容性提示，自动模式可识别官方包以及可见的《以闪亮之名》渠道标识/标签；协议不匹配时仍失败关闭。
- 应用列表图标改为弱引用临时缓存，并补齐回收行、越界位置和异常 PackageManager 数据防护，减少高版本 iQOO/红米设备的内存和闪退风险。
- 修复 Android 13+ 通知权限被拒或厂商通知服务异常时的崩溃路径；抓包与上传前台服务失败均保留诊断并安全停止。
- 诊断初始化与不脱敏上传清单的系统信息查询增加异常隔离并写入明确占位值；任意厂商前台上传服务启动异常只保留待重试会话，不再回抛到界面或抓包流程。
- 客户端未完成上传的原始会话增加 24 小时上限，并在下次启动时清理；公开验证摘要移除服务器单次码并明确最终 APK 仅完成无抓包哈希绑定烟测。
- 修复大体积待上传会话可能被 256 MiB 软配额误删、批量重试异步交接窗口竞态，以及 API 21/厂商系统信息查询异常导致的上传准备闪退。
- 修复启动阶段直接修改 SharedPreferences 返回集合、包管理器查询异常和状态页 View 生命周期竞态导致的 OEM 崩溃风险。
- 替换 API 31 才提供的 BigInteger 精确转换调用，并补齐 API 23 系统字段保护，保持 minSdk 21 的解析兼容。
- PCAP 模式收敛为无转储、Downloads 本地 PCAPNG 和服务器上传；错误日志页可导出捕获阶段、设备/游戏/配置身份、异常与分析证据。
- 服务器上传改为独立明示同意的完整不脱敏诊断包；使用固定私有 CA 的 HTTPS、主备线路等价幂等重放、分片/响应上限、单设备日配额和原子完成回执，不再回退至明文原始 TCP。
- 服务器上传按所选 Android UID 完整披露抓取范围；共享 UID 时会声明可能包含同 UID 其他包流量，解析失败也会保留 PCAP、错误与诊断状态并进入同一安全上传队列。
- 原生库通过 16 KiB ZIP/ELF 对齐审计；诊断状态区分首个总数据包、首个目标应用包和首个完整 YKA 帧。
- 开发期解析改用独立签名单文件 `YKAC1Dictionary.json`，离线解析不再依赖普通配置或仅含哈希的 registry。
- 增加确定性字典生成器、Python 严格加载器、RSA-3072 域分离签名、历史目录精确选择和篡改拒绝测试。
- 修正源码发布忽略规则误伤 `yka/pcap` 包的问题，恢复 9 个抓包解析类和 2 个对应单元测试。
- 抓包运行中的循环 BGM 音量调整为原来的 50%；完成提示音保持原音量。
- 侧边栏和页面标题由“导出码”统一改为“导入码”。
- 版本身份统一为 `Ver1.2-Einmütigkeit`；保留原包名，确保可以覆盖安装。
- 开发期紧凑导入实现已在首个公开版本前由 C2 永久线格式整体替换，不保留未公开格式的兼容分支。
- 抓包开始时冻结配置/字典完整身份，成功结果仅按六项精确身份恢复；无配对清单或更新中断时回退内置配对，不拼接两个独立存储的当前文件。
- 开发期自动抓包持久化契约直接定为 schema 2，不保留 schema 1 迁移分支。

## YKAPhone Ver1.1 - Gottesgnade - 2026-07-23

- 移除 beta/rc 后缀，版本代码升级为 `10100`，作为稳定正式版。
- PC 与 Android 使用同一份签名内置配置，并从 Gitee 后台非阻塞更新。
- 修复生产 `YkaConfigBundle` 链路未真正并行的问题；配置解析与内容回退同时启动，完整配置结果保持确定性优先。
- Android 权威过滤抓包完成 20/20 轮确定性模拟；四个构建变体各通过 402 项测试。
- 正式 APK 使用独立 RSA-4096 发布证书签名，v1/v2/v3 验签通过；产物为 `YKAPhone-Ver1.1-Gottesgnade.apk`，SHA-256 `7FC4B24C4A8F53AC6FBF02CBAA2A3F942BDCCF96332B20F2E40033BE33E8DF4C`。

## YKAPhone Ver1.1-beta3 - Gottesgnade - 2026-07-22

- 修复毁灭性的氪背跨域误判：命令 637 仅为头像/相框，命令 740 `tmp_id` 直接对应场景 `lock_id`，不再使用 BCFG `unlock_way` 目标。
- 卡池目录升级为 schema 5；122 个当前氪背映射带直接 `source_lock_ids` 证据，`bg123..bg126` 作为当前版本缺失项保守输出 0。
- 加入 637 数值碰撞、旧 `unlock_way` 碰撞、740 直接命中与不完整快照失败关闭回归测试，并增加游戏衣橱 OCR 认证。
- PC 与 Android 均禁用外部背景所有权映射；损坏或不完整的 740 证据不能再借调用方传入数据绕过失败关闭。
- 修复旧登录连接已关闭但 MPPC 尾部不可解码时阻塞后续完整登录的问题：只分析最后一个已关闭坏流之后的干净后缀，未关闭坏流仍拒绝导出。
- 私有样本复验确认手机与 PC 输出逐字节一致；真实账号、内容指纹与具体库存不在公开源码中披露。
- 最终 APK 为 `YKAPhone-Ver1.1-beta3-Gottesgnade-debug.apk`，SHA-256 `E6A939FE199C0FDF7042466020996253D2B64E300AC195A6B841C938566F688E`。

## PCAPdroid 上游历史

上游版本与发布地址：https://github.com/emanuele-f/PCAPdroid/releases

## [1.9.1] - 2026-02-22
- Fix minor crashes
- Switch to facebook/zstd and build from the source

## [1.9.0] - 2026-02-12
- New HTTP requests view
- Export HTTP data in the HAR format
- Add Portuguese (BR) translation
- Support the zstd compression
- Fix HTTP/2 handling (possible mismatch of requests and replies)
- Fix WebSocket data loading from PCAP file
- Fix buffer overruns and leaks when decrypting PCAP files
- New language selector on Android 12 and below
- Select and export individual connections
- Pretty-print JSON in HTTP data
- Support using domain names in port mapping
- Add toggle to show system apps
- Export data in background threads to avoid UI hangs
- Fix ushark crash on x86_64 when decrypting PCAP files (F-Droid only)

## [1.8.8] - 2025-09-03
- Support 16 KB page size devices
- Make PCAP/CSV file name prefix configurable
- Fix possible invalid Pcapng block length with root
- New API options: full_payload, keylog filename, decryption rules (credits: c4rl2s0n)

## [1.8.7] - 2025-07-24
- Minor fixes
- Update billing library (Play build)

## [1.8.6] - 2025-05-13
- Add TCP exporter dump mode (pcap-over-ip)
- Allow PCAPdroid capture control without prompt via API key

## [1.8.5] - 2025-04-25
- Fix GeoIP db download with Arabic language

## [1.8.4] - 2025-03-23
- Fix possible unaligned memory access on ARMv7 in libndpi.so (is_stun)
- Fix minor crashes on specific devices
- Remove BUILD_TIME for reproducible F-Droid builds
- Change icons and add banners according to the Android TV guidelines
- Update translations

## [1.8.3] - 2025-03-08
- Fix crash when adding a protocol filter
- Fix possible Skus deserialization errors (Play build)
- Fix empty state not visible in edit list views
- Support building ushark from the source (F-Droid)
- Update NDK to r26d

## [1.8.2] - 2025-03-04
- Fix crash on capture start with port mapping rules

## [1.8.1] - 2025-03-04
- Fix crash on capture start if the geolocation db was downloaded

## [1.8.0] - 2025-03-03
- Android 15 support with edge-to-edge UI
- Decrypt TLS traffic in PCAP/Pcapng files (Wireshark integration)
- New firewall rules: block by country and by CIDR
- Add support for PCAPdroid extensions in Pcapng
- Reduce blacklists RAM usage by ~25 MB and increase limit to 1500k rules
- Show detailed error information for failed connections in VPN mode
- New UI filter to show connections bigger than a given bytes threshold
- Add Azerbaijani translation (Jamil Farajov)
- Add Tamil translation (credits: தமிழ்நேரம்)
- Update nDPI to 4.12 and reduce library size by 66%
- Enable r8 minify to reduce apk size
- Update to Java 17 and enable desugaring to support older devices

## [1.7.5] - 2024-11-09
- Fix root capture stall when target apps are set

## [1.7.4] - 2024-10-16
- Fix root capture start in some non-magisk su binaries (credits: jackyzy823)
- The mitm addon now uses mitmproxy 11
- Include the package name in the CSV output (credits: Chris Vanstone)

## [1.7.3] - 2024-09-07
- Allow setting the app language from the system (for Android 13+)
- Mitm addon v1.2: allow public files write, fix enabled addons reset, fix addons reload
- You can now use a compatible mitm addon with the same major version
- Detect always-on VPN enabled after capture start
- Catch possible crash in getUserBadgedIcon in Android 8
- Disable unfinished languages: fr, ja, ko, nb, pl, pt

## [1.7.2] - 2024-04-20
- Fix broken PCAP file loading feature
- Minor enhancements

## [1.7.1] - 2024-03-28
- Add toggle for auto-reconnection on third-party VPN termination
- Fix uninstalled apps not removed from app filter
- Add IPv6 bytes stats (credits: myzhan)

## [1.7.0] - 2024-02-10
- Select multiple target apps
- Copy/export the connections payload
- Android 14 support
- mitmproxy 10.1.6 and Doze fix
- Ability to block QUIC only on decryption
- Fix decryption status for QUIC connections
- Fix inaccurate firewall grace period
- Integrations to run with Tor and DNSCrypt
- Use your own mitmproxy addons (experimental)
- Remove mitm-addon permission
- Show termux main app instead of its sub-apps
- Use ISO 8601 dates in CSV export

## [1.6.9] - 2023-12-04
- Fix root capture start on some devices
- Fix root permission incorrectly requested on read from pcap file
- Fix capture control modal incorrectly shown
- Fix possible crash on null CaptureSettings
- Fix possible SecurityException while opening PCAP file

## [1.6.8] - 2023-09-01
- Fix root capture/pcap loading in playstore build due to AAB packaging
- Fix possible permission denied error on PCAP file open

## [1.6.7] - 2023-08-31
- Fix root capture start failure due to short timeout
- Fix NumberFormatException in PCAP open / CSV export
- Add Ukrainian translation (credits: odkate)
- Do not resolve socks5 server host if disabled

## [1.6.6] - 2023-08-28
- Add ability to open PCAP/PCAPNG files
- Add Arabic translation (credits: Mustafa Hamed Kathem)
- Fix app not blocked by firewall after reinstallation
- Fix DNS from unknown app incorrectly blocked in firewall whitelist mode
- Support IPv6 and host names in socks5 mode

## [1.6.5] - 2023-06-15
- Add ability to inject javascript into web pages (PCAPdroid-mitm)
- TLS decryption is now rule-based, it only applies to specified connections
- App icon on Android 13 can be themed now (credits: incycledream)
- Allow exporting the SSLKEYLOG after anomalous app stop
- IPv6 fixes: fix ICMPv6, fix crash on invalid DNS, capture of ULA traffic

## [1.6.4] - 2023-04-24
- Fix QR code activation crash on Android 32+
- Update translations

## [1.6.3] - 2023-04-23
- Add paid features activation via QR code for non-Play builds
- Fix firewall not working when loading duplicate domain rules
- Fix repeated local TCP connection attempts on some devices when private DNS is enabled
- Minor bug fixes

## [1.6.2] - 2023-03-31
- Update mitm addon to mitmproxy 9.0.1
- Add SOCKS5 authentication via username and password
- Add workaround for mitm addon connection failure
- Update German translation (credits: Mario Herrmann)

## [1.6.1] - 2023-02-10
- Fix Android TV navigation
- Fix minor crashes

## [1.6.0] - 2023-01-16
- Add firewall whitelist mode: block everything, unless whitelisted
- Add pcapng format: removes the need for a separate SSLKEYLOG (paid feature)
- Add port mapping: redirect traffic to given hosts/ports
- Custom rules can now be added from the UI
- DNS servers are now configurable
- Add TLS decryption whitelist
- Simplify PCAP dump to file
- Sort apps by total/sent/received bytes
- Full payload can now be disabled in TLS decryption mode
- Support custom mitmproxy options
- The application and the mitmproxy logs can now be viewed in-app
- Apps stats can now be reset

## [1.5.6] - 2022-09-24
- Extend STUN compatibility
- Fix Whatsapp calls being dropped (no-root)
- Add ability to skip TLS certificate installation
- Fix paid features docs URLs and appearance on first app start
- Fix capture stopped with always-on and start-on-boot

## [1.5.5] - 2022-08-25
- You can now buy unlock tokens to access paid features in non-Play builds
- Fix minor crashes and ANR
- Fix JNI leaks and prevent local references overflow
- Fix deprecations

## [1.5.4] - 2022-08-04
- Unblock newly installed apps via notification action (firewall)
- Fix context menu action possibly applied to wrong item
- Fix ICMPv6 not captured with root and app filter
- Fix package search with uppercase letters
- Fix PCAP file selection dialog sometimes not appearing

## [1.5.3] - 2022-07-13
- Add support for Android 13 Tiramisu
- Add VPN exemptions to exclude specific apps from the VPN
- Ability to set IPv6-only VPN mode
- Add filter to only show cleartext connections
- Ability to block newly installed apps (firewall)
- Ability to temporary unblock an app (firewall)
- Show scam-prevention messages
- Deny sending traffic to remote servers via CaptureCtrl to prevent scams
- Fix possible IllegalStateException in the status view

## [1.5.2] - 2022-06-22
- Add ability to only show the connections allowed by the firewall
- Monitor memory usage and disable full payload on low memory
- Fix possible SecurityException in Android 11
- Fix crash on tap on uninstalled app
- Fix ANR on first root capture start

## [1.5.1] - 2022-06-07
- Resolve correct apps details with work profiles in root mode
- Fix app filter icon not shown on capture start
- Fix crash on screen rotation in connection details
- Fix some occasional crashes

## [1.5.0] - 2022-06-02
- No-root firewall: block apps, domains and IP addresses (paid feature)
- Ability to decrypt TLS traffic, display decrypted data, export the SSLKEYLOGFILE
- Inspect HTTP requests and replies thanks to the built-in decoders (brotli, deflate, gzip)
- Uploads in VPN mode are now faster and less cpu intensive
- Inspect the full connections' payload as hexdump/text
- Add ability to import/export rules
- Fix uid resolution failing with root after some time
- Fix PCAP dump of invalid/unsupported packets in root
- Reduce APK size: geolocation db is now optional
- Intent-based API now reports traffic stats
- Add app on-boarding on first start
- Add ability to disable blocking of private DNS
- Add German translation (credits: Robin)
- Add Indonesian translation (credits: Reza Almanda)
- Add Turkish translation (credits: Oğuz Ersen)
- Minor fixes and improvements

## [1.4.8] - 2022-04-22
- Fix corrupted PCAP file on Android 10+ when overwriting existing file
- Start the capture by tapping "Ready"
- Allow inspecting connections after the capture is stopped
- Support UDP STUN in non-root mode
- Faster uid resolution and other improvements

## [1.4.7] - 2022-02-10
- Fix unsolicited capture start when swiping the app from recent apps
- Fix ForegroundServiceStartNotAllowedException in Android 12
- Fix ANR when stopping the capture
- Fix empty stats when there is no traffic
- Update to nDPI 4.2

## [1.4.6] - 2022-02-06
- Improve capture performance when PCAP dump is enabled
- Always-on VPN is now fully supported
- Add Norwegian translation (credits: Allan Nordhøy)
- Add French translation (credits: J. Lavoie and Maxime Leroy)
- Fix Android 11/12 crash when invoked via the Intent-based API
- Fix SecurityException crash on Android TV with PCAP file dump
- Fix packets truncated with root on devices with sw/hw offloading
- Fix use-after-free in root mode
- Fix memory leak with HTTP server PCAP dump when a client disconnects
- Add native code testing and fuzzing

## [1.4.5] - 2022-01-06
- Reduce the memory usage, in particular during the capture
- Malware detection now blocks malicious connections in non-root mode (paid feature)
- Add ability to filter connections by capture interface in root mode
- Add spanish translation (credits: sguinetti)
- Improve stability: add tests, bounds checks, synchronization
- Fix crashes when no activity is available to handle intents
- Fix crash in root mode when the internet interface goes down
- Workaround for crash due to IndexOutOfBoundsException in RecyclerView
- Fix long press on a connection which is being updated
- Re-enable always-on VPN support
- Improve Android TV support, support devices with no wifi

## [1.4.4] - 2021-11-23
- New malware detection overview: show blacklists and detection status
- Show destination country and ASN in the connection details
- Add ability to start the capture at boot
- Reduce packet processing delay during UI updates
- Fix no Internet when a custom private DNS is set
- Add ability to grant persistent capture control permissions

## [1.4.3] - 2021-10-30
- Implement blacklist-based malware detection with alerts (paid feature)
- Filter connections: only plaintext, state (e.g. only open), not hidden, malicious
- Fix a bug which, in rare cases, caused the connections view to stop being updated
- Fix some closed connections being marked with the Unknown protocol
- Improve netd app resolution with root capture
- Ability to copy host/IP/URL/plaintext on long press
- Added whois IP lookup button
- "Whitelist" is now called "Hidden Connections"

## [1.4.2] - 2021-09-11
- Ability to select the capture interface in root mode
- Ability to start/stop the capture from other apps via Intent
- Improve pcapd error reporting
- The copy action now also dumps the request plaintext

## [1.4.1] - 2021-07-31
- Fix crash in some devices with PCAPdroid trailer
- Add ability to build on Windows

## [1.4.0] - 2021-07-20
- Ability to export app name to Wireshark (PCAPdroid trailer)
- Add apps details page with app metadata and permissions
- Allow searching by source and destination port
- Packet capture optimizations
- Add in-app purchases to remove ads
- Add packet drops for root capture
- Add IPv6 and ICMP support for root capture
- Fix root capture stall in some cases
- Fix PCAP dump in root mode
- Fix truncated full size packets in root mode and handle fragments
- PCAP timestamps in root mode now correspond to the capture timestamps
- Fix ping to known DNS servers being blocked

## [1.3.9] - 2021-06-16
This release brings a set of new features to make it easier to spot unwanted connections!

- Long press a connection to whitelist it, making it easy to filter out background traffic
- Add ability to search connections
- Most netd DNS connections are now resolved into actual apps
- Add Brazilian translation (credits: mezysinc)
- Add Japanese translation (credits: Akihiro Nagai)

## [1.3.8] - 2021-06-03
- Fix monodirectional connections with LINUX_SLL in root mode
- Show plaintext request data (e.g. HTTP headers) in the connection details

## [1.3.7] - 2021-05-19
- Handle DLT_LINUX_SLL to fix some root daemon start issues

## [1.3.6] - 2021-05-01
- Implement root based capture to run with other VPN apps
- Fix bad URL when an HTTP proxy is used

## [1.3.5] - 2021-04-14
- Fix delays and slow downs with big uploads
- Add SOCKS5 client, allowing to use the official mitmproxy
- Implement MSS and TCP window scaling options

## [1.3.4] - 2021-03-30
- Add dark theme
- Android TV: fix file selection and other improvements
- Fix UDP broadcast connections

## [1.3.3] - 2021-03-25
- You can now donate! Check out the user guide for instructions
- Add IPv6 support
- Reduce background battery and RAM consumption
- Add russian translation (credits: rikishi)
- Add italian translation
- Add ability to switch between system language and english
- Improve TCP and DNS connections handling
- Connection details stats now automatically refresh
- Fix DNS resolution failures on main network change

## [1.3.2] - 2021-03-09
- Add ICMP connections support
- Reduce app icons load time and RAM usage
- Fix crash in Bitmap.createBitmap

## [1.3.1] - 2021-03-07
- Fix startup crash before Oreo

## [1.3.0] - 2021-03-05
- Retain the connections log during the whole capture
- Add Android TV support
- New app layout for easier interaction
- Export the connections log to a CSV file
- Filter the connections log by app
- New Apps view to review the total traffic and connections by app
- Clipboard copy and export of the connection details
- Add persistent notification while capture is running
- Apps can now conveniently searched via the searchbar

## [1.2.16] - 2021-02-23
- Fix non-selectable text in connections details
- Fix start button not working on first app run

## [1.2.15] - 2021-02-20
- Improve connections stability
- Report fatal native errors to the user

## [1.2.14] - 2021-02-14
- Fix DNS resolution not working when an IPv6 DNS server is configured

## [1.2.13] - 2021-02-12
- More sockets checks to prevent crashes
- Add stats view with traffic and debug information
- UI improvements: apps loading toast, start button position
- ViewPager2 migration (credits: TacoTheDank <SkytkRSfan3895@gmail.com>)

## [1.2.12] - 2021-01-26
- minSdkVersion is now 21 (Lollipop)
- Improve DNS traffic capture when an app filter is set

## [1.2.11] - 2021-01-25
- Fix empty apps list in Android 11

## [1.2.10] - 2021-01-23
- Ask confirmation when another VPNService is running
- Rework modules dependencies

## [1.2.9] - 2021-01-17
- Fix crash when app is stopped from the system VPN settings

## [1.2.8] - 2021-01-11
- Improve TCP connections stability with big packets
- Add chinese translation (credits: sr093906)
- Update nDPI and gradle dependencies
- Fix some crashes

## [1.2.7] - 2021-01-07
- Fix app ID not resolved on android >= Q
- Resolve system apps UIDs

## [1.2.6] - 2020-11-16
- Add support for TLS decryption via mitmproxy
- Fix occasional crash due to null ConnDescriptor in array
- Connections view consistency fixed when app filter is in use
- Update nDPI to 3.4 stable
- Add links: rate app, telegram channel, user guide

## [1.2.5] - 2020-09-20
- Fix crash on subsequent app runs

## [1.2.4] - 2020-09-18
- Traffic monitoring fix
- JNI fixes and optimizations

## [1.2.3] - 2020-02-19
- Add polish translation (Atrate <Atrate@protonmail.com>)
- Add more compact layout for screens lower than 480dp
- JNI crashes fixes

## [1.2.2] - 2020-01-11
- Fix crash while clicking on the HTTP server URL
- Improve local HTTP server IP detection

## [1.2.1] - 2020-01-06
- New embedded HTTP server to easily download the PCAP from multiple devices
- Choose how to dump packets: HTTP server, UDP exporter, none.
- App renamed to PCAPdroid, changed version scheme, added changelog

# Older Releases

Releases available at https://github.com/emanuele-f/RemoteCapture/releases

## [1.2] - 2020-01-01
- New tab to display the active connections, with server name and traffic volume
- Show server name, DNS query, L7 protocol information from nDPI
- Click on a connection to show its details
- Use the system DNS server (fallback to 8.8.8.8 only if not available)

## [1.1] - 2019-11-03
- Fix app state loading after resume
- Add option to enable/disable unknown app traffic capture
- Add UDP receiver python script to easily pause and resume capture

## [1.0] - 2019-10-26
- Capture apps traffic without root
- Send captured traffic via UDP
- Show captured traffic realtime statistics
- Apply a filter to only capture traffic for the selected app
