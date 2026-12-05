# 动态分析与启动注入

动态分析需要 root 和 arm64-v8a 或 x86_64 宿主，不需要 ADB 或 frida-server。App 内置两份 Frida 17.26.2（arm64 / x86_64，xz 压缩），首次使用按宿主 ABI 解压对应的一份到 `/data/adb/dexmcp`。

WSA 这类 x86_64 宿主上，APK 本身可能通过 arm64 转译运行，但注入器必须选 x86_64；目标应用是转译的 arm64 代码时用 `realm=emulated`，原生 x86_64 代码用 `realm=native`。`android_frida_run` 默认 `realm=auto`，按目标应用的原生库 ABI 和宿主 ABI 自动判断，返回值里会带实际使用的 realm。

emulated realm 下 frida 会把内置的 arm64 agent 解压到 `/data/local/tmp`，再由目标进程通过 native bridge `dlopen`，所以这个临时目录不能被重定向到 root-only 的 `/data/adb`，否则会报 `Process is not using emulation`。helper dex 仍然放在 `/data/adb/dexmcp`。

## 手动会话

1. 在 App 打开「允许 MCP 调用 Frida」，确认运行时已就绪。
2. `android_frida_run` 开始会话并返回 `session_id`、初始日志和 `next_offset`。普通应用默认先重启再附加；系统应用和特权应用默认不重启。可以用 `restart` 覆盖。附加时可用 `process` 指定完整进程名，Dex MCP 查出 PID 后再附加。`restart=false` 不会自动拉起未运行的应用。
3. 用 `android_frida_output` 读取日志，下次把 `next_offset` 传给 `offset`。调整脚本用 `android_frida_reload`，结束用 `android_frida_stop`。

脚本可直接使用 `Java.perform` 和 `Java.use`。失败时先看返回的 `error` 和 `output`。`running` 只表示注入器存活；`[dexmcp] ready` 只表示脚本运行时已就绪，不代表用户脚本或 Java hook 安装成功。`frida_helper_failed`、`frida_timeout` 和 `selinux_patch_failed` 分开报告，不建议为一般附加失败切换 SELinux 模式。

## SELinux 策略

上游 frida-inject 每次启动都会读 `/sys/fs/selinux/policy`、加上自己的规则再写 `/sys/fs/selinux/load`，等于热重载一次 SELinux policy。在 KernelSU 上这会扰动 `selinux_hide` 的备份策略和状态页，也不是模块化的做法。

内置的 frida-inject 改成了读 `/data/adb/dexmcp/pol`、写 `/data/adb/dexmcp/ld`，两个都由 App 控制：

- **KSU 模式（默认）**：安装运行时时同时安装 KernelSU 模块 `dexmcp_sepolicy`（`/data/adb/modules/dexmcp_sepolicy`），`pol` 不存在，frida 直接跳过自己的 policy patch；规则由 `ksud sepolicy apply` 立即写入内核策略，重启后由模块的 `sepolicy.rule` 再次应用，`ld` 指向 `/dev/null`，不会重载。
- **兼容模式**：给模块写 `disable`（重启后不再加载），`pol` 和 `ld` 指回真实节点，行为和上游 Frida 一样（会重载 policy）。卸载运行时会删掉模块。

`android_frida_prepare` 会顺带应用规则并返回 `selinux` 字段（`mode` / `applied` / `error`）；也可以用 `selinux_mode=ksu|compat` 切换。应用规则失败时会自动回退到兼容模式并写入运行日志。App 的 Frida 区也有「SELinux 策略」开关。

规则内容就是 Frida 自己会加的那组：`frida_file` / `frida_memfd` 两个类型、`allow domain domain:process execmem`、对 `frida_file` 的读写执行、`domain -> ksu` 的 fd/socket 访问，以及几个 zygote 相关规则。它们只在本次 boot 内有效，重启后由 App 在下次使用 Frida 时重新应用。

关闭「允许 MCP 调用 Frida」会拒绝 `android_frida_*` 工具调用并结束运行中的会话。App 里的运行时安装和卸载仍可用。

## LSPosed 启动注入

Dex MCP 本身就是模块，需要支持 Xposed API 102 的 LSPosed，不用单独安装 `dev.dexmcp.xposed`。

1. 在 LSPosed 启用 Dex MCP。
2. 在 Dex MCP 的「启动注入」页打开总开关，选择应用并确认 LSPosed 的作用域请求。
3. 保存脚本后重开目标应用。启用时冷启动会等待脚本运行时启动。

默认只注入包的主进程。用 `android_frida_agent_scope` 把 scope 设为 `all` 后，该包的每个进程，包括 `:unstable`、`:push` 这类子进程，都会在启动时加载同一个脚本；子进程需要单独 hook 时这样做，例如 GMS 的 `com.google.android.gms.unstable`。设回 `main` 即恢复只注入主进程。App 里对应脚本编辑页的「注入所有进程」开关。每个进程各有一个会话，日志分开读。

脚本也可以通过 `android_frida_agent_set`、`android_frida_agent_scripts`、`android_frida_agent_enable` 和 `android_frida_agent_delete` 管理。`android_frida_agent_set` 可以顺带传 `scope`。`android_frida_autostart` 管理总开关。
