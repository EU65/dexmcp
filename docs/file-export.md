# 大文件导出

1. 设备文件调用 `android_system_export_file`。APK 内文件先调用 `android_analysis_open`，再调用 `android_analysis_export_entry`，传入 `workspace_id`、条目的 `path` 和可选的 `artifact_id`。它只解压指定条目，不启动目标 App。两种导出都可以传入 `download_token_ttl_seconds` 指定下载令牌的有效期，单位为秒，默认 1800。
2. 工具返回 `download_url`、`download_port`、`download_token`、`download_token_expires_at_ms`、`size` 和 `sha256`。原生 Android 客户端、同机终端和远程客户端都可以对 `download_url` 发起 GET，请求头使用 `Authorization: Bearer <download_token>`。下载令牌仅用于这次导出，原有 MCP Bearer Token 也可以下载文件。
3. HTTP 接口直接传二进制，支持单段 Range。下载完成校验大小和 SHA-256，再调用 `android_system_delete_export` 清理手机缓存。

```bash
# 变量取自工具返回值。
curl --fail --continue-at - --output global-metadata.dat.part \
  -H "Authorization: Bearer $DOWNLOAD_TOKEN" \
  "$DOWNLOAD_URL"
printf '%s  %s\n' "$SHA256" global-metadata.dat.part | sha256sum -c - && \
  mv global-metadata.dat.part global-metadata.dat
```

`android_system_read_export` 的 64 KiB Base64 接口保留给旧客户端。新接口不会把文件内容塞进工具响应。

在仓库根目录运行 [PowerShell 脚本](../scripts/Export-AndroidFile.ps1)。它默认读取 Codex 的 dexmcp 连接配置，不打印 Token；也支持 `-McpUrl` 和 `DEXMCP_TOKEN` 环境变量：

```powershell
./scripts/Export-AndroidFile.ps1 -RemotePath /vendor/lib64/hw/vendor.xiaomi.hardware.touchfeature@1.0-impl.so -Destination ./workspace/touchfeature-impl.so
```
