# AstrBot Sudo 审批守卫 (`astrbot_plugin_sudo_guard`)

为 AstrBot 提供受控的 Linux 免密 `sudo` 命令执行插件，具备以下特性：

- **双触发模式**：支持用户发送 `/sudo run <命令>`，也支持 AI 通过 LLM Tool（`request_sudo_command`）提交申请（AI 无法绕过审批）。
- **独立 Sudo 管理员 UMO 权限**：在插件配置 `sudo_admins` 中填写管理员的私聊 UMO（如 `aiocqhttp:FriendMessage:123456`，可私聊机器人发送 `/sudo whoami` 获取），天然隔离不同平台且与 AstrBot 内置管理员完全独立。
- **灵活审批流**：
  - 同平台群聊中自动按 `platform_id + sender_id` 识别 Sudo 管理员，支持当前对话内直接 `/sudo approve <编号>` / `/sudo deny <编号> [原因]`。
  - 群聊无管理员时可发送 `/sudo forward <编号>`，默认直接转发至 `sudo_admins` 中的全部管理员私聊 UMO（也可用 `/sudo bind_forward` 补充额外转发目标）。
  - Sudo 管理员在**任意会话**下均可执行 `/sudo approve <编号>`，执行结果会自动回传至原会话，并可自动唤醒 AI 继续处理。
- **多重安全防护**：
  - 审批单默认 60 秒自动过期，且原子单次有效（防止并发重复执行）。
  - 内置高危命令黑名单（`rm -rf /`、`mkfs`、`dd of=/dev/...`、Fork 炸弹、关机重启等），支持在独立界面**新增自定义规则**、**停用/删除内置规则**，且删除后重启不反弹。
  - 使用 `sudo -n` 非交互执行，配合执行超时强杀进程组与聊天输出截断。
- **WinUI 3 风格独立 Web 界面**：
  - 集成于 AstrBot 插件页面（`Sudo 审批与审计`），WinUI 3 / Fluent 配色（支持浅色/深色主题切换）。
  - 包含**审批中心**、**审计日志**两个子标签页及**黑名单规则管理**弹窗。

## 部署方式

1. 将整个 `astrbot_plugin_sudo_guard` 目录复制到 AstrBot 的 `data/plugins/` 目录下。
2. 在 AstrBot WebUI 的插件管理页面重载插件，打开本插件配置填写 `sudo_admins`（平台用户 ID 列表）。
3. 在 Linux 宿主机上为运行 AstrBot 的系统用户配置免密 `sudoers`（推荐使用 `visudo`，按需收紧可执行的命令白名单）：

```sudoers
# 示例：允许 astrbot 用户免密执行 sudo（生产环境建议仅开放特定命令路径）
astrbot ALL=(ALL) NOPASSWD: ALL
```

4. （可选）让 Sudo 管理员在私聊中发送 `/sudo bind_forward`，即可在群聊中使用 `/sudo forward <编号>` 推送审批通知。

## 许可证

本项目整体基于 [MIT License](./LICENSE) 开源。

其中独立面板样式文件 `views/sudo_console/style.css` 复用了 **ZakoBakUI**（Copyright (c) 2026 ZCT Studio）的 WinUI 3 / Fluent 配色与组件样式，该文件保留原 [MPL-2.0](https://www.mozilla.org/en-US/MPL/2.0/) 许可声明。
