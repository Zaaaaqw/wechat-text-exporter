# 微信文字聊天导出器（开发版）

面向 Windows 桌面微信 **4.1.13.63 / 4.1.13.65**、**当前登录的一个账号**。目标是从本机数据库导出全部可解析的单聊与群聊**文字消息**，保留会话、发送者和时间，生成离线 CSV、JSON、HTML。程序不上传聊天内容，不包含联网运行代码；不会修改微信原始数据库。

> **当前状态：4.1.13.65 已完成本机真实数据库验收。** 31 个数据库首页认证、93 文件密封快照、12 个文字消息分片、309,595 条文字记录以及 CSV/JSON/离线 HTML 三格式一致性均已通过。4.1.13.63 的独立生产验收尚未完成，因此当前发行版生产入口仅启用 4.1.13.65。

## 范围与输出

### 4.1.15.6 / 4.1.15.9 独立适配进度

源码已新增精确版本 `4.1.15.6` 与 `4.1.15.9` 的独立候选访问/加密/schema
profile，以及互不混用的 `w156:` / `w159:` 消息编号命名空间。新版生产检查仍保持
`PROFILE_UNVALIDATED`：候选单测或旧版 PASS 报告不代表真实新版验收通过。
当前安装包、默认 GUI 与 .65 既有证据保持不变。
新版状态见 `docs/validation/4.1.15.6-acceptance.md` 与
`docs/validation/4.1.15.9-acceptance.md`。
执行真实验收前须明确确认当前账号数据目录；脚本不会按目录排序猜测账号。

- 仅处理当前选中的一个微信账号；不扫描其他账号。支持当前账号下的所有可识别联系人、单聊与群聊，不抓取服务器历史消息。
- 仅导出文字；图片、语音、视频、文件等不进入正文。
- 每条消息的八个字段：`conversation_id`、`conversation_name`、`conversation_type`、`sender_id`、`sender_name`、`sent_at`、`content`、`message_id`。`sent_at` 含时区。
- 导出工作目录默认在 `D:\WeChatTextExporter` 下。当前生产 profile 为 4.1.13.65。

## 从源码运行与自检

在 PowerShell 中进入项目目录。源码要求 Python 3.9 或更高版本；当前发行构建已审查的解释器为 **CPython 3.9.0**，其他版本须重新审查随包原生库和许可文本：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-build.txt
.\.venv\Scripts\python.exe -m pytest -q --cov=wtx --cov-fail-under=85
.\.venv\Scripts\python.exe scripts\check_no_network.py src\wtx
$env:PYTHONPATH='src'; .\.venv\Scripts\python.exe -m wtx.main --demo-fixture
```

合成向导自检不读取任何真实聊天。默认无参数启动 4.1.13.65 生产 GUI。

## 构建、D 盘安装与回滚

`scripts\build.ps1` 创建 `.venv-build`、安装固定版本依赖、运行完整测试和离线检查、使用 PyInstaller 生成窗口版，并在 `dist\WeChatTextExporter` 生成 `SHA256SUMS.txt`。先只构建、不触碰 D 盘：

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -SkipInstall
```

默认运行会在验证目标驱动器确为 **D:** 后，将发行目录复制到 D 盘同卷暂存目录、核对逐项 SHA-256，并通过目录重命名安装到 `D:\WeChatTextExporter`。若该目录已有旧版本，先重命名为 `D:\WeChatTextExporter.backup-<编号>`；成功后也保留备份，不自动删除。安装失败时恢复旧版；失败的新目录以 `.failed-<编号>` 保留供排查。

如需手动回滚，先关闭导出器，在 D 盘把当前 `D:\WeChatTextExporter` 重命名为一个新的保留名称，再把对应 `D:\WeChatTextExporter.backup-<编号>` 重命名为 `D:\WeChatTextExporter`。不要覆盖或删除现有数据目录；先检查 `exports`、`snapshots` 中的数据。包文件的 `SHA256SUMS.txt` 可用于安装后逐项核验。

## 使用步骤

1. 启动 `D:\WeChatTextExporter\WeChatTextExporter.exe`，确认本机微信版本为 4.1.13.65。
2. 在向导中确认当前账号和数据目录；若出现多个候选账号，手动选中当前这个账号。
3. 按向导提示准备访问配置，随后**退出微信**，由程序只读复制数据库快照。
4. 等待解析与三格式导出，查看完成报告及清单校验结果。失败时保留诊断码和可恢复快照，不要重复覆盖原始数据库。

`THIRD_PARTY_NOTICES.txt` 列出构建和运行依赖。参考项目仅用于设计比较，未打包其源码。
