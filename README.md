# PBZTrainer UE4SS 兼容补丁

为 **PBZTrainer v1.11.16** 提供可在本地生成的 UE4SS 兼容补丁，处理“入口格式尚未适配”和“启用游戏帧接口失败（2306）”。

**原修改器作者：[Kuuga-913](https://github.com/Kuuga-913)（B站：KuugaOOO）**  
**原项目：[Kuuga-913/pzb-trainer](https://github.com/Kuuga-913/pzb-trainer)**

本项目由墨汁整理和维护，发布兼容补丁生成代码、技术说明、离线测试及只读诊断工具。它是第三方兼容项目，非原作者官方更新。

## 发布范围

仓库和源码工具包不包含原修改器 EXE、PBZBridge.dll、游戏文件、UE4SS.dll 或武器模组。使用者从原作者处自行取得原文件，工具在本机读取并生成一个新 EXE。输入文件与输出文件分开，已有输出也不会被覆盖。

原项目自有源码采用 MIT；第三方内容的范围见上游说明。这里的补丁代码许可证不替代原程序、游戏或第三方组件的许可。详见 [NOTICE.md](NOTICE.md)。

## 已确认范围

| 项目 | 范围 |
|---|---|
| 基础修改器 | 原作者的 v1.11.16 Windows x64 单文件构建 |
| 工具版本 | 0.1.0；生成程序基础版本号保持 1.11.16 |
| 已实测模组 | 真·黑魔伤 1.2.7 变体 A，含包内 UE4SS |
| 实测反馈 | 2026-12-05，一位使用者确认共存成功；未声称所有功能均已逐项回归 |
| v2 备用安装适配 | 严格匹配的 23 字节 PolyHook INPLACE 入口 |

输入文件 SHA256 必须是：

```text
C9E621394D90E41B3BF4885D636D6ADE7A17CDF4585A7BDC8A77562D260DDC87
```

其他版本或不同构建会被拒绝处理。入口解析器另支持 12 字节 INPLACE_SHORT，已实测的备用帧钩子适配场景为上表中的 23 字节形式。

## Windows 使用步骤

1. 从 [Python 官网](https://www.python.org/downloads/windows/) 安装 64 位 Python 3.10 或以上版本，并安装 Python Launcher。
2. 下载本仓库源码 ZIP，完整解压。
3. 从 [原作者 v1.11.16 发布页](https://github.com/Kuuga-913/pzb-trainer/releases/tag/v1.11.16) 取得原修改器。文件可放在任意本地目录。
4. 双击 `install_dependencies.cmd`，它会在本项目目录创建 `.venv` 并联网安装两项固定版本依赖。
5. 双击 `make_compat.cmd`，把原修改器 EXE 拖进窗口，按 Enter。
6. 从 `output` 文件夹取得新 EXE 和校验报告。
7. 备份存档，完全退出游戏及旧修改器。保持模组启用，重开游戏进入可操作场景后，只运行新 EXE。

生成工具只操作本地文件，不启动修改器、不连接游戏。生成出的修改器在运行时会按其原有机制加载模块并安装内存钩子。

## 命令行

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe patch_trainer.py --input "D:\Downloads\PBZTrainer-v1.11.16-win-x64.exe"
```

也可以通过 `--output` 指定一个尚不存在的输出路径。不应使用 Python 的 `-O` 优化选项，程序会拒绝在关闭断言校验的模式下运行。

## 验证

使用相同构建环境生成的兼容 EXE SHA256 为：

```text
3878D12C668E59B57758CA6C9E8CEA66CC302432803A0C2D860CB5674BEFD8D7
```

内置兼容模块 SHA256 为：

```text
AA2DDA7BF33CCDE4665CA150A04493B0FA4E27B3BC984F44D0B8DB3E71DDE765
```

压缩库版本可能影响整个 EXE 的压缩字节；工具会核对内置模块哈希，并回读检查全部 244 项载荷。当前实现中，仅主程序集内嵌的桥接模块区域变化，其余载荷保持原样。

在 Windows x64 上运行隔离的原生测试：

```powershell
.\.venv\Scripts\python.exe run_tests.py --input "D:\Downloads\PBZTrainer-v1.11.16-win-x64.exe"
```

测试从用户提供的原文件创建临时夹具，在独立测试进程中执行解析函数与合成调用链，不初始化目标 DLL，不操作正在运行的游戏。包含 2,378 项入口解析用例和 401 项 v2 安装描述、复制、调用链及 Windows 栈回溯用例；实际游戏线程暂停与安装仍需现场验证。

## 仍然无法使用时

保持游戏和生成的修改器打开，在运行游戏的账号中执行 `tools/Collect-Compatibility.cmd`，并从修改器的“更多 → 连接诊断”复制结果。

采集器只读取模块身份、安装阶段和少量入口字节。报告含本机路径，公开 Issue 前请隐去个人用户名与不想公开的目录。不要上传存档、原程序或完整内存转储。

## 技术资料与署名

- [补丁技术说明](docs/TECHNICAL.md)
- [逐字节差异记录](docs/binary-diff.json)
- [第三方及上游说明](NOTICE.md)
- 原修改器开发：Kuuga-913 / KuugaOOO
- 兼容补丁整理、维护与实测反馈：墨汁

仅讨论《影之刃零》单人离线模式的兼容问题。
本项目由codex辅助制作，欸嘿(〃'▽'〃)
