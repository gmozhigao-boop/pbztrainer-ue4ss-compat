# 上游与第三方说明

原修改器为 [Kuuga-913/pzb-trainer](https://github.com/Kuuga-913/pzb-trainer)，作者 Kuuga-913（B站 KuugaOOO）。本项目不是原作者官方发布，也不主张拥有原修改器、游戏或模组的版权。

本仓库许可证适用于本次编写的补丁生成、诊断和测试代码。为保留来源记录，附有上游自有源码的 [MIT 许可证](LICENSES/upstream-PBZTrainer-MIT.txt) 与 [NOTICE](LICENSES/upstream-NOTICE.md)。这不表示上游 MIT 许可覆盖所有内嵌组件。

上游 `Injector.cs` 将 PBZBridge.dll 标为需要自备的第三方组件。本仓库不提供原 EXE、原或修改后的 DLL、游戏资源、UE4SS 运行库或模组包；使用者自行取得原文件，在本地生成兼容副本。

运行依赖通过 pip 安装，未随本仓库捆绑：

- [Capstone](https://github.com/capstone-engine/capstone)：BSD 许可证，具体文本以上游为准。
- [pefile](https://github.com/erocarrera/pefile)：MIT 许可证，具体文本以上游为准。

补丁识别的跳转形式参考 [PolyHook_2_0](https://github.com/stevemk14ebr/PolyHook_2_0/blob/master/sources/x64Detour.cpp)。本仓库没有捆绑该库。
