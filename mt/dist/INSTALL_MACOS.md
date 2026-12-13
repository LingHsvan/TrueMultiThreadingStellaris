# Stellaris Multi-Thread Optimizer — macOS Apple Silicon (`arm64`) Quick Install

> **IMPORTANT SCOPE**: This macOS package (`libstellaris_mt.dylib`) **exclusively supports Stellaris v4.6.2 "Corona Borealis" (checksum `9281`, native Apple Silicon `arm64` slice, Mach-O `LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2`)**.
> - **Stellaris v3.14** and **Intel (`x86_64`) Macs** are **NOT** supported on macOS.
> - On any unrecognized game version, `libstellaris_mt.dylib` safely passes through with `0` hooks installed.
> - Zero game files inside `Stellaris.app` are modified or re-signed, and your vanilla checksum (`9281`), Ironman mode, and achievements remain completely intact.

---

## Quick Install (English — No Xcode Required)

1. Extract **`stellaris_mt_v462_macos_arm64.zip`**, open **Terminal**, `cd` into the extracted folder, clear macOS's browser download quarantine flag, and run the installer:
   ```bash
   cd ~/Downloads/stellaris_mt_v462_macos_arm64
   xattr -cr .
   bash ./install_macos.sh
   ```
   *(If Finder unzipped directly into `~/Downloads`, `cd` to wherever `install_macos.sh` and `libstellaris_mt.dylib` were extracted.)*
2. `install_macos.sh` copies `libstellaris_mt.dylib`, `stellaris_mt.ini`, and `run_stellaris_mt_macos.command` into `~/Library/Application Support/Stellaris_MT/` and prints two ways to launch:
   - **Option A — Steam Launch Option (Recommended)**: Copy the printed `DYLD_INSERT_LIBRARIES="..." %command% -threads=<P>` line into **Steam -> Stellaris -> Properties -> General -> Launch Options**, then click **Play** in Steam normally.
   - **Option B — Direct Launcher**: Run `open "$HOME/Library/Application Support/Stellaris_MT/run_stellaris_mt_macos.command"`.
3. **Verify**: Check `stellaris_mt.log` (created in your Stellaris folder or next to the dylib) and confirm `INIT Stellaris v4.6.2 (9281) arm64 verified`.
4. **Uninstall**: Run `bash ./install_macos.sh --uninstall` and clear your Steam Launch Options.

---

## 快速安装教程（简体中文 —— 仅限 Apple Silicon M1/M2/M3/M4 + Stellaris v4.6.2 `9281`）

> **版本范围说明**：macOS 预编译包（`libstellaris_mt.dylib`）**仅针对并支持 Stellaris v4.6.2 "Corona Borealis"（校验和 `9281`，原生 `arm64` 架构，`LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2`）**，不支持 v3.14 及 Intel Mac。不修改或重签名 `Stellaris.app`，原版校验和 `9281`、铁人模式与成就均不受影响。

1. 解压 **`stellaris_mt_v462_macos_arm64.zip`**，打开 **终端（Terminal）** 进入解压目录，清除浏览器下载隔离标记并执行安装脚本（无需安装 Xcode）：
   ```bash
   cd ~/Downloads/stellaris_mt_v462_macos_arm64
   xattr -cr .
   bash ./install_macos.sh
   ```
2. 脚本会自动把文件安装到 `~/Library/Application Support/Stellaris_MT/`，并根据你 Mac 的性能核（P-Core）数量打印一行 **Steam 启动项**：
   - **方式 A（推荐，通过 Steam 启动）**：将终端打印出的 `DYLD_INSERT_LIBRARIES="..." %command% -threads=<P>` 粘贴到 **Steam -> 群星（Stellaris）-> 属性 -> 通用 -> 启动选项**，然后像平时一样在 Steam 点击开始游戏。
   - **方式 B（直接启动）**：直接运行或双击 `~/Library/Application Support/Stellaris_MT/run_stellaris_mt_macos.command`。
3. **验证生效**：启动后打开生成的 `stellaris_mt.log`，看到 `INIT Stellaris v4.6.2 (9281) arm64 verified` 即代表全部加速已生效。
4. **卸载**：运行 `bash ./install_macos.sh --uninstall` 并清空 Steam 启动选项即可无痕还原。
