# Shack

Shack 是一个 Windows 上的文件夹保险库：把一个普通文件夹交给它，设置口令，
之后文件夹里的文件内容会以加密容器形式保存在磁盘上。解锁后可以像普通文件夹
一样浏览和编辑；锁定后，库内只剩密文。

当前是 **Pre-alpha** 阶段，已经支持完整的可读写虚拟盘：

- 把文件或整个文件夹拖入虚拟盘即可加密导入
- 在虚拟盘中新建、编辑、追加、覆盖、重命名和删除文件
- 新建、重命名和删除文件夹
- 文件内容加密，文件名、目录结构、大小和时间戳保留为明文
- 解锁后可读可写，锁定后恢复为密文存储

> 目前只支持 Windows。磁盘格式预留了跨平台设计，未来可以继续做 Android 等平台。

## 快速开始

前提是已经完成构建（见下面的“构建 Shack”），并且命令行能找到
`shack.exe`。假设程序路径是：

```text
out\build\VS2022_x64\Debug\shack.exe
```

先创建库：

```powershell
& "out\build\VS2022_x64\Debug\shack.exe" init D:\MyVault
```

按提示输入两次口令。然后解锁并挂载：

```powershell
& "out\build\VS2022_x64\Debug\shack.exe" mount D:\MyVault
```

命令返回后会显示类似：

```text
vault unlocked: D:\MyVault
drive Z: ready (read-write); 'shack unmount' to lock
```

现在打开 `Z:`，就可以：

- 从资源管理器拖入文件或文件夹
- 新建文件、文件夹
- 打开文件编辑
- 重命名、删除
- 像普通磁盘一样浏览库内容

使用完后锁定：

```powershell
& "out\build\VS2022_x64\Debug\shack.exe" unmount D:\MyVault
```

锁定后 `Z:` 消失，库目录里只剩可加密容器。

如果你已经把 `shack.exe` 加入 `PATH`，可以直接把上面的
`& "out\...\shack.exe"` 简写成 `shack`。

## 命令说明

### `shack init`

```text
shack init [<vault-dir>] [--password-stdin]
```

创建一个新的空库。省略 `<vault-dir>` 时使用当前目录。

```powershell
cd D:\MyVault
shack init
```

脚本中从标准输入传口令时使用 `--password-stdin`。口令不会出现在命令行参数里。

### `shack mount`

```text
shack mount [<vault-dir>] [--password-stdin] [--drive X] [--foreground]
```

解锁库并挂载可读写虚拟盘。默认会自动从 Z: 向下寻找空闲盘符；也可以用
`--drive X` 指定盘符。

在库目录内执行时可以省略库路径：

```powershell
cd D:\MyVault
shack mount
```

默认的 `mount` 会启动一个后台 serve 进程，然后立即返回；虚拟盘会一直存在，
直到执行 `unmount`。需要让命令保持前台阻塞时使用 `--foreground`：

```powershell
shack mount D:\MyVault --foreground
```

前台模式适合脚本调试，也适合用 WinFsp 调试日志观察请求。后台 serve 的标准
输出和错误会被丢弃到 `NUL`，因此看不到 WinFsp 调试输出。

如果库里存在游离的明文文件，`mount` 会在挂载前询问是否把它们收编为加密容器：

- `y`：逐个加密后继续挂载
- 其它回答：取消挂载，不做修改

### `shack unmount`

```text
shack unmount [<vault-dir>]
```

通知后台 serve 停止并锁定库，虚拟盘随之消失。

### `shack import`

```text
shack import [<vault-dir>] <src>...
```

向**已经挂载解锁**的库导入文件或目录。`import` 不会再次询问口令，它通过
命名管道从正在运行的 serve 取主密钥。

```powershell
shack import D:\MyVault D:\Photos
shack import D:\MyVault .\report.pdf .\notes\
```

传入目录时会递归导入其中的普通文件，并在库中镜像原来的目录结构。同名目标
默认拒绝覆盖，不会静默替换已有文件。

### `shack list`

```text
shack list [<vault-dir>]
```

无需口令即可查看库中的文件名、目录结构和文件大小。

- 未挂载时显示 `(locked)`
- 已挂载时显示 `(unlocked, drive X:)`
- `.shack`、暂存目录和容器内部文件不会显示

### `shack status`

```text
shack status
```

列出当前机器上正在挂载的库：

```text
drive   pid    vault
Z:      12345  D:\MyVault
```

### `shack serve`

```text
shack serve <vault-dir> --key-stdin
```

内部命令，由 `mount` 自动启动，正常使用不需要手动调用。

## 使用虚拟盘

挂载后的盘符就是普通的可读写文件系统视图：

- **导入文件**：把文件拖到盘符或目标文件夹
- **导入文件夹**：把整个文件夹拖进去，目录层级会保留
- **编辑文件**：双击打开并保存，修改会在文件关闭或 Flush 时提交
- **新建文件/文件夹**：直接在资源管理器里创建
- **重命名/移动**：文件或文件夹都可以改名、移动到其它目录
- **删除**：删除文件或空文件夹

每次提交会先生成完整的暂存容器，再用备份替换旧容器。提交失败时会尽量恢复
旧容器；`.shack-tmp` 和 `.shack-bak.shack-tmp` 都是内部暂存名称，不要手动
修改或删除。

## 工作方式与安全边界

文件内容使用 XChaCha20-Poly1305 加密，按 1 MiB 分块；每个文件使用独立的
随机文件密钥，文件密钥再由口令派生的主密钥包裹。口令只通过交互式输入或标准
输入传给程序，不会写入命令行参数。

需要明确的是：

- 文件名、目录结构、明文大小和时间戳是明文
- 锁定时库内只有加密容器
- 解锁期间，`D:\MyVault\.shack\edit` 会临时存放正在编辑的明文工作副本
- serve 正常退出会清理工作副本；进程崩溃后，下次挂载会尝试清理
- 虚拟盘的 ACL 限制为当前用户，但解锁期间任何能访问该用户会话的进程都可能
  访问挂载盘内容

因此不要把 `shack mount` 当成“即使解锁也能抵御本机其它程序”的安全边界。
离开电脑前应执行 `unmount`。

## 构建 Shack

获取源码：

```powershell
git clone https://github.com/Dreaming123-git/Shack.git
cd Shack
```

环境要求：

- Windows 10/11
- Visual Studio 2022，MSVC v143 工具集
- CMake 3.28 或更高
- [vcpkg](https://github.com/microsoft/vcpkg)，并设置 `VCPKG_ROOT`
- [WinFsp](https://winfsp.dev) 运行时和开发文件：

```powershell
msiexec /i winfsp-2.1.25156.msi INSTALLLEVEL=1000
```

如果 WinFsp 不在默认位置，可以设置 `WINFSP_ROOT` 或传入
`-DWINFSP_ROOT=...`。

构建命令：

```powershell
cmake --preset VS2022_x64
cmake --build --preset VS2022_x64-debug
```

输出文件：

```text
out\build\VS2022_x64\Debug\shack.exe
```

VS Code 选择 `VS2022_x64` CMake preset；Visual Studio 直接打开仓库根目录，
不要打开 `out` 下生成的 `.sln`，那里的文件会被重新生成。Rider 或 CLion 也
按同一套 CMake preset 配置。

`out\` 是可丢弃的构建输出目录，删掉后重新 configure 即可恢复。

## 测试

单元测试：

```powershell
ctest --test-dir out/build/VS2022_x64 -C Debug --output-on-failure
```

可写盘端到端测试：

```powershell
powershell -File tests/e2e_write_drive.ps1
```

该脚本会创建临时库，验证文件复制、文件夹拖放、新建、追加、覆盖、Flush 后
读取、空文件、空目录、重命名、删除、锁定列表和重新挂载后的内容哈希。

只读浏览、import 和 status 回归测试：

```powershell
powershell -File tests/e2e_list_status.ps1
```

## 调试

WinFsp 提供请求/响应调试日志。前台挂载时设置：

```powershell
$env:SHACK_WINFSP_DEBUG = "ffffffff"
shack mount D:\MyVault --foreground 2> winfsp-debug.log
Remove-Item Env:SHACK_WINFSP_DEBUG
```

日志会写入 `stderr`。`ffffffff` 会开启全部类别，输出量很大；定位问题后应关闭。
后台 mount 不会显示这些日志。

## 常见问题

**提示 `WinFsp is not installed`**

安装 WinFsp，并确认运行时和开发文件都能被 shack 找到。

**提示 `vault is not unlocked`**

先执行 `shack mount <vault-dir>`，再执行 `import` 或向虚拟盘写文件。

**提示 `not a vault`**

当前目录不是初始化过的库。进入包含 `.shack\vault` 的目录，或显式传入
`<vault-dir>`。

**盘符被占用**

使用 `--drive X` 指定其它盘符，或关闭占用该盘符的程序。

**PowerShell 脚本把正常 stderr 当成终止错误**

`SHACK_WINFSP_DEBUG` 和部分诊断会写到 stderr。脚本中使用
`$ErrorActionPreference = "Continue"`，按退出码判断成败，或用 `2>` 把
stderr 重定向到文件。

**挂载后没有盘符或 Explorer 打开报错**

先用 `shack status` 确认 serve 仍在运行；再用前台模式观察 stderr。确认
WinFsp 已安装，并检查盘符是否已被其它卷占用。

**崩溃后留下暂存目录**

`.shack-tmp`、`.shack-bak.shack-tmp` 和 `.shack\edit` 都是内部状态。先执行
`shack unmount <vault-dir>`；下次 `mount` 会清理可清理的暂存工作副本。

## 当前限制

- 编辑已有大文件时，打开写句柄需要解密到工作副本，关闭时需要重新加密整个
  文件；大视频等文件会有明显开销
- 父文件夹中仍有打开的子文件时，重命名父文件夹可能被 Windows/WinFsp
  拒绝
- 同名文件被多个进程同时写入时没有完整的跨进程分布式锁；避免同时用
  `import` 和虚拟盘写同一个目标
- `import` 默认不覆盖同名文件，暂未提供 `--force`

## License

MIT。使用 libsodium（ISC）和
[WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos](https://github.com/winfsp/winfsp)
（GPLv3 with a FLOSS exception，满足本项目的开源许可证；WinFsp 通过系统安装
的 DLL 延迟加载）。
