# Tata Recover

[English](README.md)

Tata Recover 在你自己的电脑上，用**恢复码**打开 Tata 钱包的备份文件，**不联网、不用 Tata App、不经过任何 Tata 服务器**，
拿出里面的助记词（12 到 24 个词；只导了私钥的钱包是那把私钥和它的 pqSeed）和它管着的地址、EGGY 账户。有了助记词，你可以把钱转到任何你选的钱包。

手机丢了、App 用不了、或者 Tata 不在了，都可以用它。你的钱从来不靠我们：备份文件加恢复码就够了。

由 Tata 背后的公司 Oovix Inc. 发布。

## 要准备什么

- **备份文件**：`eggy-backup-xxxxxxxxxxxxxxxx.v1.json`（测试网的备份是 `.test.v1.json` 结尾）。App 把它放在你的
  iCloud 云盘里（或者你导出到的地方）。任何一份拷贝都行，文件本身是加密的。
- **恢复码**：28 位字母和数字，设恢复码时 App 给你看过（可能写成四个一组，比如 `208H-44RM-...`）。小写、空格、横线都行；
  `O` 当 `0`，`I`、`L` 当 `1`。

**哪个版本。** 这一版（0.2 起）打开抗量子格式 v3 的备份（文件头 `"v":"3"`）。在它以前写的备份（文件头 `"v":"1"`）用旧版工具
**tata-recover 0.1.x** 打开（发布页上一直留着）；给这一版旧文件，它会报 `unsupported-header` 并说明用旧版。

只设了**备份密码**、没设恢复码的备份，这个工具打不开：备份密码锁还要 Tata 服务器上的一把钥匙。这种情况请在 App 里打开，
或者先在 App 里设一个恢复码。

## 下载和核对签名

每个版本每个平台一个可执行文件，另有 `SHA256SUMS` 和它的签名 `SHA256SUMS.sig`：

| 平台 | 文件 |
|---|---|
| macOS（Apple 芯片） | `tata-recover-<版本>-aarch64-apple-darwin` |
| macOS（Intel） | `tata-recover-<版本>-x86_64-apple-darwin` |
| Linux x86_64（静态链接，任何发行版） | `tata-recover-<版本>-x86_64-unknown-linux-musl` |
| Linux ARM64（静态链接） | `tata-recover-<版本>-aarch64-unknown-linux-musl` |
| Windows x86_64 | `tata-recover-<版本>-x86_64-pc-windows-msvc.exe` |

签名是 OpenSSH 的 Ed25519 签名（`ssh-keygen -Y`，命名空间 `tata-recover`），这把钥匙只给这个工具发版用。公钥和指纹发在三个地方，
三处应该一样：Tata 官网的下载页、Tata App 里的「恢复包」页、本仓库的 [`release/allowed_signers`](release/allowed_signers)。
**只认这三处的公钥**：不要用跟可执行文件一起下载的任何公钥文件（能换掉下载的人也能换掉它）。然后：

```sh
sh release/verify.sh SHA256SUMS SHA256SUMS.sig      # 先核签名，再核你下载的文件的哈希
```

或者手动（macOS、Linux、Windows 10 以后都自带 `ssh-keygen`）：

```sh
ssh-keygen -Y verify -f release/allowed_signers -I release@tata-recover -n tata-recover -s SHA256SUMS.sig < SHA256SUMS
shasum -a 256 -c SHA256SUMS --ignore-missing         # Linux 用 sha256sum -c SHA256SUMS --ignore-missing
```

Windows（PowerShell）：要 OpenSSH 8.1 以上（Windows 11 自带；`ssh -V` 看版本，Windows 10 早期自带的 7.7 没有 `ssh-keygen -Y`）。
核哈希用 `Get-FileHash .\tata-recover-<版本>-x86_64-pc-windows-msvc.exe -Algorithm SHA256`，和 `SHA256SUMS` 里那一行比（大小写不管）：

```powershell
ssh-keygen -Y verify -f release\allowed_signers -I release@tata-recover -n tata-recover -s SHA256SUMS.sig < SHA256SUMS
Get-FileHash .\tata-recover-*.exe -Algorithm SHA256
```

（PowerShell 5 不支持 `<` 重定向，用 `cmd /c "ssh-keygen -Y verify ... < SHA256SUMS"`。）

macOS 上下载的文件会被隔离：`xattr -d com.apple.quarantine tata-recover-*`，再 `chmod +x tata-recover-*`。

### 也可以自己编

构建可复现：同样的源码、同样的工具链，编出来逐字节一样。

```sh
rustup toolchain install 1.99.1          # rust-toolchain.toml 里的版本
cargo build --release --locked -p eggy_recover
sh release/build.sh                      # 发版用的同一套参数和路径，打出 SHA256SUMS 拿来比
```

## 怎么用

建议先断网（工具本身也从不联网）。

```sh
tata-recover eggy-backup-xxxxxxxxxxxxxxxx.v1.json
```

它会让你输入恢复码（输入时不显示）。可以分几段输，每段按一次回车：不够 28 位时工具会提示还差几位（有不认识的字符马上报错；
输错了按 Ctrl+C 重来；之后终端要是不显示打的字，见选项下面 Ctrl+C 那句）。然后打出（只打到屏幕上：输出被重定向到文件或管道时工具拒绝打开，确实要这样请用 `--json`）：

- **助记词**（12 到 24 个词，按顺序），前后都有提醒；只导了私钥的钱包换成 **EVM 私钥和 pqSeed**（两样都要抄：EGGY 账户钥匙从 pqSeed 推）；
- **EGGY 账户**：第 0 个（从助记词或 pqSeed 推出来、和备份里记的核过）和备份里记的别的，写成 `eggy1…` 和 32 字节账户编号；
- **照助记词派生的地址**：EVM 链第 0 个（BNB 智能链、以太坊、X Layer 等 EVM 链都是同一个 `0x` 地址）和 Solana 第 0 个。
  这些是从助记词算出来的，不是从文件里抄的；
- **备份文件里记的地址**：重新派生对得上的列出来；对不上的只数一下、略过。

选项：

| 选项 | |
|---|---|
| `--rc-file <文件>` | 从文件读恢复码，不用手打（文件请 `chmod 600`，不是的话工具会提醒） |
| `--json` | 一行 JSON，给脚本用（里面有助记词） |
| `--lang zh` / `--lang en` | 提示语言（默认跟系统的 `LANG`；Windows 上一般不设，默认英文） |

**Windows**：输入恢复码时没法隐藏（会显示在屏幕上，工具会提示），建议用 `--rc-file`，用完删掉那个文件。
**输恢复码时按了 Ctrl+C**，终端可能不再显示你打的字：输入 `stty echo` 回车（看不见也照打）就恢复。

退出码：`0` 打开了，`1` 用法不对（或者文字输出不是终端），`2` 打不开（恢复码不对、文件坏了……），`3` 读不了文件或写不出输出。每种失败都有明白的提示，
带 `--json` 时另有固定的代码，比如 `{"error":"wrong-code","outputVersion":"2"}`。
`internal` 是工具本身坏了（比如编进去的词表不是公开的那份），不是你的备份有问题：到发布页重新下载、核签名。

## 拿到助记词以后

导进一个你信得过、支持标准 BIP-39 助记词的钱包（EVM 路径 `m/44'/60'/0'/0/0`，Solana `m/44'/501'/0'/0'`），核对它显示的地址
和上面一样，然后把钱转到一个**新的**、只有你见过助记词的钱包。转完关掉终端窗口，清掉终端记录。只导了私钥的钱包：导入那把私钥；以后要在 Tata App 里回到同一个 Eggy ID，导入时连 pqSeed 一起给。

**测试环境的备份**（文件名 `.test.v1.json` 结尾，工具会写「这是测试环境的备份」）用的是币种 1 的路径（EVM `m/44'/1'/0'/0/0`、
Solana `m/44'/1'/0'/0'`），故意和普通钱包对不上：导进 MetaMask、Phantom 这类钱包看到的是别的地址。里面不是真钱。

**助记词要保密**：谁拿到它，谁就能拿走钱。不要截图、拍照、贴进聊天或输进网页。Tata 的工作人员永远不会向你要。

## 怎么保证的

- **和 App 同一份代码。** `eggy_keys_core/` 是 App 钥匙核心的一个子集，逐字节拷过来；清单和哈希在
  [`eggy_recover/sync/core-files.sha256`](eggy_recover/sync/core-files.sha256)，任何一份拷贝不一样测试就过不了。为这个仓库写的只有
  各个 `Cargo.toml`、`eggy_keys_core/build.rs`（打开 App 编抗量子代码要的两个开关）、`eggy_keys_core/src/lib.rs`、`prefix.rs` 和 `backup/`、`account/`、`sol/`、`recovery/`、`config/`、`pqacct/`、`pqacct/backup3/` 的 `mod.rs`。
- **离线。** 依赖里没有任何网络库，代码里没有网络调用（[`ci/offline_check.sh`](ci/offline_check.sh)）；测试也在断网的环境里跑一遍
  （[`ci/offline_test.sh`](ci/offline_test.sh)）。工具不读代理设置；环境变量只读 `LC_ALL`、`LC_MESSAGES`、`LANG` 定语言。
- **测试向量。** `vectors/` 里是 App 冻结的测试向量，工具对着它们逐字节测（`vectors/backend/vectors/keys/opentool-3.json`、
  `opentool-4.json`、`opentool-5.json`、`opentool-6.json`、`opentool-7.json`：v3 备份文件、恢复码、一字不差的输出；`opentool-1.json`、`-2.json` 是 0.1 读 v1 备份那一版的，留作历史）。里面都是公开的测试值，永远不要往里面存钱。
- **独立实现。** `independent/` 里是一份独立实现（Node.js 上的 JavaScript），和工具、App 分开编写，编写时没看它们的源码；CI 里对每一条向量和工具逐字节比（[`ci/INDEPENDENT.md`](ci/INDEPENDENT.md)），两边对不上发版脚本就拒绝发版。

文件格式见 [FORMAT.md](FORMAT.md)。发现安全问题请看 [SECURITY.md](SECURITY.md)。

## 许可

Apache License 2.0（[LICENSE-APACHE](LICENSE-APACHE)）或 MIT（[LICENSE-MIT](LICENSE-MIT)），任选其一。
