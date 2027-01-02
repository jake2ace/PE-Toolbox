# C/C++ 转 Python 写 PE 工具记录（1）：triage.py 快速体检踩坑与检测思考

> 说明：本文为个人学习复盘，正文文字经 AI 润色整理。  
> [English](./stage1-pe-triage-en.md)

接着上一篇的 `pe_common.py`，这一篇写 PE 快速体检脚本 `triage.py`。丢进去一个 exe 或驱动，扫一遍基础信息、节表、TLS 回调、Overlay、节缝隙、全节区内嵌 PE、资源和导入表，可疑的地方打 `[!]` 标出来，加 `--out` 可以把可疑数据导出成单独文件，加 `-i` 可以展开全部导入函数。

这一关代码比上一关长了不少，踩的 Python 坑和 PE 坑也多，正好趁热记录下来，再顺带记一下写完之后对静态检测的几点想法。

---

## 1. Python 语法踩过的坑和常用写法备忘

以前写惯了 C/C++，切到 Python 随手就容易按 C 的直觉写，这次主要栽在这几个地方：

- **`import` 会把顶层代码直接跑一遍**：C 里 `#include` 只做声明不跑逻辑，Python 没有这种隔离。一开始把 `argparse` 的解析代码直接顶格写在函数外面，结果只要别的文件写 `import triage`，还没到 `if __name__ == "__main__":` 就在顶层直接触发 `parse_args()` 崩了。必须全部收进 `def main():` 里面。后面直接用 `import triage` 单独测某个函数，一下子体会到了这样写的好处。
- **字符串不能按下标原地修改**：拼节权限 `"RWX"` 时，按 C 语言 `char perm[4] = "---"` 的习惯，想直接改第 0 位，直接报错。Python 的 `str` 是只读的（类似 `const char*`），要改只能从 `""` 开始用 `+=` 拼，或者先用可变列表 `["-", "-", "-"]` 改完再 `"".join()`。
- **几个随手写错的低级 Bug**：
  - 查列表长度要用 `len(flags)` 或直接 `if flags:`，写成了 `flags.count()` 直接报 `TypeError`（`count(x)` 是统计某个元素出现了几次）。
  - 浮点数格式化写成了 `{entropy:float}`，应该像 C 的 `%.2f` 一样写 `{entropy:.2f}`；还有一次 `print` 忘了加 `f` 前缀，把 `{ep_sec}` 原样打出来了。
  - 循环里的 `str_flag` 在 `else` 里偷懒写了 `pass` 没重置成 `""`，不仅第一轮正常节会报 `UnboundLocalError`，还可能把上一节的告警串到下一节。
  - 查入口点所在节时，顺手把 `if ep_sec is None:` 塞进了 `for` 循环的命中分支里——如果入口点真落在所有节外面，根本进不去这个分支，直接成了死代码。
  - 改写 TLS 指针检查时删掉了 `else:` 又忘了加 `continue`，结果遇到低于 `ImageBase` 的畸形指针，打完告警又往下落，多打印了一行负数 RVA。
- **这次顺手记牢的几个 Python 语法**（后面写工具都会反复用）：
  - **字典查表防崩**：`MAP.get(key, 默认值)`，查不到直接给默认文字，不用每次都写 4 行 `if / else`。
  - **三目写法**：Python 是 `成立的值 if 条件 else 不成立的值`（跟 C 比就是把条件挪到了中间）。
  - **`enumerate(列表)`**：遍历时顺手配一个从 0 开始的序号 `idx`，等价于 C 的 `for (int idx = 0; idx < n; idx++)`，导出文件时带序号可以防同名节互相覆盖。
  - **`.strip()` / `.rstrip()`**：传进去的 `b"\x00\xcc\x90"` **不是**当成一个连续子串去匹配，而是当成字节白名单 `{0x00, 0xCC, 0x90}`，从两头（`rstrip` 只从右边末尾）一个个剥。
  - **字节串乘法 + 切片**：`(b"PADDINGXXPADDING" * (n // 16 + 1))[:n]`，先重复拼够长度再截出刚好 `n` 字节。
  - **集合子集判断**：把导入函数丢进 `set`，用 `combo.issubset(imported)` 一行就能查一组 API 是不是全部凑齐。

---

## 2. PE 里容易混、以及这次补课的内部结构

先把这 4 块容易绕晕的 PE 结构画成一张图，后面查起来直观得多：

![PE 体检必懂的 4 个内部结构](./assets/pe-triage-structures.png)

逐个记一下最容易踩的坑：

1. **RVA 和 VA 实战又写混了**：找入口点落在哪个节时，顺手把算好的 `ep_va`（VA）拿去和 `sec.VirtualAddress`（RVA）比，怎么都命不中。节表里的 `VirtualAddress` 是 RVA，必须拿 `ep_rva` 比。另外纯资源 DLL 合法情况下 `AddressOfEntryPoint` 可以为 `0`，要先单独放行，不然会误报“入口点在所有节外面”。
2. **节名与权限细节**：
   - `sec.Name` 是 8 字节 `bytes`（末尾补 `\x00`），跟 `".text"` 比较前要先 `.rstrip(b"\x00").decode("ascii", errors="replace")`，加 `errors="replace"` 防止恶意样本在节名里塞乱码把脚本搞崩。
   - 查可写可执行不能只判 `permission == "RWX"`，如果样本只设了写+执行（`-WX`，没设读位）就会漏掉，应该查 `"W" in permission and "X" in permission`。
3. **TLS 回调**：
   - 可以把它当成**抢在 `EntryPoint`（`main`）之前由 `ntdll` 自动触发的隐形 `DllMain`**，反调试和加壳很爱把检测逻辑藏这里。
   - `IMAGE_TLS_DIRECTORY.AddressOfCallBacks` 存的是 **VA**，要先减 `ImageBase` 得 RVA，再调第 0 关的 `rva_to_file_off()` 转成文件偏移去读指针数组（x64 每次读 8 字节，x86 读 4 字节，遇 `0` 结束）。
   - 防坑：先用 `hasattr(pe, "DIRECTORY_ENTRY_TLS")` 判有没有 TLS；读数组要设次数上限（比如 64）防畸形表没写 `0` 死循环，每次读之前查 `cur_off + ptr_size > len(data)` 防文件截断越界。
4. **Overlay 和数字签名（`DATA_DIRECTORY[4]`）**：
   - Overlay 是所有节在磁盘上结束之后、文件末尾多出来的尾巴，加载器不映射它，但程序可以自己打开自己读。
   - 微软数字签名也放文件末尾，登记在数据目录第 4 项（Security）。**PE 规范有个经典坑**：16 项数据目录里，只有第 4 项的 `VirtualAddress` 存的是**文件偏移（File Offset）**，不是 RVA。
   - 排除签名不能只看 `sec_dir.Size > 0`，必须 `end_of_pe == sec_dir.VirtualAddress and overlay_size == sec_dir.Size` **严丝合缝匹配**才放行——否则别人在合法签名后面再粘一段数据就会被漏掉。
5. **节缝隙（用“纸箱 vs 货物”好理解得多）**：
   - 把 `RawSize` 当成快递纸箱（硬盘规定必须是 `0x200` 整数倍），`VSize` 当成里面的货物：
     - **`RawSize > VSize`**（箱子比货大，比如 `.text`）：货放进去还空着一截，起点在 `PointerToRawData + Misc_VirtualSize`，长度 `RawSize - VSize`。正常代码节会拿 `0x00` / `0xCC` / `0x90` 填满，数据节拿 `0x00` 填满；因为加载时按 `0x1000` 页映射，`.text` 尾巴上的空位会顺带进内存且带执行权限，很适合塞小段代码。
     - **`VSize > RawSize`**（货展开比箱子大，比如 `.data` 带 `.bss`）：箱子本身已经塞满，磁盘上紧接着就是下一个节，多出来的那截 0 是加载进内存才现补的，磁盘里根本没存，所以没有磁盘缝隙。
6. **Resource 资源表（以前学手动映射没怎么看过的部分）**：
   - 资源表挂在 `DATA_DIRECTORY[2]`，是一棵固定 3 层的树：`第 1 层类型（RT_ICON / RT_RCDATA 等） -> 第 2 层 ID 或自定义名称 -> 第 3 层语言（1033 英文 / 2052 中文 / 0 中性） -> 叶子 IMAGE_RESOURCE_DATA_ENTRY`。
   - 目录项里靠 Bit 31 区分是“名字还是数字 ID”以及“下一层还是叶子”。树里面跳转用的偏移都是相对 `.rsrc` 节开头，唯独最底层的 `OffsetToData` 存的是 **RVA**。

---

## 3. 写完脚本后对静态检测的几点思考

先看一眼整个体检脚本怎么串起来、每块有什么局限：

![triage.py 快速体检流程与补盲区思路](./assets/pe-triage-pipeline.png)

### 3.1 正常程序跑出的两个误报，以及“误报 vs 漏报”怎么取舍

拿一个正常的 MSVC x64 程序 `t64.exe` 一跑，直接给我弹出两条意外的 `[!]`，排查下来反而是这一关最大的收获：

1. **MSVC `.data` 合并 `.bss` 导致的 `HugeVSize` 误报**：
   - `t64.exe` 的 `.data` 显示 `VSize=0x4144 / RawSize=0x1400`，权限 `RW-`，熵 `1.98`。这是因为 MSVC 把未初始化全局变量（`.bss`）直接并到了 `.data` 末尾，属于正常现象。
   - 一开始想给 `HugeVSize` 加上“必须可执行（带 `X` 位）”来消误报，但马上意识到问题：**如果壳故意把解压目标节设成 `RW-`，跑起来解完代码再调 `VirtualProtect` 改执行权限，加上 `X` 限制不就漏了吗？**
   - 后来又想过对非可执行节拉高阈值（比如差值 `>= 64KB` 才报），细想一样不准——真实 shellcode 或加载器完全可能只有几 KB，而正常 C 程序开个 1MB 全局数组照样超过 64KB，而且节名想叫 `.data` 也能随便起。
   - 想明白了根源：**从 PE 格式本身来看，“未初始化全局数组”和“准备运行时解压代码的 `RW-` 空地”在磁盘上长得一模一样**，单靠改大小阈值永远做不到 100% 准。所以节表规则只能当线索：这里给 `HugeVSize` 加上可执行限制保证日常不误报，至于“先 `RW-` 解压再运行时改权限”的情况，交给后面的导入表（`VirtualAlloc` / `VirtualProtect`）和动态内存对比（`memdiff`）去兜底。

2. **MSVC `.rsrc` 末尾的 `PADDINGXXPADDING`**：
   - 首次跑节缝隙检查时，`.rsrc` 末尾 12 字节报了 `50414444494e475858504144`，转 ASCII 一看是 `"PADDINGXXPAD"`。MSVC 链接器经常往 `.rsrc` 尾巴循环填 `"PADDINGXXPADDING"` 凑对齐，末尾有时还带几个 `0x00`。
   - 放行它不能偷懒写 `if b"PADDING" in slack`，否则别人在 `"PADDING"` 后面接着塞载荷就漏了；必须先 `.rstrip(b"\x00")`，再生成等长的标准模板逐字节 `==` 校验，整段一模一样才放行。

### 3.2 想到之前看过的一个外挂案例：开源 HV 外壳 + `.data` 藏真实 PE

之前看过一篇外挂分析，做法是套一个开源 Hypervisor 外壳，把真正干活的 PE 塞在 `.data` 里，外壳加载起来后再把 `.data` 里的 PE 加载运行。拿这个场景反推了一下自己的脚本：

- **如果 `.data` 里的 PE 加密或压缩了**：正常 `.data` 熵很低（1~2 左右），塞进加密 PE 后熵会冲过 `7.2`，节表直接亮红灯。
- **但如果藏的是明文 PE 或单字节 XOR 混淆的 PE**：普通 PE 整体熵也就 `5.5~6.5`，而且**单字节 XOR 不改变字节分布，熵根本不会变**，原来的节表检查会直接放过。
- **补上这个盲区**：既然它可能藏在 `.data`，也有可能藏在 `.rdata` 或其他任意节，干脆加了一个**全节区内嵌 PE 扫描（`check_embedded_pe`）**。因为光搜 `b"MZ"` 在代码和数据里误报太多，做了 4 步校验：
  1. 搜到 `MZ` 后检查后面够不够 64 字节 DOS 头；
  2. 用第 0 关的 `read_u32` 读 `e_lfanew`，检查是否在合理范围（`0x40 ~ 0x1000`）；
  3. 跳过去校验是不是 `PE\x00\x00`；
  4. 用 `read_u16` 校验 `Machine` 是不是合法架构（`x86` / `x64` / `ARM64`）。
  确认是真的内嵌 PE 后，再用 `pefile(..., fast_load=True)` 算出它的大致磁盘大小，命令行带 `--out` 就能直接把它抠成独立文件，抠出来还能顺手再喂给 `triage.py` 套娃扫一遍。
- **至于开源 HV 外壳的那些特征，不能拿来当强告警一棍子打死**：像多核广播、申请物理连续内存、虚拟化指令这些东西，VMware、Hyper-V、沙箱等正常软件本来就会用。体检脚本只把明确不对劲的地方标 `[!]`，真假结合来源和后续动态分析再下结论。

---

## 4. 自测结果

拿正常样本 `t64.exe` 跑完 8 项检查是 **0 误报**；另外在 `t64.exe` 副本上手动改了入口点、给 `.data` 加了 `X` 位并在里面嵌了一个 1KB 的无害 x64 驱动 PE、给 `.pdata` 填了随机字节、在 `.rdata` 补了 2 条 TLS 回调、在 `.text` 缝隙塞了占位字节、末尾加了假签名 + 额外 64 字节尾巴、改了高熵资源和 `VirtualAlloc + VirtualProtect + CreateThread` 导入，实测全部抓出：

```text
samples/suspicious_x64_test.exe
Arch:64 bit
Subsystem: Windows CUI
[!] Unusual EntryPoint section: .data
RVA:0x00014000 VA:0x140014000 SecName:.data

[Sections]
Name       RVA        VSize      RawSize    Perm   Entropy  Flags
------------------------------------------------------------------------
.text      0x00001000 0x0000EE21 0x0000F000 R-X    6.39
.rdata     0x00010000 0x00003884 0x00003A00 R--    4.83
.data      0x00014000 0x00004144 0x00001400 RWX    1.98     [!]RWX|HugeVSize(0x4144/0x1400)
.pdata     0x00019000 0x00000B40 0x00000C00 R--    7.94     [!]High Entropy7.94
...

[TLS]
[!] TLS Callback #0: VA=0x140001234 | RVA=0x00001234
[!] TLS Callback #1: VA=0x140005678 | RVA=0x00005678

[Overlay]
[!] 含数字签名 (FileOffset=0x0001A600, Size=0x100)，但与 Overlay 区间不匹配，疑似签名后夹藏数据
[!] 发现 Overlay: FileOffset=0x0001A600, Size=320 bytes (0x140), Head=00010000abababababababababababab

[Section Slack]
[!] 节缝隙异常: .text | FileOffset=0x0000F221 | Size=479 bytes (0x1DF) | Head=46414b455f534c41434b5f444154415f

[Embedded PE in Sections]
[!] 节内嵌 PE: .data | FileOffset=0x00013000 | RVA=0x00014200 | Arch=x64 | Size=1024 bytes (0x400)
    -> 已抠出内嵌 PE: .../embedded_pe_0_data_0x13000.bin

[Resources]
RT_ICON            3            0      0x0001A660 2216       5.26     [!] EmbeddedPE(MZ)
RT_ICON            5            0      0x0001B470 9640       7.98     [!] LargeHighEntropy(7.98)

[Imports]
DLLs (2), Total APIs (86): KERNEL32.dll(83), SHLWAPI.dll(3)
[!] 命中可疑导入组合 [Shellcode自加载/改权限执行]: CreateThread, VirtualAlloc, VirtualProtect
[!] 命中可疑导入组合 [动态加载+运行时改执行权限]: GetProcAddress, LoadLibrary, VirtualProtect
```

把抠出来的 `embedded_pe_0_data_0x13000.bin` 再喂给 `triage.py`，能直接识别出 `64 bit`、`Native (Driver)` 和 `.text R-X`。

下一步准备写第 2 个工具：特征码搜索 `sigscan.py`。
