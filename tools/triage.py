import argparse as ag #用来解析命令行参数的标准库
import pefile as pf #pe相关的第三方库
import pe_common as pc #自己写的 pe 基础库
import os #标准库：用来创建导出目录、安全拼接文件路径
import math #标准库：算香农熵需要用 math.log2
from collections import Counter #标准库：一键统计每个字节(0x00~0xFF)出现了多少次


ARCH_MAP = {0x10b:"32 bit",0x20b:"64 bit"} # 系统架构大小
MACHINE_MAP = {0x014C: "x86", 0x8664: "x64", 0xAA64: "ARM64"} # COFF Machine 合法架构表（用于校验内嵌 PE 真伪）
SUBSYSTEM_MAP = {
    0: "Unknown",
    1: "Native (Driver)",
    2: "Windows GUI",
    3: "Windows CUI",
    5: "OS/2 CUI",
    7: "POSIX CUI",
    8: "Native Windows",
    9: "Windows CE GUI",
    10: "EFI Application",
    11: "EFI Boot Service Driver",
    12: "EFI Runtime Driver",
    13: "EFI ROM",
    14: "Xbox",
    16: "Windows Boot Application",
} # 判断这是什么类型程序

# R3 可疑导入 API 组合表：每组里所有 API 同时凑齐才报 [!]，降低单个常用 API 的误报
SUSPICIOUS_IMPORT_COMBOS = [
    ("Shellcode自加载/改权限执行", {"VirtualAlloc", "VirtualProtect", "CreateThread"}),
    ("经典跨进程远程注入", {"OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}),
    ("跨进程APC注入", {"OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "QueueUserAPC"}),
    ("线程上下文劫持/镂空", {"GetThreadContext", "SetThreadContext", "ResumeThread"}),
    ("动态加载+运行时改执行权限", {"VirtualProtect", "LoadLibrary", "GetProcAddress"}),
]

# R0 驱动高危 API 字典（物理内存映射/任意读写/系统信息枚举/内核回调）：驱动里出现直接提示
SUSPICIOUS_DRIVER_APIS = {
    "MmMapIoSpace": "物理内存映射",
    "MmMapIoSpaceEx": "物理内存映射(带页保护)",
    "MmCopyMemory": "物理/任意内核内存读写",
    "ZwQuerySystemInformation": "枚举内核模块/进程/系统信息",
    "ZwMapViewOfSection": "映射节对象(常配合PhysicalMemory)",
    "ObRegisterCallbacks": "注册对象权限回调(反调试/保护进程)",
    "PsSetCreateProcessNotifyRoutine": "注册进程创建通知回调",
    "PsSetCreateProcessNotifyRoutineEx": "注册进程创建通知回调Ex",
}

#这个函数 去除 “.text\00\00” 后面的"\00"
def get_sec_name(sec):
    return sec.Name.rstrip(b"\x00").decode("ascii",errors="replace") 

# 计算任意一段字节的香农熵（范围 0.0 ~ 8.0）：熵越高说明字节越随机，>7.2 常见于加密/压缩数据
def calc_entropy(buf:bytes) -> float:
    if not buf:
        return 0.0
    total = len(buf)
    counts = Counter(buf) # 统计 0~255 每个字节出现的次数
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy

# 清洗导出文件名：防止恶意样本在节名/资源名里塞 "../" 或非法字符导致路径穿越
def sanitize_filename(name:str) -> str:
    safe = "".join(c if (c.isalnum() or c in "._-") else "_" for c in name)
    safe = safe.strip("._")
    return safe if safe else "unnamed"

#获取基本信息 EntryPoint的 RVA VA 和 属于哪一个 section
def check_basic_info(pe:pf.PE):
    #先检测 32 位程序 还是 64 位程序
    magic = pe.OPTIONAL_HEADER.Magic
    if magic in ARCH_MAP:
        print(f"Arch:{ARCH_MAP[magic]}")
    else:
        print(f"[!] 异常Magic: 0x{magic:X}")

    #判断 什么 程序
    subsys = pe.OPTIONAL_HEADER.Subsystem
    subsys_name = SUBSYSTEM_MAP.get(subsys,f"Unknown({subsys})")
    print(f"Subsystem: {subsys_name}")

    #获取 entrypoint
    ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    image_base = pe.OPTIONAL_HEADER.ImageBase
    ep_va = image_base + ep_rva
    if ep_rva==0:
        print("EntryPoint: None (有可能是DLL或者其他 链接库文件)")
    else:
        ep_sec=None
        for sec in pe.sections:
            if sec.Misc_VirtualSize == 0:
                vsize = sec.SizeOfRawData
            else:
                vsize = sec.Misc_VirtualSize
            if ep_rva>= sec.VirtualAddress and ep_rva<sec.VirtualAddress+vsize:
                ep_sec = get_sec_name(sec)
                break
        if ep_sec == None:
            print("[!]EntryPoint is outside of all sections")
        elif ep_sec==".text" or (subsys==1 and ep_sec == "INIT"):
            pass
        else:
            print(f"[!] Unusual EntryPoint section: {ep_sec}")
                
        print(f"RVA:0x{ep_rva:08X} VA:0x{ep_va:X} SecName:{ep_sec}")

#获取打印SectionTable:包含 Name | RVA | VSize | RawSize | Permissions (RWX)
def check_sections(pe:pf.PE):
    print("\n[Sections]")
    print(f"{'Name':<10} {'RVA':<10} {'VSize':<10} {'RawSize':<10} {'Perm':<6} {'Entropy':<8} Flags")
    print("-" * 72)
    for sec in pe.sections:
        sec_name = get_sec_name(sec)
        RVA = sec.VirtualAddress
        VSize = sec.Misc_VirtualSize
        RawAddress = sec.PointerToRawData
        RawSize = sec.SizeOfRawData
        permission = ""
        if(sec.Characteristics & 0x40000000):
            permission+="R"
        else:
            permission += "-"
        if(sec.Characteristics & 0x80000000):
            permission+="W"
        else:
            permission += "-"
        if(sec.Characteristics & 0x20000000):
            permission+="X"
        else:
            permission += "-"
        entropy = sec.get_entropy()
        #创建一个 警告的数组
        flags =[]
        if("W" in permission and "X" in permission):
            flags.append(permission)
        if(entropy >= 7.2):
            flags.append(f"High Entropy{entropy:.2f}")
        # 检测 VSize 远大于 RawSize（常见于加壳/运行时解压）：
        # 情况1：磁盘无数据(RawSize == 0)但内存有大小且可执行(如 UPX0)；排除不可执行的正常 .bss
        # 情况2：磁盘有数据(RawSize > 0)，但内存大小超过磁盘 2 倍且差值 >= 4KB(0x1000)，避免小节误报
        if(((RawSize == 0 or RawAddress == 0) and VSize > 0 and sec.Characteristics & 0x20000000)):
            flags.append(f"ExecNoRaw(VSize=0x{VSize:X})")
            # 一眼可以看出 是空壳可执行节,内存占用很大
        elif((RawSize > 0 and VSize > RawSize * 2 and (VSize - RawSize) >= 0x1000)and (sec.Characteristics & 0x20000000)):
            flags.append(f"HugeVSize(0x{VSize:X}/0x{RawSize:X})")
            # 一眼看出 Vsize 和 RawSize 差距巨大 
        else:
            pass
        # python可以这么 判断
        if flags:
            str_flag = "[!]" + "|".join(flags)
        else:
            str_flag = ""
# 节表告警只是线索，单独看可能误报或漏报，后面要配其他项一起确认：
# - 没看到 RWX，但可能运行时偷偷改权限 -> 看【导入表】有没有 VirtualAlloc / VirtualProtect
# - 熵很高，分不清是壳还是正常图片     -> 看【资源 / Overlay】导出来检查
# - 节表全正常，但怀疑藏了代码         -> 看【TLS 回调 / 节缝隙】，最终靠 memdiff 比内存
        # 放 for 循环末尾，替换原来的 print(str_flag)（数据行）
        print(f"{sec_name:<10} 0x{RVA:08X} 0x{VSize:08X} 0x{RawSize:08X} {permission:<6} {entropy:<8.2f} {str_flag}")

#TLS回调检测
def check_tls(pe:pf.PE,data):
    print("\n[TLS]")
    # 1.先用 hasattr 判断有没有 tls 不判断的话如果没有 tls 直接访问就会报错 AttributeError
    if not hasattr(pe,"DIRECTORY_ENTRY_TLS"):
        print(" TLS : None")
        return 
    else:
        cb_va = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
        if cb_va == 0:
            print("只有TLS变量, 没有回调函数")
            return

    # 2. VA -> RVA -> 文件偏移
    if cb_va<pe.OPTIONAL_HEADER.ImageBase:
        print("[!] 该回调函数地址畸形 低于 ImageBase!")
        return
    cb_rva = cb_va - pe.OPTIONAL_HEADER.ImageBase
    cb_off= pc.rva_to_file_off(pe,cb_rva)
    if cb_off == None:
        print("[!]cb_rva 转换 cb_off 失败")
        return
    if pe.OPTIONAL_HEADER.Magic == 0x20B:
        ptr_size = 8
        reader = pc.read_u64
    elif pe.OPTIONAL_HEADER.Magic == 0x10B:
        ptr_size = 4
        reader = pc.read_u32
    else:
        print ("[!]指针宽度获取失败!")
        return

    # 3. 循环读指针
    count = 0
    for i in range(64):
        cur_off = cb_off+i*ptr_size
        if cur_off+ptr_size>len(data):
            print("[!] TLS 回调表超出文件末尾")
            break
        fn_va = reader(data,cur_off)
        if fn_va == 0:
            break 
        count+=1
        if fn_va <pe.OPTIONAL_HEADER.ImageBase:
            print(f"[!] TLS Callback #{i}: 畸形指针 VA=0x{fn_va:X} (低于 ImageBase)")
            continue
        fn_rva = fn_va - pe.OPTIONAL_HEADER.ImageBase
        print(f"[!] TLS Callback #{i}: VA=0x{fn_va:X} | RVA=0x{fn_rva:08X}")
    if count == 0:
        print("TLS 表为空 ")
    elif count ==64:
        print("[!] 达到 64 上限，可能未以 0 结尾")
        
#Overlay : 这里 经常 会藏一些 隐藏的 PE shellcode 或者 加载器 签名等信息 特别隐藏的数据不需要 修复节区表什么的就可以用
def check_overlay(pe:pf.PE,data:bytes):
    print("\n[Overlay]")

    # 先找到 所有pe结束的位置 end_of_pe
    end_of_pe=pe.OPTIONAL_HEADER.SizeOfHeaders
    for sec in pe.sections:
        if sec.PointerToRawData == 0 or sec.SizeOfRawData == 0:
            continue
        sec_end = sec.PointerToRawData+sec.SizeOfRawData
        if sec_end>end_of_pe:
            end_of_pe = sec_end
    overlay_size = len(data) - end_of_pe # 获取到了 后面 overlay的size了
    if overlay_size <=0:
        print("Overlay: None")
        return
    else:
        if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 4:
            sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4] # 注意：这里的 sec_dir.VirtualAddress 是【文件偏移】，不是 RVA！
            if sec_dir.Size > 0 and end_of_pe==sec_dir.VirtualAddress and overlay_size==sec_dir.Size:
                print(f"Overlay: 仅数字签名 (FileOffset=0x{end_of_pe:08X}, Size={overlay_size} bytes / 0x{overlay_size:X})")
                return
            elif sec_dir.Size>0:
                print(f"[!] 含数字签名 (FileOffset=0x{sec_dir.VirtualAddress:08X}, Size=0x{sec_dir.Size:X})，但与 Overlay 区间不匹配，疑似签名后夹藏数据")
        # 走到这里说明 签名 不对 后面可能藏了东西
        preview = data[end_of_pe : end_of_pe + 16].hex()
        print(f"[!] 发现 Overlay: FileOffset=0x{end_of_pe:08X}, Size={overlay_size} bytes (0x{overlay_size:X}), Head={preview}")
            
# 5. 节缝隙检测：检查磁盘文件里 SizeOfRawData > Misc_VirtualSize 多出的对齐尾部是否藏有代码/数据
def check_section_slack(pe:pf.PE,data:bytes,out_dir = None):
    print("\n[Section Slack]")
    found = False
    for idx,sec in enumerate(pe.sections):
        # 磁盘无数据、未填 VSize、或磁盘已塞满无多余空位(RawSize <= VSize)的节都没有磁盘缝隙
        if sec.PointerToRawData == 0 or sec.Misc_VirtualSize == 0 or sec.SizeOfRawData <= sec.Misc_VirtualSize:
            continue
        sec_name = get_sec_name(sec)
        slack_off = sec.PointerToRawData + sec.Misc_VirtualSize
        slack_len = sec.SizeOfRawData - sec.Misc_VirtualSize
        slack_bytes = data[slack_off : slack_off + slack_len]

        # 可执行代码节正常对齐填充可能是 0x00 / 0xCC(int3) / 0x90(nop)；非可执行节正常只应是 0x00
        if sec.Characteristics & 0x20000000:
            pad = b"\x00\xcc\x90"
        else:
            pad = b"\x00"

        # strip 会剥掉首尾所有属于 pad 集合的字节；如果整段全是正常填充，剥完就是空 b""
        cleaned = slack_bytes.strip(pad)
        if not cleaned:
            continue # 第一关过滤：全是 0x00 / 0xCC / 0x90 正常填充，直接看下一个节

        # 第二关过滤：MSVC 链接器常在 .rsrc 末尾填重复字符串 "PADDINGXXPADDING" 做对齐；严格整段校验才放行，防尾部夹藏
        trimmed = slack_bytes.rstrip(b"\x00")
        msvc_pad = (b"PADDINGXXPADDING" * (len(trimmed) // 16 + 1))[:len(trimmed)]
        if trimmed and trimmed == msvc_pad:
            continue

        # 两关正常填充都没命中 -> 说明缝隙里真藏了异常字节！
        found = True
        print(f"[!] 节缝隙异常: {sec_name} | FileOffset=0x{slack_off:08X} | Size={slack_len} bytes (0x{slack_len:X}) | Head={slack_bytes[:16].hex()}")
        if out_dir is not None:
            os.makedirs(out_dir, exist_ok=True)
            safe_name = sanitize_filename(sec_name)
            out_path = os.path.join(out_dir, f"slack_{idx}_{safe_name}.bin")
            with open(out_path, "wb") as f:
                f.write(slack_bytes)
            print(f"    -> 已导出: {out_path}")

    if not found:
        print("Section Slack: None (全为正常对齐填充)")


# 5.5 全节区内嵌 PE 扫描：逐节扫描隐藏在任意节区(.data/.rdata/.text/.rsrc等)内部的完整明文 PE（如“外壳加载 .data 里真实 PE”）
# 仅凭 "MZ" 容易误报，这里做 4 重严格校验：MZ -> e_lfanew 合理范围 -> "PE\0\0" -> 合法 Machine(x86/x64/ARM64)
def check_embedded_pe(pe:pf.PE,data:bytes,out_dir = None):
    print("\n[Embedded PE in Sections]")
    embed_idx = 0

    for sec in pe.sections:
        if sec.PointerToRawData == 0 or sec.SizeOfRawData == 0:
            continue
        sec_name = get_sec_name(sec)
        sec_off = sec.PointerToRawData
        sec_data = data[sec_off : sec_off + sec.SizeOfRawData]

        pos = 0
        while True:
            # 在当前节区里循环查找所有 "MZ" 出现位置
            pos = sec_data.find(b"MZ", pos)
            if pos == -1:
                break

            # 1) 必须够装下 64 字节 DOS 头（0x3C~0x3F 存放 e_lfanew）
            if pos + 0x40 > len(sec_data):
                pos += 2
                continue

            # 2) 读出 e_lfanew（复用第 0 关 pe_common.read_u32），检查是否在合理头范围内
            e_lfanew = pc.read_u32(sec_data, pos + 0x3C)
            if not (0x40 <= e_lfanew <= 0x1000) or (pos + e_lfanew + 6 > len(sec_data)):
                pos += 2
                continue

            # 3) 校验 PE 签名 "PE\x00\x00" 和合法 Machine 架构，彻底过滤偶然撞上的 "MZ" 误报
            pe_sig = sec_data[pos + e_lfanew : pos + e_lfanew + 4]
            machine = pc.read_u16(sec_data, pos + e_lfanew + 4)
            if pe_sig != b"PE\x00\x00" or machine not in MACHINE_MAP:
                pos += 2
                continue

            arch = MACHINE_MAP[machine]
            abs_off = sec_off + pos          # 内嵌 PE 在外层文件里的真实 FileOffset
            inner_rva = sec.VirtualAddress + pos # 加载进内存后对应的 RVA

            # 4) 尝试用 fast_load 解析内嵌 PE，估算它在磁盘上的精确大小，方便直接完整抠出
            inner_size = len(sec_data) - pos
            try:
                inner_pe = pf.PE(data=sec_data[pos:], fast_load=True)
                est_end = inner_pe.OPTIONAL_HEADER.SizeOfHeaders
                for isec in inner_pe.sections:
                    if isec.PointerToRawData > 0 and isec.SizeOfRawData > 0:
                        est_end = max(est_end, isec.PointerToRawData + isec.SizeOfRawData)
                if 0 < est_end <= len(sec_data) - pos:
                    inner_size = est_end
            except pf.PEFormatError:
                pass # 若内嵌 PE 头部不完整或被截断，退回按本节剩余长度导出

            print(f"[!] 节内嵌 PE: {sec_name} | FileOffset=0x{abs_off:08X} | RVA=0x{inner_rva:08X} | Arch={arch} | Size={inner_size} bytes (0x{inner_size:X})")

            if out_dir is not None:
                os.makedirs(out_dir, exist_ok=True)
                safe_name = sanitize_filename(sec_name)
                out_path = os.path.join(out_dir, f"embedded_pe_{embed_idx}_{safe_name}_0x{abs_off:X}.bin")
                with open(out_path, "wb") as f:
                    f.write(sec_data[pos : pos + inner_size])
                print(f"    -> 已抠出内嵌 PE: {out_path}")

            embed_idx += 1
            pos += 2 # 继续往后搜，即使套娃(PE 里再嵌 PE)也能一并抓出

    if embed_idx == 0:
        print("Embedded PE in Sections: None")


# 6. 资源检测与导出：遍历 PE 资源树(3层: 类型 -> ID/名称 -> 语言)，列出大小和熵，大且高熵或内嵌 PE 时告警并可导出
def check_resources(pe:pf.PE,out_dir = None):
    print("\n[Resources]")
    # 没有资源目录时 pefile 不会挂这个属性，先用 hasattr 防 AttributeError
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        print("Resources: None")
        return

    print(f"{'Type':<18} {'ID/Name':<12} {'Lang':<6} {'RVA':<10} {'Size':<10} {'Entropy':<8} Flags")
    print("-" * 80)

    res_idx = 0 # 自增编号，避免同名/同ID资源导出时互相覆盖
    # 第 1 层：资源类型（如 RT_ICON、RT_RCDATA、RT_MANIFEST 或自定义字符串名）
    for res_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if res_type.name is not None:
            type_name = str(res_type.name)
        else:
            # pf.RESOURCE_TYPE 是 pefile 自带的官方资源类型编号字典
            type_name = pf.RESOURCE_TYPE.get(res_type.struct.Id, f"ID_{res_type.struct.Id}")

        if not hasattr(res_type, "directory"):
            continue

        # 第 2 层：资源编号或自定义名称
        for res_id in res_type.directory.entries:
            id_name = str(res_id.name) if res_id.name is not None else str(res_id.struct.Id)

            if not hasattr(res_id, "directory"):
                continue

            # 第 3 层：语言条目，真正的数据 RVA 和大小挂在 .data.struct 上
            for res_lang in res_id.directory.entries:
                if not hasattr(res_lang, "data"):
                    continue

                data_rva = res_lang.data.struct.OffsetToData # 注意：资源条目的 OffsetToData 是 RVA
                size = res_lang.data.struct.Size
                lang_id = res_lang.struct.Id

                # 读取资源原始字节（包 try/except 防止畸形资源 RVA 越界导致脚本崩溃）
                try:
                    raw = pe.get_data(data_rva, size)
                except pf.PEFormatError:
                    print(f"{type_name:<18} {id_name:<12} {lang_id:<6} 0x{data_rva:08X} {size:<10} {'N/A':<8} [!] 读取资源越界")
                    continue

                ent = calc_entropy(raw)
                flags = []
                # 体积大(>=1KB)且高熵(>=7.2)：可能是加密/压缩的隐藏载荷（正常 PNG 图标也可能命中，结合 Type 判断）
                if size >= 1024 and ent >= 7.2:
                    flags.append(f"LargeHighEntropy({ent:.2f})")
                # 资源开头直接出现 MZ 头：高度疑似内嵌隐藏 PE 文件
                if len(raw) >= 2 and raw[:2] == b"MZ":
                    flags.append("EmbeddedPE(MZ)")

                flag_str = "[!] " + " | ".join(flags) if flags else ""
                print(f"{type_name:<18} {id_name:<12} {lang_id:<6} 0x{data_rva:08X} {size:<10} {ent:<8.2f} {flag_str}")

                # 命中告警且命令行指定了 --out 时，导出到新文件供后续 IDA/工具分析
                if flags and out_dir is not None:
                    os.makedirs(out_dir, exist_ok=True)
                    safe_type = sanitize_filename(type_name)
                    safe_id = sanitize_filename(id_name)
                    out_path = os.path.join(out_dir, f"res_{res_idx}_{safe_type}_{safe_id}_{lang_id}.bin")
                    with open(out_path, "wb") as f:
                        f.write(raw)
                    print(f"    -> 已导出: {out_path}")

                res_idx += 1

    if res_idx == 0:
        print("Resources: Empty")


# 7. 导入表检测：收集全部导入函数到集合(set)，检查 R3 危险 API 组合(凑齐才报)与 R0 驱动高危 API
# show_all=True（命令行加 -i / --imports）或导入函数总数 <= 20 时，会展开打印每个 DLL 的具体导入函数清单
def check_imports(pe:pf.PE, show_all:bool = False):
    print("\n[Imports]")
    # 没有导入表时 pefile 不会挂 DIRECTORY_ENTRY_IMPORT 属性
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        # 纯资源 DLL 没有入口点，没有导入表属正常；可执行文件没有导入表极可疑（加壳/API哈希动态解析）
        if pe.OPTIONAL_HEADER.AddressOfEntryPoint == 0:
            print("Imports: None (无入口点模块)")
        else:
            print("[!] Imports: None (无导入表，疑似加壳或全动态哈希解析 API)")
        return

    imported_exact = set()  # 原始函数名集合，如 {"VirtualAlloc", "LoadLibraryW"}
    imported_norm = set()   # 去掉末尾 A/W 后的归一化集合，方便 LoadLibrary 同时匹配 LoadLibraryA/W
    dll_funcs = []          # 列表套元组：[(dll_name, [fn1, fn2, ...]), ...]，保留每个 DLL 的函数明细
    total_funcs = 0

    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll_name = entry.dll.decode("ascii", errors="replace") if entry.dll else "<unknown>"
        funcs = []
        for imp in entry.imports:
            total_funcs += 1
            # 按序号导入的函数 imp.name 为 None：记成 "#序号" 展示，不参与名称 decode
            if not imp.name:
                funcs.append(f"#{imp.ordinal}")
                continue
            fn_name = imp.name.decode("ascii", errors="replace")
            funcs.append(fn_name)
            imported_exact.add(fn_name)
            imported_norm.add(fn_name)
            # 若以 A 或 W 结尾（如 LoadLibraryW / CreateProcessA），也把去掉后缀的基名放进归一化集合
            if len(fn_name) > 1 and fn_name[-1] in ("A", "W"):
                imported_norm.add(fn_name[:-1])
        dll_funcs.append((dll_name, funcs))

    dll_summary = [f"{dll}({len(funcs)})" for dll, funcs in dll_funcs]
    print(f"DLLs ({len(dll_funcs)}), Total APIs ({total_funcs}): " + ", ".join(dll_summary))

    # 入口点非 0 且导入总数极少(<10)：常见于 UPX/自定义壳或大量使用 API 哈希隐藏导入表
    if pe.OPTIONAL_HEADER.AddressOfEntryPoint != 0 and total_funcs < 10:
        print(f"[!] 导入函数总数极少 ({total_funcs})，疑似加壳或使用 API 哈希动态解析")

    hit_any = False

    # 检查 R3 可疑组合：使用集合子集判断 issubset，必须凑齐整组才标 [!]
    for label, combo in SUSPICIOUS_IMPORT_COMBOS:
        if combo.issubset(imported_norm):
            hit_any = True
            print(f"[!] 命中可疑导入组合 [{label}]: {', '.join(sorted(combo))}")

    # 检查 R0 驱动高危 API（精确匹配）
    hit_driver = sorted(api for api in SUSPICIOUS_DRIVER_APIS if api in imported_exact)
    if hit_driver:
        hit_any = True
        for api in hit_driver:
            print(f"[!] 命中高危内核/系统 API: {api} ({SUSPICIOUS_DRIVER_APIS[api]})")

    if not hit_any:
        print("Suspicious Import Combos: None")

    # 按需展开具体导入函数列表：加了 -i/--imports，或者导入很少(<=20，如驱动/加壳样本)时自动展示
    if show_all or total_funcs <= 20:
        for dll_name, funcs in dll_funcs:
            print(f"  [{dll_name}] ({len(funcs)}):")
            # 每行打印 4 个函数，防止单行过长或纵向刷屏
            for i in range(0, len(funcs), 4):
                print("    " + ", ".join(funcs[i : i + 4]))
    else:
        print("  (提示: 命令行加 -i 或 --imports 可展开全部导入函数明细)")


def main():
    parser = ag.ArgumentParser(description = "PE 快速体检工具")  # 1. 新建解析器
    parser.add_argument("target",help="目标路径")         # 2. 声明参数
    parser.add_argument("--out",default=None,help="导出可疑间隙/资源的目录")
    # action="store_true" 表示开关参数：命令行带了 -i/--imports 就为 True，不带默认为 False
    parser.add_argument("-i","--imports",action="store_true",help="展开列出每个 DLL 的全部导入函数")
    args=parser.parse_args()                             # 3. 解析命令行参数
    pe=pf.PE(args.target)
    print(args.target)
    check_basic_info(pe)
    check_sections(pe)
    # 把pe的二进制读进 内存中去 
    with open(args.target,"rb") as f:
        data = f.read()
    check_tls(pe,data)
    check_overlay(pe,data)
    check_section_slack(pe,data,args.out)
    check_embedded_pe(pe,data,args.out)
    check_resources(pe,args.out)
    check_imports(pe,args.imports)

if __name__ == "__main__":
    main()