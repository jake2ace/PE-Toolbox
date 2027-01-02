# PE-Toolbox

[English](README_EN.md) | **简体中文**

个人从零手写的 Python Windows PE 分析工具箱与底层机制学习笔记。项目聚焦 PE 文件格式、磁盘与虚拟内存布局差异、地址换算、静态体检、特征码扫描、Dump 修复与内存差异检测等基础能力，按阶段独立实现并配双语复盘笔记。

![PE 硬盘布局与虚拟内存布局对比](docs/assets/pe-disk-vs-memory.png)

---

## 模块进度

| 阶段 | 模块 | 核心内容 | 状态 | 笔记 |
|---|---|---|---|---|
| 0 | `tools/pe_common.py` | 小端整数读写（`struct`）、页/文件对齐 `align_up`、RVA <-> File Offset 双向换算与边界处理 | ✅ 已完成 | [中文](docs/stage0-pe-rva-file-offset-zh.md) / [EN](docs/stage0-pe-rva-file-offset-en.md) |
| 1 | `tools/triage.py` | PE 快速体检：基础信息、节权限与熵、TLS 回调、Overlay 签名排重、节缝隙、全节区内嵌 PE 抠出、资源 3 层树、可疑导入组合 | ✅ 已完成 | [中文](docs/stage1-pe-triage-zh.md) / [EN](docs/stage1-pe-triage-en.md) |
| 2 | `tools/sigscan.py` | 通配特征码搜索（朴素 + 正则前瞻重叠匹配）、相对地址解析（`capstone`） | 🚧 计划中 | — |
| 3 | `tools/apihash.py` | 常见 API 哈希（FNV-1a 等）导出表反查与变体枚举 | 🚧 计划中 | — |
| 4 | `tools/fixdump.py` | 内存 Dump 节表、基址与导入表修复 | 🚧 计划中 | — |
| 5 | `tools/memdiff.py` | 磁盘映像展开重定位后与内存 Dump 对比，识别常见 Inline/IAT Hook | 🚧 计划中 | — |
| 6 | `tools/fixheader.py` | 纯 `struct` 修复常见畸形 PE 头字段 | 🚧 可选 | — |

---

## 快速开始

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 运行基础自测（不传参数测读写与对齐；传入任意本地 PE 文件额外测双向地址换算）
python tools/pe_common.py
python tools/pe_common.py /path/to/sample.exe

# 对 PE 文件做快速静态体检（-i 展开全部导入函数，--out 导出可疑缝隙/高熵资源/内嵌 PE）
python tools/triage.py /path/to/sample.exe
python tools/triage.py /path/to/sample.exe -i --out dumps/
```

## 仓库说明

- 本仓库仅用于记录 Windows PE 机制学习与静态分析工具开发，不包含任何受保护程序样本或敏感数据。
- 所有工具代码均为手写实现并对照真实 PE 样本验证；部分文档文字经 AI 润色整理。
