# AI Top Priority White List for VPN (`subscription-hardener`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
[![Data Source: v2fly DLC](https://img.shields.io/badge/Rules-v2fly%2Fdomain--list--community-2ea44f.svg)](https://github.com/v2fly/domain-list-community)
[![Clients: FlClash & Shadowrocket](https://img.shields.io/badge/Clients-FlClash%20%7C%20Shadowrocket-0ea5e9.svg)](#三双端默认策略对比)

一套面向 **FlClash / Mihomo（Windows / Android）** 与 **Shadowrocket（iOS）** 的代理配置硬化与确定性构建工具（**AI Agent Skill + 零第三方依赖 Python 工具链**）。

以官方 **[v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)（DLC）** 为唯一骨干数据源，兼容**自建 VPS（单机 / 多机中转）**与**常见机场订阅**，一键输出**零外部规则集依赖、AI 服务最高优先级免疫误杀、海外商业广告全放行、五巨头遥测精准拦截、国内去广告与防 DNS/WebRTC 泄露**的单文件生产级配置。

> **快速直达**：[核心理念](#一核心设计理念v21) · [0-9 层架构](#二0-9-层分流架构一览) · [双端默认策略](#三双端默认策略对比) · [快速上手](#四快速上手) · [客户端设置清单](references/app_settings_guide.md) · [IP 反送中全端指引](docs/ip-anti-cn-guide.md)

---

## 一、核心设计理念（v2.1）

相较早期依赖外部 HTTP 规则集、动辄 5 万+ 规则或误杀海外商业组件的配置方案，当前 **v2.1 纯 DLC 架构**聚焦 4 条核心原则：

1. **单一官方真源，零外部规则集依赖**
   - 骨干域名完全由官方 `v2fly/domain-list-community`（支持 `--fetch-dlc` 自动拉取并校验 `.sha256sum`，或读取本地 `data/` 目录）与内置精筛规则（`rule_catalog.py`）确定性组装。
   - 构建 FlClash `.yaml` 时，对输入基础配置**仅保留 `proxies`、`proxy-groups`（及可选 `proxy-providers`）**，彻底丢弃原配置自带的 `dns`、`rules` 与远端 HTTP `rule-providers`，仅保留 `private` 与 `cn-domain` 两个原生 `type: inline` 内联规则集。
2. **AI 最高优先级与功能基础设施免疫**
   - OpenAI / Anthropic / Google AI / Meta AI / Copilot / xAI 及 `DLC/category-ai-!cn` 全部置顶第 2 层，同层保留登录人机验证（`arkoselabs.com`）、支付（`stripe.com`）、特性开关（`statsig*` / `launchdarkly.com` / `featuregates.org`）、证书校验（`identrust.com`）与语音通道（`livekit.cloud`）等必要组件，杜绝误杀导致的登录失败或白屏。
3. **「海外克制放行 + 五巨头精准遥测 + 国内去广告」隔离策略（v2.1 重点升级）**
   - **海外商业广告与非五巨头海外遥测全部放行（`PROXY`）**：彻底移除 `DLC/category-ads-all`、海外厂商 `@ads`（Google / Meta / Apple / Microsoft）、第三方海外广告联盟、`doubleverify`/`dv.tech` 与 `copilot-telemetry*`，确保海外商业站点、广告归因与风控校验链路零误伤。
   - **五巨头遥测精准 `REJECT`**：仅针对 **Google、Meta、TikTok、OpenAI、Anthropic** 的遥测埋点精确拦截——高优先级父域代理前分别置顶 OpenAI（`bzr.openai.com`、`openai.qualtrics.com`）、Google（`firebaselogging-pa` / `crashlyticsreports-pa` / `clientmetrics-pa.googleapis.com`）与 Meta（`ep2` / `pixel` / `an.facebook.com`），第 3 层收口 TikTok / Pangle / Sentry / Datadog / Honeycomb / Fathom / Segment / `app-measurement.com`；同时豁免 `video-stats.video.google.com`，不影响 YouTube 观看历史与进度同步。
   - **保留国内去广告与纯技术防护**：继续拦截国内商业广告（`DLC/cn @ads|@telemetry` + 44 条国内及 Google `-cn` 广告后缀 + 16 条精确埋点/死域）、QUIC（UDP `443`）、PCDN/STUN 降噪（`:8567` 与 37 条规则）、Safari 安全浏览假报错防护（`proxy-safebrowsing.googleapis.com`）及 `ipv6.msft*` 防超时，同时严格豁免 `DLC/category-httpdns-cn`（如 B 站 / 微信 HTTPDNS）与 7 条功能/推送接口；第 3 层精简至约 **500 条 `REJECT`**。
4. **全链路防泄露 + 确定性质量门禁**
   - **底层防泄露**：双端默认禁 IPv6；FlClash 采用纯 IP 海外 DoH（`1.1.1.1` / `8.8.8.8`）、阿里纯 IP 国内 DoH/DoT、13 域国内高频广告 DNS `0ms` 短路、`profile` 持久化、VLESS `xudp` 与 `sniffer` 白名单；Shadowrocket 采用阿里纯 IP `#no-h3` DoH 并设 `dns-direct-fallback-proxy = false` 杜绝死域倒灌代理。
   - **自建节点防回环**：支持 `--direct-cidr`（可多次传入）与 FlClash 专属 `--auto-direct-proxy-ips`，自动将自建单机 / 多机中转的纯 IP 节点置顶第 1 层 `DIRECT,no-resolve`。
   - **双层自动校验**：构建末尾自动执行 `audit_subscription.py --strict`（含 **31 项**遥测拦截正向断言 + **17 项**海外商业广告不误拦负向守护 + **37 项**检测站锚点），并可选通过 `verify_runtime.py` 调用无头 Mihomo 内核执行 **137 路**三向真实路由探测。

---

## 二、0-9 层分流架构一览

内核严格按 **「从上到下、首次命中即停」** 执行；`RuleEmitter` 在构建期仅对同动作规则做安全去重并规范化全部 `IP-CIDR` / `IP-CIDR6` 主机位，绝不跨动作吞并例外规则。

```mermaid
flowchart TD
    L0["第 0 层 · 底层硬化\n禁 IPv6 / 纯 IP DoH / Sniffer / Fake-IP / VLESS xudp"]
    L1["第 1 层 · DIRECT\n自建 VPS 防回环 CIDR + 局域网 / DLC private"]
    L15["第 1.5 层 · QUIC & PCDN 治理\n腾讯广告 UDP 拦截 -> QQ/微信 UDP 放行 -> 其余 UDP 443 & :8567 拦截"]
    L2["第 2 层 · AI 最高优先级 (PROXY)\n父域前置五巨头精确遥测 REJECT -> OpenAI / Anthropic / Google / Meta / Copilot / xAI / 必要组件"]
    L3["第 3 层 · 精准拦截 (约 500 条 REJECT)\n五巨头遥测 + 国内商业广告 & Google -cn + PCDN/STUN\n(豁免国内 HTTPDNS 与 7 条功能接口，海外商业广告不拦)"]
    L45["第 4–5 层 · PROXY\nGitHub / Apple 分支 / 37 个 IP·DNS·WebRTC 检测站"]
    L6["第 6 层 · 边界拆分\nApple 情况 A 直连 (仅 SR) + 微软直连/代理精确边界 + amazon.cn"]
    L7["第 7 层 · 海外主干 (PROXY)\n清洗版 DLC geolocation-!cn (保留海外商业广告直出代理)"]
    L8["第 8 层 · 国内直连 (DIRECT)\nWindows 更新/微软直连 + DLC cn + 国产 AI + 自动差集 Delta + GEOIP,CN"]
    L9["第 9 层 · 终极兜底 (PROXY)\nFlClash MATCH / Shadowrocket FINAL + google.cn 重写"]

    L0 --> L1 --> L15 --> L2 --> L3 --> L45 --> L6 --> L7 --> L8 --> L9
```

| 层级 | 核心职责与动作 | 关键规则摘要 |
| :--- | :--- | :--- |
| **第 0 层** | 底层网络、DNS 与连接硬化 | 禁 IPv6；FlClash 纯 IP 海外 DoH、13 域广告 DNS `rcode://name_error` 短路、`profile` 持久化、VLESS `xudp`、测速组 HTTPS+`lazy: true`；SR 纯 IP `#no-h3` DoH、`dns-direct-fallback-proxy = false` |
| **第 1 层** | 局域网 / VPS 防回环 → `DIRECT` | 可选 `--direct-cidr` / `--auto-direct-proxy-ips` + RFC1918 / IPv6 私有 CIDR（`,no-resolve`）+ `DLC/private` |
| **第 1.5 层** | QUIC 与 PCDN `:8567` 治理 | 先拦 `gdt`/`e`/`bugly.qq.com` 广告 UDP → 放行 QQ/微信 UDP（FlClash 含 9 个进程裸 IP 兜底）→ 拦截其余 UDP `443` 与 `:8567` |
| **第 2 层** | AI 置顶 + 五巨头前置遥测 → `PROXY` | 2.1 OpenAI（前置 `bzr.openai.com` / `openai.qualtrics.com` `REJECT`）；2.2 Anthropic；2.3 Google（前置 3 条遥测 + Safari `proxy-safebrowsing` `REJECT`，豁免 `video-stats`）；2.4 Meta（前置 `ep2`/`pixel`/`an.facebook.com` `REJECT`）/ Copilot / xAI / 独立 AI；2.5 `statsig*` / `disneyplus.bn5x.net` |
| **第 3 层** | 五巨头遥测 + 国内去广告 + PCDN → `REJECT` | `DLC/cn @ads|@telemetry` + 44 条国内及 Google `-cn` 后缀 + 20 条第 3 层五巨头遥测 + 16 条精确埋点/死域 + 37 条 PCDN/STUN；豁免 `category-httpdns-cn` 与 7 条功能端点，**不拦截海外商业广告** |
| **第 4 层** | 平台补充、`DLC/github`、Apple 分支 → `PROXY` | 日志验证增量 + `DLC/github` + `DLC/apple-intelligence` + Safari OHTTP + Apple 情况 A/B 分支 |
| **第 5 层** | IP / DNS / WebRTC 检测站 → `PROXY` | `1ms.dog` / `1msapp.com` / `1ms.one` + `DLC/category-ip-geo-detect`（覆盖 37 个审计锚点） |
| **第 6 层** | Apple 直连（仅 A）+ 微软边界 / `amazon.cn` | 情况 A 下 App Store / iCloud / Apple CIDR 直连；`cn.bing.com` / NCSI / 微软 Akamai 专用 CDN 直连、`ipv6.msft*` `REJECT`、国际 `bing.com` / OneDrive 8 域代理 |
| **第 7 层** | 清洗版海外主干 → `PROXY` | `DLC/geolocation-!cn`（保留海外商业广告直出代理；自动剔除 `@cn`、显式拦截项、宽关键词 `aws`/`amazon`、微软直连域及情况 A Apple 域）+ 海外增量 |
| **第 8 层** | Windows 更新 + 国内直连 → `DIRECT` | 清洁 `DLC/microsoft` + 净除国内广告后的 `DLC/cn` + `category-ai-cn` + 自动差集 Delta（按当前 DLC 快照动态补齐 `123clouddrive.net` / `qnqcdn.net` 等未覆盖条目）+ `GEOIP,CN,DIRECT,no-resolve` |
| **第 9 层** | 终极兜底 → `PROXY` | FlClash：`MATCH,<主代理组>`；Shadowrocket：`FINAL,PROXY` + `[URL Rewrite]` / `[MITM]`（`*.google.cn`） |

---

## 三、双端默认策略对比

| 维度 | FlClash / Mihomo（Win / Android `.yaml`） | Shadowrocket（iOS `.conf`） |
| :--- | :--- | :--- |
| **产物形态** | 单文件纯内联 `.yaml`（仅 `private` + `cn-domain` 两个 `type: inline` 规则集） | 单一精简完整 `.conf`（纯 LF 无 BOM，不写死 `[Proxy]`，自动对接首页节点） |
| **Apple 默认分流** | **情况 B（`--apple b`）**：Apple 全生态走代理（可传 `--apple a` 切换） | **情况 A（`--apple a`）**：仅 Apple Intelligence / News / TV+ / Siri / Safari OHTTP 走代理，App Store 与 iCloud 直连 |
| **微软与系统更新** | `windowsupdate.com` / `microsoft.com` / `office.com` / `cn.bing.com` / NCSI / 微软 Akamai CDN 直连；国际 `bing.com` / Copilot / OneDrive 核心 8 域代理 | 与 FlClash 保持一致的微软直连与代理精确拆分 |
| **QUIC 与微信/QQ UDP** | 腾讯广告 UDP 443 `REJECT` → QQ/微信 8 域及 9 个进程裸 IP `GEOIP,CN` 白名单 `DIRECT` → 其余 UDP 443 & `:8567` `REJECT` | `block-quic = always-allow`（不抢先截断）+ 腾讯广告 UDP `REJECT-NO-DROP` → QQ/微信 8 域 UDP `DIRECT` → 其余 UDP 443 & `:8567` `REJECT-NO-DROP` |
| **自建 VPS 防回环** | 支持 `--auto-direct-proxy-ips` 自动提取 `--base` 节点纯 IP，或多次传 `--direct-cidr` | 支持多次传 `--direct-cidr <VPS_IP>/32` |

---

## 四、快速上手

### 1. 作为 AI Agent Skill 安装

将仓库克隆到 AI 编程助手（如 Antigravity / Claude Code 等）的全局或工作区 `skills` 目录即可自动加载：

```bash
git clone https://github.com/Franklin-cit/AI-top-priority-white-list-for-VPN.git ~/.gemini/config/skills/subscription-hardener
```

### 2. 直接通过命令行构建与校验

仅需 **Python 3.10+**（主构建与静态审计脚本零第三方依赖；建议统一加 `-B` 避免生成 `__pycache__`）：

```bash
# 1. 构建 Shadowrocket (iOS) 完整无冲突版（首次传 --fetch-dlc 自动拉取并校验官方 DLC SHA-256）
#    自建单机/多机可多次追加 --direct-cidr <VPS_IP>/32 置顶第 1 层防回环
python -B scripts/build_subscription.py \
  --mode sr \
  --dlc-source path/to/dlc.dat_plain.yml --fetch-dlc \
  --direct-cidr <VPS_IP>/32 \
  -o path/to/out_sr.conf

# 2. 构建 FlClash / Mihomo (Win/Android) 单文件纯内联版
#    仅提取 base.yaml 的 proxies / proxy-groups / 可选 proxy-providers；
#    自建多机/中转传 --auto-direct-proxy-ips 自动将纯 IP 节点置顶第 1 层直连防回环
python -B scripts/build_subscription.py \
  --mode flclash \
  --dlc-source path/to/dlc.dat_plain.yml \
  --base path/to/base.yaml \
  --auto-direct-proxy-ips \
  -o path/to/out_flclash.yaml

# 3. 独立执行离线静态严格质检（构建末尾也会自动跑一遍，遇任何错误或警告返回非零退出码）
python -B scripts/audit_subscription.py --mode sr --profile full --strict path/to/out_sr.conf
python -B scripts/audit_subscription.py --mode flclash --strict path/to/out_flclash.yaml

# 4. 可选：调用本地 Mihomo 内核执行 137 路真实路由探测（44 PROXY / 38 DIRECT / 55 REJECT）
python -B scripts/verify_runtime.py --config path/to/out_flclash.yaml --prepare-env --proxy-url http://127.0.0.1:7890
python -B scripts/verify_runtime.py --config path/to/out_flclash.yaml --mihomo path/to/mihomo
```

<details>
<summary>展开查看常用可选参数说明</summary>

- **`build_subscription.py`**：
  - `--dlc-source`：支持 `dlc.dat_plain.yml` 文件或本地 `domain-list-community/data/` 目录；
  - `--fetch-dlc`：从官方 Release 拉取最新 `dlc.dat_plain.yml` 并自动完成 `.sha256sum` 校验；
  - `--direct-cidr <IP/CIDR>`：可多次传入，构建前强校验 IPv4/IPv6 格式，置顶第 1 层 `DIRECT,no-resolve`；
  - `--auto-direct-proxy-ips`：仅 `--mode flclash`，自动扫描 `--base` 中 `proxies:` 的非局域网纯 IPv4/IPv6 `server:` 地址注入第 1 层防回环直连；
  - `--apple auto|a|b`：覆盖双端默认 Apple 策略；
  - `--proxy-group "<组名>"`：手动指定 FlClash 主策略组名；
  - `--user-conf <个人补充.conf>`：SR 仅用于合并少量个人 `PROXY`/`DIRECT`/`REJECT` 补充规则，**切勿传入机场原生 `.conf`**；
  - `--broad-auth0`：放宽整域 `auth0.com` 代理（默认仅通过 `openai.com` 放行 `auth0.openai.com`）；
  - `--drop-geoip-cn`：FlClash 极端低内存环境下省略末尾 `GEOIP,CN`；
  - `--name` / `--desc`：自定义 Shadowrocket 配置头名称与说明。
- **`verify_runtime.py`**：`--env-dir <geoip目录>`、`--allow-active-proxy`、`--expect-proxy` / `--expect-direct` / `--expect-reject`。

</details>

---

## 五、配套客户端设置与 IP 反送中指引

配置文件只是防泄露的一半，客户端与系统级开关同样关键：

- **双端客户端开关与 Hysteria2 带宽调优**：导入前请务必核对 **[references/app_settings_guide.md](references/app_settings_guide.md)**
  - **FlClash**：Windows 以管理员运行并开启 **TUN**、关闭 `追加系统DNS`、开启 `绕过私有路由地址`；Android 手动开启 `VPN → DNS 劫持`、关闭系统「私人 DNS」与 `VPN → IPv6`；
  - **Shadowrocket**：全局路由选 **「配置」**、删旧重导后开关**飞行模式 5 秒**清 DNS 缓存、开启节点 **UDP 转发**、保持 **禁用 STUN**。
- **全端「IP 反送中」设置指引（Windows / Android / iPhone）**：如果你使用干净的独享 / 海外 IP，想防止被 Google 误标为中国大陆，推荐直接按 **[docs/ip-anti-cn-guide.md](docs/ip-anti-cn-guide.md)**（含电脑端 20 张已脱敏并带红/绿框标注的操作截图 + 手机端 Android / iPhone 完整防定位泄露步骤）一步步配好，并用 `https://check.1ms.dog/zh-cn/` 完成验收。

---

## 六、项目目录结构

```text
AI-top-priority-white-list-for-VPN/
├── LICENSE                                    # MIT 开源许可证
├── README.md                                  # 项目总览、架构说明与快速上手
├── SKILL.md                                   # AI Agent Skill 触发定义与五步标准工作流
├── .gitignore                                 # 忽略缓存、临时 DLC 文件与本地生成产物
├── docs/
│   ├── ip-anti-cn-guide.md                    # IP 反送中全端设置指引（Windows 图文 + Android + iPhone）
│   └── images/ip-anti-cn/                     # 20 张电脑端脱敏并带红/绿框标注的操作截图
├── references/
│   ├── requirements_and_implementation.md     # 需求总览（R1~R9）、实现方案与常见坑位对照
│   ├── app_settings_guide.md                  # FlClash (Win/Android) 与 Shadowrocket (iOS) 设置与 HY2 调优清单
│   └── curated_domains.md                     # 第 0 层模板与第 1~9 层精筛域名明细
└── scripts/
    ├── yaml_utils.py                          # 零第三方依赖 YAML 块/流式解析与注释处理公共模块
    ├── dlc_catalog.py                         # v2fly/domain-list-community 解析器与 SHA-256 拉取器
    ├── rule_catalog.py                        # 双端共享规则与精筛域名真源（零隐私硬编码）
    ├── build_subscription.py                  # 配置组装器：DLC + rule_catalog + 节点按 0–9 层生成单文件配置
    ├── audit_subscription.py                  # 离线静态质检脚本（--strict 遇错/警告即拦截）
    └── verify_runtime.py                      # 可选：无头 Mihomo 内核 137 路三向真实路由探测脚本
```

---

## 七、数据来源、隐私红线与免责声明

- **规则与内核来源**：
  - 骨干域名分类：[v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)
  - 本地验证内核：[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)
- **零隐私承诺**：本仓库全部脚本与文档均不含任何代理服务器 IP、节点域名、订阅链接、UUID/密钥凭据、服务商名称或本地个人路径；请勿将包含个人实机节点凭据的产出 `.yaml` / `.conf` 提交至公开仓库。
- **免责声明**：本项目仅用于客户端分流规则清洗、冲突消除与配置审计验证，不提供任何代理服务器或网络接入服务。请使用者严格遵守所在国家与地区的法律法规。

## License

[MIT](LICENSE)
