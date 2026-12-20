<p align="center"><img src="docs/assets/brand-mark.svg" width="72" alt="Open Shadow AI 标志"></p>

# Open Shadow AI

[English](README.md) | [Français](README.fr.md) | [简体中文](README.zh-CN.md)

[固定 Linux 预发行版 community-linux-bc8103a934ad-preview.1 安装指南：演示或新生产套件（英文）](docs/community-install.md)

[![CI](https://github.com/alebgl77/open-shadow-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/alebgl77/open-shadow-ai/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)


**自托管 AI 发现，每项发现都有证据可查。**

了解环境中出现了哪些 AI 服务与工具、每条信号来自何处，以及它实际能够证明什么。在面向调查的界面中，汇集网络元数据、终端清单和 Microsoft 目录信号。

[**体验演示**](#体验界面) · [**准备 Netskope/Zscaler**](docs/community-quickstart.md#prepare-a-linux-kit)

[企业评估指南（英文）](docs/enterprise-evaluation.md) · [文档](docs/README.md)

> 本项目处于早期阶段，适用于评估和受控试点。每个部署服务于一个组织。投入生产前，请在目标基础设施上完成验收验证。

## 体验界面

从新克隆的 Git 仓库开始，使用已有的 Docker Engine 和 Compose v2 启动独立演示：

```bash
git clone https://github.com/alebgl77/open-shadow-ai.git
cd open-shadow-ai
docker compose -f docker-compose.demo.yml up --build -d
```

打开 [127.0.0.1:8080](http://127.0.0.1:8080)。仅运行维护中的前端，使用独立的 bridge 网络，仅发布 `127.0.0.1:8080`。未配置任何租户；`connect-src 'none'` 阻止浏览器 API 连接，`/api` 路由返回 404。构建会下载公共镜像、npm 包和安全检查输入。运行时使用虚构数据展示九种来源类型、使用情况、治理与关系图，无需后端、存储、采集器、密钥或真实账户。该演示用于体验界面，不验证采集、吞吐量或与真实供应商的互操作性。

直接链接、重新加载和退出演示均保持独立模式。使用重置控件恢复虚构数据；刷新页面会清除修改。停止此演示项目：

```bash
docker compose -f docker-compose.demo.yml down
```

也可使用 Node 方案：在同一检出目录的根目录中，准备 **Node.js 22.22.2+（22.x）** 后运行：

```bash
cd frontend
npm ci
npm run demo
```

该专用演示服务器不提供 API 代理。两种路径详见[社区快速开始（英文）](docs/community-quickstart.md)。

1. 在上述 Compose 地址或 Node 演示服务器显示的地址打开 `/demo`。在**仪表板**上比较过去 7、30 和 90 天的新增发现。移动滑块查看某个 UTC 日期的数据。解读总量前，请检查有多少事件实际报告了模型、词元数或费用。打开**来源与覆盖范围**查看每种来源能够支持哪些判断。
2. 在**发现**中比较 **Perplexity**（DNS 查询）和 **Ollama**（终端报告的信号）。检查证据来源，区分工具存在和实际使用。
3. 打开**策略**，选择**待复查的过期审批**。点击 `catalog-5` 查找 Ollama，核对发现记录中的目录 ID，并比较已过期的试点审批和被取代的旧审批。在 **AI 目录**中搜索 Ollama，查看工具的识别依据。参阅[企业评估指南（英文）](docs/enterprise-evaluation.md)规划试点。

![使用合成演示数据的 Open Shadow AI 简体中文调查仪表板](docs/assets/dashboard-desktop.zh-CN.webp)

## 动态发现示意

三幅无声、带有法语标注的动态图说明 AI 足迹、证据级别和采集器恢复。这些说明性示意图使用合成数据，与上方展示的实际界面不同。

![网络、终端及 AD/Entra 信号汇入 LLM、代码、媒体和 API 类别的示意图；使用合成数据](docs/assets/motion/footprint.gif)

[查看全部三幅示意图（英文参考）](docs/motion.md) · [打开或下载 MP4](docs/assets/motion/footprint.mp4) · [查看静态海报](docs/assets/motion/footprint.webp)

## 为什么选择本项目

- **可检查的证据。** 区分网络观测、已安装资产、目录清单和埋点报告的使用情况。
- **自主掌控的基础设施。** 自托管 API、队列、事件存储和界面。
- **循序渐进的采用方式。** 从一个日志来源或少量受管设备的试点开始。
- **开放的目录。** 审查并贡献分类所依据的签名。
- **如实呈现缺口。** 缺失信号保持未知；DNS 请求不能证明提示词或账单。

## 未来方向

看清足迹，理解风险，保持掌控。[六阶段路线图](docs/zh-CN/roadmap.md)规划了更丰富的发现、智能体可见性、可选本地分析、引用证据的调查、明确启用的使用管控，以及持续验收验证。每个未来阶段都有可测量的交付门槛；候选技术仍只是待评估的方案。

## 快速开始

如果已经运行了演示，请先停止它并返回仓库根目录。如果已经克隆仓库，请跳过下面的 `git clone` 和 `cd open-shadow-ai` 两行。

准备 Linux 生产套件需要 Git **2.45+**、带 `venv` 的 Python **3.12+**，以及显式安装并经过哈希锁定的 PyYAML 准备依赖：

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes --no-deps --only-binary=:all: -r requirements/community.lock
.venv/bin/python scripts/community-setup.py --output "$HOME/shadai-production"
```

离线向导默认使用英语，可通过 `--lang fr` 使用法语。向导收集 **Netskope 和 Zscaler 两者**的公共设置，创建一个**新的**封存套件，绝不询问密钥、密码或私有证书。它不会安装 Docker、修改防火墙或 systemd，也不会启动生产服务。请保留公共配置以便升级。[社区快速开始（英文）](docs/community-quickstart.md#prepare-a-linux-kit)介绍现有安装 UUID 的保留和高级设置；随后按[生产部署指南（英文）](docs/linux-production.md)配置证书、核心密钥、注册与分阶段启用。

下方现有的本地全栈试点需要 Git、Python 3.12+，以及可正常使用的 Docker Engine 和 Compose v2。项目不附带 Docker 运行时。此试点界面通过 HTTP 绑定本地主机；远程终端代理需要 HTTPS 反向代理。

```bash
set -e
git clone https://github.com/alebgl77/open-shadow-ai.git
cd open-shadow-ai
bash scripts/bootstrap.sh
docker compose config --quiet
docker compose up -d --build api ingest-worker correlation-worker purge-worker frontend
for attempt in $(seq 1 30); do
  if MSYS2_ARG_CONV_EXCL='*' docker compose exec -T api python /app/entrypoint.py python -m shadai.workers.redis_lifecycle reconcile --execute --legacy-writers-stopped; then break; fi
  if [ "$attempt" = 30 ]; then exit 1; fi
  sleep 2
done
docker compose up -d --wait --wait-timeout 180 api ingest-worker correlation-worker purge-worker frontend
docker compose run --rm api python -m shadai.cli create-admin
```

Windows 上，先准备可信的检出目录，并在 PowerShell 中运行 `./scripts/bootstrap.ps1`。然后在 Git Bash 中使用同一检出目录和 Docker 上下文：先运行 `set -e`，再运行上方代码块中的 Compose 命令，跳过 `bash scripts/bootstrap.sh`。重试循环需要 Bash，不能直接在 PowerShell 中运行。逐次调用的前缀 `MSYS2_ARG_CONV_EXCL='*'` 可防止 [Git Bash 路径转换](https://www.msys2.org/docs/filesystem-paths/)改写容器路径，不会修改全局环境设置。两个引导程序均保留已有机密值与配置；使用 `-DryRun` 或 `--dry-run` 预览。

核对与重建之前，等待新工作进程初始化实际 Redis 组；如仍在初始化，则重试。升级时，在启动带索引的新版本之前，停止所有旧版写入程序/工作进程/重放客户端。就绪检查要求保留结构已完成核对与重建。有关故障行为及隔离演练，参见[队列保留（英文参考）](docs/queue-retention.md)与[验收验证（英文参考）](docs/production-qualification.md)。

打开 [localhost:3000](http://localhost:3000)。PostgreSQL 迁移由 `migrate` 服务在 API 启动之前执行；新的事件存储卷会加载三个 ClickHouse 结构文件。[更新现有安装（英文参考）](docs/deployment.md#updates)时，需要单独执行 ClickHouse 迁移。

采集器需要明确启用：

```bash
docker compose --profile syslog up -d
# After configuring Entra IDs and its separately provisioned client-secret file:
docker compose --profile entra up -d
```

AD 导出与终端安装由运维人员执行，流程见 [Microsoft 指南（英文参考）](docs/microsoft.md)。安装服务器不会自动扫描设备群。

管理员可以在**来源与覆盖范围**中注册限定范围的采集器，私下配置其一次性密钥，并执行轮换或撤销。终端、网络和 syslog 采集器具有设定上限的持久投递队列；流水线状态区分待处理工作、保留条目和未知的采集丢失。注册、重启恢复、经过身份验证的监控和身份保留见[运维指南（英文参考）](docs/collector-operations.md)。

可选 [OIDC 登录与 SCIM 预配（英文参考）](docs/sso-scim.md)管理控制台访问，支持 Microsoft Entra ID。基础部署关闭这两项功能，其凭据与清单采集器相互独立。本地管理员登录仍可用于恢复。

## 当前交付内容

下表描述仓库中的源代码。请查阅[文档和预发行版可用性](docs/README.md)了解版本差异，并记录评估所用的准确提交、配置和镜像摘要。验收资料见[实施手册](docs/zh-CN/README.md)、[10 月 15 日审计记录](docs/zh-CN/audit-remediation-2026-10-15.md)和[仓库治理](docs/zh-CN/repository-governance.md)。

控制台在登录前后均提供英语、法语和简体中文。语言偏好保存在浏览器中，偏好不可用时默认使用英语。原始来源值与 API 标识保持原样。

| 能力 | 状态与实际边界 |
|---|---|
| React 调查界面、目录和治理流程 | 已实现；需使用自身数据评估 |
| DNS/代理解析器与 syslog 采集器 | 已实现；解析器和监听器必须与来源匹配 |
| [被动网络分析（英文参考）](docs/network-analysis.md) | Zeek/Suricata/TShark 元数据导入、可选离线 PCAP 或明确启用的实时传感器，以及 `/network` 证据视图；观测到名称不能证明 AI 请求 |
| [AI 关系图](docs/zh-CN/cartography.md) | 全来源证据拓扑、同一窗口内的事件详情、上报的模型与测量值；来源和证据筛选、明确覆盖范围，以及网络／安装清单 3D 视图 |
| [OTLP JSON 元数据导入器（英文）](docs/otel.md) | 通过限定来源的摄取导入受支持的 GenAI 追踪元数据；验收选定的插桩层，缺失用量仍为未知 |
| [持续 OTLP/HTTP 与企业代理采集（英文）](docs/continuous-collection.md) | 可选 OTLP JSON/protobuf/gzip 接收器、Netskope Application 和 Zscaler Cloud NSS Web；独立私密凭据与持久缓冲；代理观察不代表已验证的推理使用 |
| 终端代理 | 已实现进程/容器/运行时/扩展清单；操作系统和设备群部署验证待完成 |
| 浏览器扩展清单 | 已实现：在运行代理 0.3.0 的主机上记录可访问本地用户/配置文件的逐安装状态（版本、启用状态、安装来源、用户、配置文件），并在**扩展**页面提供版本变更历史与经审计的导出；属于存在证据，按身份保留窗口保存，不表示使用 |
| Microsoft Entra 采集器 | 已实现服务主体清单与可选权限授予采集；AI 匹配需要审核后的应用 ID 映射；实际租户验证待完成 |
| 本地 Active Directory | 限定 OU 范围的只读 PowerShell 导出器；RSAT/实际 AD 验证待完成 |
| 通用事件接入 | 经过身份验证、批次设有上限；自定义适配器仍需自行集成 |
| 采集器注册与恢复 | 限定范围的一次性凭据、轮换/撤销、有上限的本地持久化队列及显式死信重放；须核对部署提交对应的原生/存储 CI 结果 |
| 模型/词元数/成本证据 | 接收明确提供的埋点元数据；网络日志无法生成这些值 |
| 其他目录（LDAP、Okta、Google Workspace） | 可使用自定义接入契约；原生连接器在规划中 |
| Docker Compose | 提供部署包及 CI 服务冒烟检查；首次运行需验证 |
| Kubernetes | 使用外部存储的基础配置；集群、入口、备份和扩容验证待完成 |
| OIDC SSO 与 SCIM 2.0 控制台预配 | 已实现可选子集并提供 Entra 配置指南；实际租户互操作验证待完成 |
| 隔离的多租户、自动化设备群管理 | 规划中；目前每个安装仅服务一个组织 |
| 在线阻断、提示词 DLP、完整行为分析 | 不在当前产品范围内 |

## 架构

![Open Shadow AI 数据流，从信号来源经认证 API 到调查控制台](docs/assets/architecture.svg)

[可编辑的 draw.io 图](docs/assets/architecture.drawio) · [Mermaid 与数据流（英文参考）](docs/architecture.md)

为保持兼容，Python 包名和环境变量前缀继续使用 `shadai`。项目的公开名称为 **Open Shadow AI**。

## 证据、隐私与边界

默认配置不存储 URL 路径、查询字符串或用户代理。接入时，路径（不含查询字符串）和用户代理在内存中与目录模式比较，匹配范围限定于各产品的主机；仅保留匹配的目录项。设置 `privacy.match_transient_signals: false` 可跳过该比较。用户名、设备标识和目录导出应视为个人或组织数据。根据部署情况设置保留期和访问权限。

每次观测的身份成员关系独立过期（默认最多 30 天）；显示的计数是观测到的不同标识，不是员工人数。可选的服务器假名化影响新处理，不会清理历史或明文本地队列。风险评分保留最近一次计算快照，并提供可空的计算时间和过期标记。历史清理是显式执行、范围受限的维护操作；参见[身份保留与假名化（英文参考）](docs/collector-operations.md#retain-and-pseudonymize-identities)。

DNS 解析表明与域名有关的联系，不表示已完成 AI 交互。已安装的扩展或目录应用表示存在或权限，不表示使用。浏览器扩展清单用于事件审查，不用于员工监控：逐行数据与导出仅限分析员和管理员，当前隐私设置适用于新处理的主机与用户标签，现有标签可能保留此前形式，直到收到下一次快照，记录随身份保留窗口过期。模型标识属于声明的证据；词元总数与成本需要埋点。除非已与服务商账单核对，否则成本计算仍为估算。

未受管设备、未被观测的加密 DNS、本地工具、共享域名、SaaS 内嵌 AI 和绕过网关的流量都可能造成缺口。参见[覆盖指南（英文参考）](docs/collectors.md)与[市场分析（英文参考）](docs/market-analysis.md)。

## 参与贡献

阅读[贡献指南（英文参考）](CONTRIBUTING.md)，提交范围较小、可复现的变更，并为采集器提供合成测试样例。根据[安全策略（英文参考）](SECURITY.md)私下报告漏洞。

采用 [Apache-2.0](LICENSE) 许可证。版权所有：Open Shadow AI 贡献者。

有关容量与部署，参见[容量规划（英文参考）](docs/capacity.md)。吞吐量结论需要依据自身工作负载进行测量。

## 作者

由 **[Alexandre Beguel](https://github.com/alebgl77)** 构建和维护。他是常驻巴黎的智能体 AI 架构师和外部首席 AI 官（CAIO），专注于生产级生成式 AI、LLMOps、LLM FinOps 以及基于证据的 AI 治理。[beguel.com](https://beguel.com/) · [LinkedIn](https://www.linkedin.com/in/beguel/) · [英文、法文和西班牙文个人主页](https://alebgl77.github.io/)
