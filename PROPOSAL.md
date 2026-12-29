# MoonBit 开源黑客松项目申报书（Proposal）

## 1. 项目名称
**moonsmpp**（`PIS567/moonsmpp`）

## 2. 项目简介
`moonsmpp` 是一个**零外部依赖、纯 MoonBit 实现**的 **SMPP v3.4 / v5.0（Short Message Peer-to-Peer）电信短信网关二进制协议核心库与诊断 CLI**，同时支持 `wasm-gc`、`wasm`、`js` 与 `native` 多后端。

它以 **Sans-I/O（传输层解耦）** 架构提供：
1. 有界大端序 SMPP 报文编解码器（覆盖 26+ 标准 PDU、C-Octet 长度与 NUL 边界校验、非零状态码响应空包体规则）；
2. 40+ 标准与厂商扩展可选参数（TLV）编解码器及类型化注册表；
3. TCP 流式分帧解包器（`StreamDecoder`），确定性处理粘包、半包与超长恶意帧；
4. 3GPP TS 23.038 短信文本编码引擎（GSM-7 默认表与扩展表、UCS-2 / UTF-16BE 中文与 Emoji、Latin-1）与 UDH（8-bit / 16-bit）/ SAR TLV 长短信自动拆分与乱序重组；
5. SMPP 附录 B 状态报告（Delivery Receipt / DLR）结构化解析与生成；
6. 确定性 ESME / SMSC 会话状态机（状态迁移矩阵校验、单调序列号分配、滑动窗口流控、超时与 `enquire_link` 保活调度）；
7. 抓包/十六进制流量合规审计器与完整可运行 CLI。

## 3. 项目方向与生态定位（通用性说明）
- **方向**：基础软件 / 通信协议库 / 开发者工具。
- **生态增量与边界说明**：截至 2026 年 12 月，`mooncakes.io` 尚无任何 SMPP 协议库（`moon search smpp` 为空）。现有 `chen333w/moon-sms-pdu` 聚焦 3GPP TS 23.040 蜂窝调制解调器 AT/TPDU 层，而 `moonsmpp` 聚焦运营商短信中心（SMSC）与企业网关（ESME）之间的 **TCP/IP SMPP v3.4/v5.0 应用层二进制协议、TLV、流式分帧、会话状态机与回执对账**，两者协议层与使用场景完全互补、零重叠。
- **非目标（明确边界）**：本库坚持 Sans-I/O 设计，不绑定特定 OS Socket / TLS 驱动，不内置商业短信网关计费后台，以确保所有逻辑可 100% 离线确定性测试并无缝嵌入 Native 服务、Node/Deno 或浏览器 Wasm 诊断工具。

## 4. 预期使用场景（至少 3 个完整场景）
1. **企业通知/验证码短信网关（ESME 客户端）**：通过 `Session` 状态机与 `encode_pdu` / `StreamDecoder` 接入运营商或聚合短信网关，自动处理中英文混合长短信的 UDH/SAR 分片、滑动窗口背压与 `enquire_link` 心跳保活，并借助 `parse_dlr` 实时对账运营商回执。
2. **离线 SMPP 流量排查与 CI 回归测试（协议审计 CLI / Wasm 工具）**：运维或测试工程师将抓包导出的十六进制 SMPP 报文流输入 `audit_trace` / CLI，自动检测粘包截断、`short_message` 与 `message_payload` TLV 互斥冲突、UDHI 标志位不一致、非法状态迁移及未配对序列号，输出可读或 JSON 报告。
3. **无真实运营商环境的 SMSC 仿真与集成测试**：开发团队在本地 CI 中使用 `Session::new(Smsc, ...)` 构建确定性内存态 SMSC 模拟器，对上游业务系统的 bind、submit_sm、长短信重组、状态回执投递与限流错误码（`ESME_RTHROTTLED` / `ESME_RMSGQFUL`）进行 100% 可复现的端到端测试。

## 5. 拟实现的核心功能清单
- [x] SMPP v3.4 / v5.0 命令 ID、错误码、TON/NPI、DataCoding、ESM Class 位域建模
- [x] 完整大端序有界二进制编解码器（26+ PDU + 40+ 标准 TLV + 厂商 TLV 保留）
- [x] TCP 流式粘包/半包解帧器（`StreamDecoder`）与最大帧长防护
- [x] GSM-7（含 `0x1B` 扩展表）、UCS-2/UTF-16BE、Latin-1 编码解码与自动分段计数
- [x] 8-bit/16-bit UDH 与 SAR TLV 长短信分片及乱序重组器（`MultipartReassembler`）
- [x] SMPP 附录 B Delivery Receipt（DLR）解析器、生成器与 `deliver_sm` 联合提取
- [x] Sans-I/O ESME/SMSC 会话状态机（状态迁移矩阵、窗口流控、心跳与超时事件）
- [x] SMPP 协议合规审计器（`audit_trace`）与多命令可运行 CLI / 示例程序
- [x] 覆盖全路径的单元测试、回归测试、Executable `README.mbt.md` 与跨平台 CI

## 6. 原创与合规声明
本项目为 100% 原创纯 MoonBit 实现，严格依据公开协议标准 **SMPP Protocol Specification v3.4 (Issue 1.2)**、**SMPP v5.0** 及 **3GPP TS 23.038** 独立编写，采用 **Apache-2.0** 开源许可证，不抄袭或搬运任何第三方闭源/开源实现。
