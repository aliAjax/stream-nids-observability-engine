# 34 Stream NIDS Engine

`stream-nids-engine`是一个纯Go网络入侵检测与流量证据服务。它安全解析Ethernet、VLAN、IPv4、IPv6、TCP、UDP和ICMP，维护有界流表与TCP乱序重组，识别HTTP、TLS ClientHello、DNS和SSH，并用不可变发布的规则版本生成可追溯证据。项目没有Web前端，也不承担通用观测告警或BGP采集功能。

## 主要能力

- Ethernet/VLAN和IPv4/IPv6边界解析，包含IPv4校验和、IPv6扩展头及分片冲突防护。
- TCP状态、序列回绕、乱序、重传、流容量、空闲回收和每方向统计。
- HTTP请求头、TLS SNI、DNS名称及SSH banner识别；不记录认证信息或完整无限载荷。
- 规则CIDR、端口、方向、字节模式、RE2正则、应用字段、阈值和动作编译。
- 规则草稿、校验、发布、归档和历史版本；发布时前一版本自动归档。
- 证据包含规则版本、流键、报文SHA-256、匹配字段、有限载荷十六进制和标签。
- 请求ID、API Key、恢复、超时、速率限制、请求体限制、结构化日志和Prometheus指标。
- pcap流式读取器、确定性Ethernet帧生成器和HTTP报文模拟器。

## 工程结构

```text
cmd/server                 服务入口和生命周期
cmd/packet-simulator       生成并提交确定性HTTP报文
internal/api/http          REST路由、DTO和中间件
internal/bootstrap         依赖装配和优雅停机
internal/capture           pcap读取及报文生成
internal/packet            二至四层解码与分片重组
internal/flow              双向流、TCP状态与有界重组
internal/rule              规则领域、编译和版本仓储
internal/detection         协议识别、匹配和阈值
internal/evidence          证据模型和仓储接口
internal/platform          配置、日志、指标和状态存储
internal/worker            保留期清理worker
api                        OpenAPI和protobuf契约
configs                    YAML配置
migrations                 PostgreSQL有序迁移
deploy                     Dockerfile和Compose
scripts                    质量检查和端到端冒烟
```

领域依赖通过接口与构造函数注入，网络、时钟、仓储和存储可以替换。跨层调用传播`context.Context`，边界错误使用`%w`包装，运行日志使用`slog` JSON且不输出API Key或完整报文。

## 启动

要求Go 1.22或更高版本。

```sh
go run ./cmd/server -config configs/config.yaml
```

服务监听`http://127.0.0.1:18334`。开发API Key为`development-key`；生产部署必须通过`NIDS_API_KEY`替换。健康、就绪和指标无需认证：

```sh
curl -fsS http://127.0.0.1:18334/healthz
curl -fsS http://127.0.0.1:18334/readyz
curl -fsS http://127.0.0.1:18334/metrics
```

运行模拟器会生成一个校验和正确的IPv4/TCP帧，其载荷访问`/admin/diagnostics`，从而命中启动时发布的规则：

```sh
go run ./cmd/packet-simulator
curl -fsS -H 'X-API-Key: development-key' \
  http://127.0.0.1:18334/v1/findings
```

## 规则流程

规则版本必须先创建为草稿，再显式发布。每条规则支持网络协议、方向、CIDR、端口范围、内容、正则和应用协议字段；正则由Go的RE2实现执行，没有灾难性回溯。编译器限制规则数、CIDR数和模式长度。

```sh
curl -fsS -X POST -H 'X-API-Key: development-key' \
  -H 'Content-Type: application/json' \
  http://127.0.0.1:18334/v1/rule-versions \
  -d '{"actor":"analyst","reason":"detect scanners","rules":[{"id":"ssh-client","name":"SSH client banner","protocol":"ssh","direction":"any","contains":"SSH-2.0","action":"alert","severity":6,"enabled":true}]}'

curl -fsS -X POST -H 'X-API-Key: development-key' \
  -H 'Content-Type: application/json' \
  http://127.0.0.1:18334/v1/rule-versions/2/publish \
  -d '{"actor":"analyst","reason":"validated in staging"}'
```

## 安全与资源边界

- 帧、HTTP请求体、TCP流、分片集合、规则和证据均有显式上限。
- 重叠IP分片如字节冲突会隔离整个数据报；TCP重复段不会重复送入应用识别。
- 慢API调用受请求超时控制，后台清理接受取消并随SIGTERM停止。
- API Key使用常量时间比较，日志只记录请求ID、路径、状态和耗时。
- `drop_hint`只是供外部执行器参考的结果；本服务不会虚假声明已在内核丢包。

## 验证

```sh
./scripts/verify.sh
```

脚本执行格式化、单元测试、race检测、vet、构建以及源码规模门禁。非测试Go源码必须不少于2000行并拆分为至少35个职责文件；`*_test.go`、生成代码、迁移、配置、脚本和构建产物不计入。当前实现不使用生成代码或重复填充代码。

服务启动后运行：

```sh
./scripts/smoke.sh
```

该流程验证健康、就绪、指标、真实Ethernet/IPv4/TCP解码、HTTP识别、规则命中、流查询和证据查询。结束时向服务发送SIGTERM，服务会停止入口、取消worker并等待在途HTTP请求退出。

