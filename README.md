# service-mesh-http2-request-normalization-validator

验证 HTTP/2 请求规范化、代理改写和路由。

代理与上游对 HTTP/2 header 的规范化策略往往不同：重复 pseudo-header、字段名大小写、
hop-by-hop 字段、`:authority` 与 `host` 冲突、header 列表大小限制等差异，可能导致
同一份 HEADERS 在两侧被解释为不同的请求并匹配到不同路由（请求走私 / 路由混淆面）。
本工具离线模拟两侧的规范化过程，计算最终请求与匹配路由，并给出安全动作建议。

## 重要说明

**本工具不建立真实 HTTP/2 连接。** 它是纯离线分析器：输入是已解码的 HEADERS
字段列表（JSON），不涉及 HPACK 解码、TLS、帧收发或任何网络 I/O。

## 使用

```sh
node --test          # 运行测试
node src/cli.js scenario.json   # 或: cat scenario.json | node src/cli.js
```

输入格式：

```json
{
  "headers": [[":method", "GET"], [":path", "/v1/users"], ["host", "a.com"]],
  "config": {
    "upstream": { "maxHeaderListSize": 8192, "authorityConflict": "reject" },
    "proxy": { "maxHeaderListSize": 16384, "duplicatePolicy": "first", "authoritySource": "host" },
    "routes": [{ "name": "users-api", "host": "a.com", "pathPrefix": "/v1" }]
  }
}
```

## 规范化规则

上游（严格，RFC 9113）：

- 字段名含大写字母即拒绝；pseudo-header 必须出现在常规字段之前
- pseudo-header 重复、未知 pseudo-header、空 pseudo-header 值均拒绝
- 常规请求必须含 `:method`/`:scheme`/`:path`；CONNECT 只允许 `:method` + `:authority`
- `connection`/`keep-alive`/`transfer-encoding` 等连接级字段拒绝；`te` 仅允许 `trailers`
- `:authority` 与 `host` 冲突时按 `authorityConflict` 策略处理（`reject` 或 `authority-wins`）
- header 列表大小按 `name + value + 32` 字节累计，超限拒绝

代理（宽松，可配置）：

- 大小写折叠；重复字段按 `duplicatePolicy`（`first`/`last`/`join`）合并
- 剥离 hop-by-hop 字段（含 `Connection` 头中列出的字段）
- 按 `authoritySource` 用 `host` 重写 `:authority`；独立的（通常更大的）大小限制

## 输出

`validateRequest` 返回 `{ upstream, proxy, divergence, actions }`：

- `upstream` / `proxy`：各自侧的错误、警告、最终请求与匹配路由
- `divergence`：接受性差异、路由差异、逐字段请求差异
- `actions`：`reject`（拒绝）、`alert`（`request-smuggling-risk` / `route-divergence` /
  `authority-confusion`）、`strip`（代理剥离的字段）或 `allow`

## 测试

`node --test` 覆盖：header 重复（pseudo 与常规字段、三种合并策略）、`:authority`
与 `host` 冲突（拒绝 / authority 优先 / 代理改写）、header 大小限制（两侧独立阈值）、
非法 pseudo-header 顺序、大小写折叠、空值、CONNECT 语义与路由差异。
