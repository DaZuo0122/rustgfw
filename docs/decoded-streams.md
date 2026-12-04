# 已解密 HTTP/3 流输入

`rustgfw decoded-http3 -r <rules.json>`（别名 `h3`）从标准输入逐行读取 JSON 格式的已解密 HTTP/3 流事件，使用与逐包引擎相同的表达式规则与 QPACK 解码器，并将请求流裁决逐行写入标准输出（日志仍输出到标准错误）。该模式既可用于离线规则验证，也可作为外部 QUIC 解密适配器的进程间接口。

## 输入事件格式

每行一条 JSON，支持三种事件：

```json
{"event":"data","scope":42,"stream_id":0,"origin":"192.0.2.1:12345","target":"198.51.100.2:443","reverse":false,"bytes":[1,3,0,0,209]}
{"event":"close_stream","scope":42,"stream_id":0}
{"event":"close_connection","scope":42}
```

- `scope`：在当前运行期内唯一标识一条 QUIC 连接，可传 64 位 JSON 整数或十进制字符串（支持完整 128 位）；输出中统一格式化为十进制字符串。
- `stream_id`：QUIC stream ID；`reverse=false` 为客户端发送，`true` 为服务端发送。
- `origin` / `target`：外层 UDP 端点。连接迁移后保持同一 `scope` 并更新当前路径端点，规则中的 `source`/`destination` 反映当前路径，请求流的 `origin`/`target` 保留首次到达时的端点。
- `bytes`：该方向此流新增的有序明文字节数组（0–255）。QUIC 解密、乱序重组、去重及 ALPN 确认由调用方完成。

## 帧解析与 QPACK 语义

- 按 QUIC 变长整数解析 HTTP/3 帧长度；HEADERS 编码块上限 64 KiB，DATA 与未知扩展帧按长度逐段跳过，支持跨多次输入分段交付。
- 同一连接内共享连接级 QPACK 动态表。当编码器流更新解开了先前被阻塞的请求头时，裁决结果会以实际被解开的 `stream_id` 输出。
- 支持 [RFC 9114 §4.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1) 定义的 1xx 临时响应语义：1xx 上的 `allow` 不会锁定该请求流，后续最终响应仍会评估；`block` 立即生效。最终响应后的 trailer HEADERS 不覆盖既有请求/响应字段。
- 若服务端响应先于客户端请求到达，先按响应字段求值，待请求头到达后再按原序重放带请求上下文的响应。

## 输出格式

```json
{"scope":"42","stream_id":0,"verdict":"drop_flow"}
```

仅在头部解析完成并产生裁决时输出：`accept` 表示放行，`drop_flow` 表示阻断该逻辑请求流。该模式不操作内核防火墙或网络套接字。
