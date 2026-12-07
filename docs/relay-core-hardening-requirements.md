# req fork 修改要求（relay-core 出站画像二期）

仓库：/Users/ethan/GolandProjects/req（imroc/req v3 的 fork，module github.com/imroc/req/v3，Go 1.25）。
目标：让 relay-core 能把它当作“按浏览器画像出网”的 Transport，同时不破坏请求 ctx、代理与流式的现有语义。

## 一、不可破的约束

1. 请求 ctx 说了算：ctx 取消/到期后，DNS、拨号、代理 CONNECT、TLS 握手、等响应头、读 body 都必须及时返回；不能有脱离 ctx 的 goroutine 长期持有连接。
2. 代理必须走调用方配置：HTTP、HTTPS（CONNECT）、SOCKS5、SOCKS5h、SOCKS4 全支持；重连、GOAWAY 后重拨、重定向换主机时都必须仍走同一个代理。
3. 流式不能被打断：SSE 逐块可读；调用方读得慢不能死锁；Close 必须能中断阻塞中的 Read。
4. 默认行为不回归：不设置任何画像/自定义握手时，行为与上游 v3 一致；公开 API 只增不改。

## 二、必须修的六处（每条都要有“修复前会红”的回归测试）

R1 代理在 h2 重连时被绕过
- 现象：连接因 GOAWAY、读空闲超时或服务端关闭而重建时，新连接有的路径直连，不走 SetProxy。
- 验收：用一个会计数的假代理（HTTP CONNECT 与 SOCKS 各一），服务端在首个连接后发 GOAWAY，随后继续发请求；断言所有连接都经过代理、直连计数为 0。

R2 自定义 TLS 握手返回的连接类型断言 panic
- 现象：SetTLSHandshake / TLSHandshakeContext 返回 utls 的连接（*utls.UConn）时，内部按 *tls.Conn 断言并 panic。
- 验收：用 utls 握手 + 自定义拨号发请求，不得 panic；类型不匹配时以 error 返回。

R3 通告的流窗口与实际记账不一致
- 现象：SETTINGS 里 INITIAL_WINDOW_SIZE / 连接窗口的声明与本地发送记账不一致，大请求体（>64KiB）在小窗口下会卡死或超发。
- 验收：httptest 起的 h2 服务端把 INITIAL_WINDOW_SIZE 设成很小（如 1024），客户端上传 1MiB，断言在超时内完成、服务端收到的字节数正确、无 DATA 超窗。

R4 连接缓存与推送处理的并发
- 现象：并发请求 + 服务端 PUSH_PROMISE + GOAWAY + 主动关闭时，连接缓存有数据竞争。
- 验收：`go test -race` 下的并发用例（≥16 并发、反复 100 轮）无 race 报告，请求全部成功或返回可识别错误。

R5 代理 CONNECT 的期限与 ctx
- 现象：全局 timeout=0（SetTimeout(0)）时，CONNECT 没有期限，代理不响应会永久挂住；CONNECT 也不跟请求 ctx 取消。
- 验收：假代理接受 TCP 后不回 200；请求 ctx 在 100ms 取消，断言 300ms 内返回 context.Canceled；timeout=0 时 CONNECT 仍有独立期限（可配置，缺省不小于 30s）。

R6 回包解压的时机与 Close
- 现象：解压器在错误的时机初始化/关闭；未读完就 Close 会阻塞或泄漏；流式响应被整段缓冲。
- 验收：gzip、deflate、br、zstd 四种编码各一条：逐块读到明文；读一半 Close 后 100ms 内返回且连接被回收；Content-Length 与头不被破坏；未声明编码时不解压。

## 三、relay-core 需要的集成面（缺一不可）

1. SetProxy：接受 func(*http.Request) (*url.URL, error)，覆盖上述代理协议。
2. SetTLSHandshake / TLSHandshakeContext：能用 utls 的 ClientHelloID 或自定义 ClientHelloSpec 握手；RootCAs、ServerName、ALPN（只要 h2）沿用调用方的 tls.Config；同一 Transport 的会话缓存可按画像分开。
3. HTTP/2 画像：可设 SETTINGS 的项与值（含 INITIAL_WINDOW_SIZE、MAX_FRAME_SIZE、MAX_HEADER_LIST_SIZE）、连接级窗口、伪头顺序、常规头顺序、是否发 PING/KeepAlive PING、优先级帧。
4. 头顺序按请求传：允许调用方对单次请求指定伪头与常规头的顺序，且这些控制项不出现在线上。
5. 解压开关：允许调用方声明 Accept-Encoding 并自行解压（画像档要自己解），或至少能关掉自动解压。
6. 连接复用：画像模式下同一主机只保留一条 h2 连接（分片设置忽略），重连节奏可控。

## 四、交付与过程

- 在 fork 的 `feat/relay-core-hardening` 分支上做，按主题拆提交（每条 R 一个或一组），不推送。
- 每条修改先写会红的测试，再改到绿；`go test -race ./...` 必须全绿；`gofmt`、`go vet` 干净。
- 改完自评审：读自己的 diff，按“约束一、二、三”逐条找漏洞（含新引入的 goroutine、锁、ctx 泄漏），发现问题继续改，直到一轮评审零发现。
- 最终输出：分支名、提交列表、每条 R 对应的测试函数、`go test -race` 的实际输出、已知限制与未覆盖场景。不要推送、不要开 PR。
