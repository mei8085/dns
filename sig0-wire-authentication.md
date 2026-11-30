# SIG(0) 事务认证的线上报文字节分析

代码库：`github.com/miekg/dns`（分支 `task/578`）。分析对象：`sig0.go`（签名/验签）、`msg.go`（编解码与压缩）、`client.go`/`server.go`/`tsig.go`（报文收发与事务认证的既有接线）。

核心结论：**SIG(0) 的签名与验签都作用于线上报文的原始字节，而不是解析后的 `Msg` 对象。** 事务认证所指向的始终是实际收到的那份报文。`Msg` 只是该报文的一个解析视图；任何"解析后重新编码"得到的字节流，只有在与原报文逐字节相同时才代表同一份已认证消息。

## 1. 附加记录/签名记录的计数与位置如何界定认证范围

### 1.1 签名侧（`sig0.go:16` `(*SIG).Sign`）

签名过程的字节级步骤：

1. `buf := make([]byte, m.Len()+Len(rr))`，然后 `m.PackBuffer(buf)` 把消息按当前 `Msg.Compress` 设置打包进 `buf`（`sig0.go:27-28`）。若 `PackBuffer` 内部因缓冲不足重新分配，`&buf[0] != &mbuf[0]` 直接报 `ErrBuf`（`sig0.go:32-34`）。
2. 把 SIG 记录本体（签名字段暂为空）以**不压缩**方式追加到消息末尾：`PackRR(rr, buf, len(mbuf), nil, false)`（`sig0.go:35`）。owner 被强制设为根 `"."`、class ANY、TTL 0（`sig0.go:24-25`）。
3. 哈希输入 = SIG rdata（不含签名值本身，`buf[len(mbuf)+1+2+2+4+2:]`，即跳过 1 字节根名 + type/class/ttl/rdlen）**拼接整个消息字节** `buf[:len(mbuf)]`（`sig0.go:47-49`）。注意此时消息头里的 arcount 还是**未含 SIG 的原值**。
4. 签名值追加到报文尾部，回写该记录的 rdlen，然后把头部 arcount（`buf[10:]`）**加 1**（`sig0.go:58-70`）。

因此线上报文的 arcount 比被签字节流里的 arcount 大 1；SIG 记录本身（除签名值外的 rdata）也在签名范围内，但它不在消息体哈希里，而是作为 rdata 前缀参与。

### 1.2 验签侧（`sig0.go:76` `(*SIG).Verify`）

验签不重新编码任何东西，而是**在收到的原始字节 `buf` 上按计数走偏移**：

- 从头部读出 qd/an/au/ad 四个计数（`sig0.go:90-93`）；
- 跳过全部问题记录（`sig0.go:95-102`）；
- 跳过 `anc+auc+adc-1` 条资源记录（循环从 `i=1` 开始，`sig0.go:103-116`）——即**假定最后一条记录就是 SIG**，`bodyend` 落在它之前（`sig0.go:122`）；
- 在最后一条记录内继续走线：owner 名、type/class/ttl/rdlen、rdata 各字段，从**线上字节**读出 expire/incept 做时间检查（`sig0.go:136-143`）、读出 signer name 与密钥名比较（`sig0.go:147-155`）；
- 重构被签字节流并哈希（`sig0.go:157-163`）：

  ```
  H( buf[sigstart:sigend]          // SIG rdata，止于签名值之前
     || buf[:10]                   // 头部前 10 字节（到 arcount 之前）
     || (adc-1) 两字节             // 把 arcount 减回签名时的值
     || buf[12:bodyend] )          // 头部之后、SIG 记录之前的全部字节
  ```

- 签名值就是报文尾部剩余字节 `buf[sigend:]`（`sig0.go:166`）。

### 1.3 由此界定的认证范围与位置约束

- **计数即范围**：an/ns/ar 三个计数决定哪些字节属于"消息体"而被哈希；arcount 本身以 `adc-1` 的形式进入哈希。任何对计数的篡改都会改变哈希输入（库内既有证据：`sig0_test.go:80` 把 `mb[13]++`——问题区一个字节——即验签失败，证明覆盖是逐字节的）。
- **SIG 必须是整条报文的最后一条记录**，且必须被 arcount 计入（即在 additional 段末尾）。若 SIG 不在最后（例如后面又跟了 OPT），偏移走法会越过报文末尾，报 `overflow unpacking signed message`（实验证据 E5，见 §4）。`Verify` 并不检查最后一条记录的 type 是否真为 SIG——它结构上假定调用方已经定位好。
- **其余 additional 记录（如 OPT）在签名范围内**：它们在 `buf[12:bodyend]` 里被哈希。签名后增删任何记录都会使验签失败。
- **签名者限制**：`Sign` 用 `m.Len()` 预估缓冲，而 `Msg.Len()` 在 `Compress=true` 时返回**压缩后**的估计长度（`msg.go:971-980`），导致 `PackBuffer` 重新分配、触发 `ErrBuf`（实验证据 E6）。即本库的 `Sign` 实际上要求 `Compress=false`；签名者发出的 SIG(0) 报文总是未压缩形式。

### 1.4 解析后重新编码能否代表原签名消息？

**一般不能。** 认证对象是字节流，而 DNS 线格式对同一语义内容允许多种编码：

- 名称压缩：`PackDomainName` 的压缩指针（`msg.go:202` 起）由 `Msg.Compress` 与压缩表决定，同一消息可打包出不同字节；
- 标签大小写、记录顺序、TTL 等解析后都会"规范化"进对象，重打包时未必还原。

实验证据（§4 E2/E3）：对同一份已签报文 `Unpack` 后再 `Pack`，`Compress=true` 时字节从 231 变为 190，验签 `bad signature`；`Compress=false` 时逐字节相同，验签通过。**兼容边界：重编码仅在产出与原报文逐字节一致时才代表原签名消息**——这要求不压缩、名称大小写与记录顺序完全保留，实践中无法对任意对端保证。因此转发/留存/审计都必须基于原始数据报字节，不能基于重打包结果。

## 2. 记录对象中的"声明" vs 报文内真正获签的内容

`Verify(k *KEY, buf []byte)` 的两个参数职责完全不同：

| 来源 | 用途 | 是否被签名保护 |
|---|---|---|
| `rr *SIG` 对象字段 | 仅用于入口 sanity 检查（`KeyTag/SignerName/Algorithm` 非零，`sig0.go:80-82`）和选择哈希算法（`hashFromAlgorithm(rr.Algorithm)`，`sig0.go:84`） | **否**——对象字段是调用方持有的"声明" |
| `buf` 线上字节 | 时间窗（incept/expire）、signer name、全部消息内容、签名值 | **是**——验签真正消费的内容 |

实验证据（§4 E4）：签名后把 `rr.Expiration/Inception/SignerName` 改成任意值，只要 `buf` 不变，验签照样通过——`Verify` 根本不读这些对象字段。真正的时间检查与 signer 比对用的是 `buf` 里解出的线上字节（`sig0.go:136-155`）。

两个派生要点：

- **算法选择的信任链**：哈希算法取自调用方传入的 `rr.Algorithm`（对象），而线上 rdata 中的 algorithm 字段本身被签名覆盖。二者不一致时只是验签失败（哈希不同），不会错验通过；最终验签算法取自**密钥** `k.Algorithm`（`sig0.go:167` 的 switch）。调用方应保证传入的 `*SIG` 就是从这份 `buf` 解出的那条记录（API 注释也如此声明："It's assumed that buf is a valid message from which rr was unpacked"，`sig0.go:75`）。
- **`Msg` 对象整体都是"声明"**：`Unpack` 后的 `m.Question/Answer/Extra` 各字段没有任何完整性保护——保护属于 `buf`。消费方若只保留 `Msg` 而丢弃原始字节，等于丢弃了已认证消息本身。

## 3. 调用方保存与消费已认证消息的方案

库内既有的事务认证接线只覆盖 TSIG，不覆盖 SIG(0)：

- 客户端 `ReadMsg`（`client.go:254-273`）：收到原始字节 `p` 后先 `Unpack`，**仅对 TSIG** 用原始 `p` 调 `TsigVerifyWithProvider`（`client.go:269-271`），随后 `p` 被丢弃；`Msg` 不保留任何原始字节引用。
- 服务端同理（`server.go:673`）：对原始数据报 `m` 验 TSIG，向 handler 交付解析后的 `req`。
- TSIG 能这么做是因为 `tsigVerify`/`stripTsig`（`tsig.go:231`、`tsig.go:325`）自己从原始字节里定位并剥离 TSIG 记录。SIG(0) 没有对应的内置管道。

因此 SIG(0) 调用方的正确模式（与 `sig0_test.go` 的用法一致）：

1. **自己拿原始字节**：用 `co.ReadMsgHeader(nil)`（`client.go:277`，返回完整数据报字节）或 `co.Read(p)`，不要用会丢弃字节的 `ReadMsg`；
2. **保留字节即保留已认证消息**：把这份 `[]byte` 与解析出的 `Msg` 成对保存。需要"已认证内容"时，语义上引用的是字节流；`Msg` 只是它的解析视图；
3. **定位 SIG**：在 `m.Extra` 末尾取 `*SIG`（必须是最后一条记录），用 `sig.Verify(key, 原始字节)` 验签；
4. **转发/留存**：转发或归档时必须携带原始数据报字节；禁止"解析—重打包—再转发"（见 §1.4，压缩与大小写会使签名失效）。

兼容边界汇总：

- 重打包仅在不压缩、名称大小写与记录顺序逐字节保留时安全（E3）；
- 签名端必须 `Compress=false`，否则 `Sign` 直接失败（E6）；
- SIG 必须位于 additional 段末尾且被 arcount 计入（E5）；
- 传入 `Verify` 的 `*SIG` 必须来自同一份 `buf`，且调用方需自行保证密钥选择（`signer name == key name` 的检查在线上字节上做，`sig0.go:153`）。

## 4. 已取得的字节证据与缺口

### 已取得（本仓库内可复现）

- **E1**：原始线上字节验签通过（231 字节未压缩报文，`Verify` 返回 nil）。
- **E2**：`Unpack`→`Pack(Compress=true)` 得到 190 字节、与原报文不同，验签 `dns: bad signature`。
- **E3**：`Unpack`→`Pack(Compress=false)` 逐字节相同（231 字节），验签通过——重编码安全的充要条件演示。
- **E4**：篡改 `*SIG` 对象的 `Expiration/Inception/SignerName` 字段（不动 `buf`），验签仍通过——对象字段是未获签的声明。
- **E5**：在 SIG 之后追加 OPT 记录（SIG 不再末尾），验签 `dns: overflow unpacking signed message`。
- **E6**：对 `Compress=true` 的可压缩消息调用 `Sign`，返回 `dns: buffer size too small`（`Msg.Len()` 压缩估计与 `PackBuffer` 重分配冲突，`sig0.go:27-34`）。
- **E7**（既有测试）：`sig0_test.go:80` 对报文第 13 字节加一即验签失败——消息体逐字节覆盖。

（E1–E6 由临时实验测试在 ECDSAP256SHA256 密钥下跑出，实验文件已删除；可用同样步骤复现。）

### 缺口（本库未提供，需调用方自行处理）

- **G1**：`Msg` 不保存原始线上字节，`ReadMsg`/`Exchange` 路径拿不到可验签的 `buf`——SIG(0) 无法走高层 API，必须自己读原始数据报。
- **G2**：`Verify` 不校验最后一条记录的 type 是否为 SIG、不校验 SIG 的 owner/class；记录定位正确性完全由调用方保证。
- **G3**：没有"从 `*Msg` 验签"的便捷函数，也没有规范化的重编码验签路径（对比 TSIG 的 `tsigBuffer` 会重构规范形式）；任何中间盒重编码都会破坏签名，本库不提供缓解。
- **G4**：`Sign` 与 `Compress=true` 不兼容（E6），库未在文档或代码中显式声明该前置条件。
- **G5**：哈希算法取自调用方传入对象的 `rr.Algorithm` 而非线上字节；虽然不一致只会导致验签失败而非错验，但调用方若混用不同来源的 `*SIG` 与 `buf`，失败原因不直观。
