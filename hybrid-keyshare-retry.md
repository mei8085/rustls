# TLS 1.3 混合密钥交换：份额提供、组件选择与 HelloRetryRequest 分析

分析对象：本仓库（rustls）TLS 1.3 客户端/服务器握手代码与 aws-lc-rs provider 的混合组实现。
核心问题：一个混合密钥份额同时携带传统（classical）与后量子（post-quantum, PQ）材料，
当服务器选择传统组件或要求重试时，哪些选择可以合法复用已生成的材料，哪些必须生成新份额，
以及最终共享秘密如何对应到**实际协商的 NamedGroup**——因为线上公钥材料相似（例如混合份额里
内嵌的 X25519 公钥与单独的 X25519 份额字节完全相同）并不等于双方运行在同一个协商组上。

---

## 1. 数据结构与份额提供

### 1.1 混合组的组成

`rustls/src/crypto/kx/mod.rs` 中的 `Hybrid` 是 `SupportedKxGroup` 的通用实现，由两个独立的
组件组构成（`kx/mod.rs:18-27`）：

- `classical: &'static dyn SupportedKxGroup` —— 传统组件（X25519 / secp256r1）
- `post_quantum: &'static dyn SupportedKxGroup` —— 后量子组件（ML-KEM KEM）
- `name: NamedGroup` —— 混合组自己的 TLS NamedGroup 标识（如 `X25519MLKEM768 = 0x11ec`）
- `layout: HybridLayout` —— 两个组件在**线上字节**与**共享秘密**中的拼接顺序与长度

aws-lc-rs provider 定义了两个混合组（`rustls-aws-lc-rs/src/kx.rs:41-66`）：

| 混合组 | NamedGroup | classical | PQ | 线上顺序 (`post_quantum_first`) |
|---|---|---|---|---|
| `X25519MLKEM768` | 0x11ec | X25519 (32B) | MLKEM768 | **PQ 在前**（MLKEM 封装公钥 1184B + X25519 32B） |
| `secp256r1MLKEM768` | 0x11eb | secp256r1 (65B) | MLKEM768 | **传统在前**（65B + 1184B） |

顺序差异是规范层面的历史遗留（`kx/mod.rs:170-172` 注释称为 "dismal and unprincipled reasons"），
由 `HybridLayout` 显式编码，两个方向都由同一套 `split()`/`concat()` 处理。

### 1.2 客户端如何启动一个混合份额

`Hybrid::start()`（`kx/mod.rs:30-45`）分别独立调用两个组件的 `start()`，各自生成一对
（临时私钥, 公钥材料），然后按 `layout` 拼接出一个**组合公钥** `combined_pub_key`，
返回 `StartedKeyExchange::Hybrid(ActiveHybrid)`。关键事实：

- 传统组件与 PQ 组件各有**独立的临时密钥对**；组合份额只是两个公钥的定长拼接。
- ML-KEM 是 KEM 而不是 DH：客户端发送的是封装公钥（encapsulation key, 1184B），
  服务器回复的是密文（ciphertext, 1088B）。因此 `HybridLayout` 区分
  `post_quantum_client_share_len` 与 `post_quantum_server_share_len`，
  客户端解析服务器份额与服务器解析客户端份额用不同的长度切分
  （`split_received_client_share` vs `split_received_server_share`，`kx/mod.rs:176-182`）。
- `split()` 强制总长度精确等于 `classical_share_len + pq_len`，长度不符直接返回 `None`，
  上层转换为 `PeerMisbehaved::InvalidKeyShare`（`kx/mod.rs:190-192, 47-51`）。

### 1.3 初始 ClientHello：一个半份额

TLS 1.3 客户端总是在初始 ClientHello 中带一个预判份额。组的选择
（`client/tls13.rs:361-385`，`initial_key_share`）：

1. 优先使用会话缓存里的 `kx_hint`（上一次该服务器实际协商的组）；
2. 否则取 `CryptoProvider::kx_groups` 的第一个。

aws-lc-rs 默认顺序（`kx.rs:19-25`）为 `[X25519MLKEM768, X25519, SECP256R1, SECP384R1]`，
因此默认预判份额就是混合组。

份额编码逻辑在 `emit_client_hello_for_retry()`（`client/hs.rs:707-727`）：

```rust
let mut shares = vec![KeyShareEntry::new(share.group(), share.pub_key())];  // 混合组整体
if !retryreq.map(|rr| rr.key_share.is_some()).unwrap_or_default() {
    if let Some((hybrid, _)) =
        share.as_hybrid_checked(&config.provider().kx_groups, ProtocolVersion::TLSv1_3) {
        let (component_group, component_share) = hybrid.component();
        shares.push(KeyShareEntry::new(component_group, component_share));  // 传统组件的“免费”第二份额
    }
}
```

`as_hybrid_checked()`（`kx/mod.rs:314-333`）设置了三道闸门，只有全部满足才追加第二份额：

1. `start()` 返回的是 `StartedKeyExchange::Hybrid` 而非 `Single`；
2. 组件 NamedGroup 对 TLS 1.3 可用（`usable_for_version`，纯 MLKEM 与混合组在 TLS 1.2 不可用，
   `kx/mod.rs:586-603`）；
3. 组件组**本身也独立存在于 provider 的 `kx_groups` 中**。

第二份额的字节来自 `ActiveHybrid::component()`（`kx/mod.rs:137-140`），它直接返回
`self.classical.pub_key()`——即混合份额内部**同一个**传统临时公钥，不重新生成。
于是初始 ClientHello 的 `key_share` 扩展里出现两个条目：

```
KeyShareEntry(X25519MLKEM768, MLKEM-encap-key || X25519-pub)   // 混合整体
KeyShareEntry(X25519,           X25519-pub)                    // 同一 X25519 公钥的独立条目
```

两个条目的 X25519 公钥字节相同，但分属不同 NamedGroup。这正是“公钥材料相似≠同一协商组”的来源。
该优化的规范依据是 draft-ietf-tls-hybrid-design §3.2（`kx/mod.rs:458-466` 的 trait 文档明确引用），
允许同一传统密钥对同时用于混合与独立交换；安全性由 TLS 密钥调度的域分离保证（见第 5 节）。

测试固化了两个边界（`client/test.rs:1466-1506`）：
- 组件组在 provider 中独立存在 → 两个份额；
- provider 只配混合组、不配独立组件组 → 只发一个混合份额（服务器不能选择未在
  `supported_groups`/`key_share` 中提供的组件）。

注意：只有当混合组是**预判组**（通常是 `kx_groups` 第一项）时才有此优化；若预判组是普通组，
则只发普通组一个份额。

---

## 2. 服务器侧的组选择与份额消费

### 2.1 组选择严格基于客户端的 supported_groups

`server/hs.rs:686-812` 的 `choose_suite_and_kx_group()`：

- 候选组来自客户端 `supported_groups`（named_groups）扩展，逐个经
  `provider.find_kx_group(name, version)` 过滤——**服务器只能协商客户端提供且自己支持的组**
  （`crypto/mod.rs:293-305`，还会检查版本可用性）。
- 每个候选标注 `has_key_share`：客户端是否在 `key_share` 扩展里实际携带了该组的份额
  （`server/hs.rs:785-788`）。
- 选择策略由 `KeyExchangeSelector` 决定，默认 `PreferClientOrder`，可换成 `PreferServerOrder`
  （`server/config.rs:769-828`）。选择结果还要再过一次
  `offered().any(...)` 校验，确保选中的组确实由客户端提供（`server/hs.rs:792-796`）。

### 2.2 有份额 → 直接完成；无份额 → HRR

`FirstClientHello::continue_client_hello()`（`server/tls13.rs:299-341`）在收到的份额中按
**组名精确匹配** `self.kx_group.name()` 查找：

- 找到 → `emit_server_hello()` → `kxgroup.start_and_complete(share)`（`server/tls13.rs:698-707`）。
  对混合组而言即 `Hybrid::start_and_complete()`（`kx/mod.rs:47-72`）：按 layout 切分客户端
  组合份额，分别对传统份额做 ECDH、对 PQ 封装公钥做 KEM encapsulate，再按 layout 顺序拼接
  两个秘密为组合共享秘密，服务器份额同样按 layout 拼接（KEM 密文 + 服务器传统公钥）。
- 找不到 → 发送 `HelloRetryRequest`，其中 `key_share = Some(选中的组名)`
  （`server/tls13.rs:314-320, 795-824`）。如果第二次 ClientHello 仍无该组份额，
  报 `RefusedToFollowHelloRetryRequest`（`server/tls13.rs:310-312`）。

服务器对混合组与普通组一视同仁：它不关心混合份额“内部”还有什么组件，只按 NamedGroup 做匹配。
客户端发的独立 X25519 第二份额，在服务器视角就是一个普通 X25519 组的份额。

### 2.3 重复份额与其他结构校验

- 同一组出现两个份额 → `OfferedDuplicateKeyShares` 中止（`server/tls13.rs:186-188`，
  检查在 `msgs/client_hello.rs:83-94`）。混合组与其传统组件是**不同** NamedGroup，
  因此并存不构成重复。
- 重试 ClientHello 与首次之间：SNI、密码套件、PSK 提供等必须保持一致，
  否则 `ServerNameDifferedOnRetry` / `CipherSuiteDifferedOnRetry` 等错误
  （`server/tls13.rs:236-261`）。

---

## 3. 客户端处理 ServerHello：材料复用 vs 必须新建

收到 ServerHello 后，先做 RFC 9846 §4.3.8 硬性校验：服务器份额的组必须等于客户端
**实际在线上发送过**的某个份额组（`client/tls13.rs:131-139`，对照
`hello.offered_key_shares`，该列表在 `client/hs.rs:889-895` 从真实编码的 ClientHello 回填）。
这一检查针对“实际发送的份额”，所以混合组的组件只有在第二份额确实被发出时才算数。

随后 `KeyExchangeChoice::new()`（`client/tls13.rs:319-351`）分三种情形：

### 情形 A：服务器选中混合组整体（组名 == 预判混合组）

```rust
if our_key_share.share.group() == their_key_share.group {
    return Ok(Self::Whole(our_key_share.share.into_single()));
}
```

- 复用 `start()` 时生成的全部材料（传统 + PQ 两对密钥），无新密钥生成。
- `into_single()` 把 `Hybrid` 退化为普通 `ActiveKeyExchange`，完成时走
  `ActiveHybrid::complete()`（`kx/mod.rs:108-126`）：按服务器份额 layout 切出
  KEM 密文与传统公钥，分别 decapsulate / ECDH，拼接出组合秘密。

### 情形 B：服务器选中传统组件组（合法的兼容回退）

组名不匹配混合组时，再次经 `as_hybrid_checked()` 闸门，并要求
`hybrid.component().0 == their_key_share.group`（`client/tls13.rs:333-344`）：

- 只有当传统组件组 (1) 独立存在于 `kx_groups`、(2) 对 TLS 1.3 可用、(3) 第二份额确实已在
  ClientHello 中发出时，才可能走到这里——第 3 点由前面的 `offered_key_shares` 检查兜底。
- 走 `Self::Component`，完成时调用 `HybridKeyExchange::complete_component()`
  （`kx/mod.rs:142-144`），它只对 `self.classical` 调用 `complete(peer_pub_key)`，
  **丢弃全部 PQ 材料**（ML-KEM 解封装密钥随 `ActiveHybrid` 消费而释放）。
- 不生成任何新密钥：复用的正是混合份额内部那把传统临时私钥，也就是第二份额对应的私钥。
- `OutputEvent::KeyExchangeGroup(actual_skxg)` 上报的是**组件组本身**
  （`client/tls13.rs:346-348`），保证 `negotiated_key_exchange_group()` 反映真实协商组，
  而不是预判的混合组。最终会话状态 `kx_group: their_key_share.group`
  （`client/tls13.rs:296`），并通过 `set_kx_hint` 写入会话缓存供下次连接预判
  （`client/tls13.rs:1492-1497`）。

**这是允许的兼容回退**：同一把传统密钥对被两处引用，但协商结果是纯传统 NamedGroup，
共享秘密也只是传统 ECDH 输出（32B X25519 秘密），不含任何 ML-KEM 字节。

### 情形 C：服务器选中任何其他组（未经提供的算法选择）

- 服务器份额组不在 `offered_key_shares` 中 → 直接
  `PeerMisbehaved::WrongGroupForKeyShare`（`client/tls13.rs:134-139`）。
- 典型攻击/兼容场景：组件组未独立配置（第二份额未发出），服务器却选择它；
  或服务器选择一个客户端只在 `supported_groups` 列名但未带份额的组却试图直接发 ServerHello。
  这两种都被拒绝。测试 `hybrid_kx_component_not_offered_after_hrr_but_server_chooses_it`
  （`client/test.rs:1509-1579`）固化了该行为：带组名的 HRR 后重发的 ClientHello 不含
  组件第二份额，服务器若在 ServerHello 中选择组件组即收到 `WrongGroupForKeyShare`。

### 情形 D：非混合预判组被服务器选中

普通 `StartedKeyExchange::Single` 在组名匹配时走 `Whole`（情形 A 的单组版本）；
组名不匹配且不是 Hybrid → `as_hybrid_checked` 返回 None → 错误。没有隐式跨组复用。

---

## 4. HelloRetryRequest：何时复用、何时必须新份额

HRR 处理在 `ExpectServerHelloOrHelloRetryRequest::handle_hello_retry_request()`
（`client/hs.rs:287-443`）。

### 4.1 先判定 HRR 是否合法

针对组名的关键检查（`client/hs.rs:309-318`）：

```rust
let offered_hybrid = offered_key_share.share
    .as_hybrid_checked(...)
    .map(|(hybrid, _)| hybrid.component().0);
if req_group == offered_key_share.share.group() || Some(req_group) == offered_hybrid {
    return Err(PeerMisbehaved::IllegalHelloRetryRequestWithOfferedGroup);
}
```

即：RFC 9846 §4.3.8 禁止服务器对客户端**已经发过份额**的组再发重试请求——混合组整体与其
传统组件组都被视为“已提供”（前提同样是组件组通过 `as_hybrid_checked` 的独立配置检查）。
即使 HRR 同时带 cookie 也不允许（`client/test.rs:267-306` 固化）。

其他合法性检查：空 cookie、无任何变更、session_id 不回显、legacy_version 非 TLS1.2、
协商了未提供的 TLS 版本/密码套件、ECH 误用等，均有独立错误
（`client/hs.rs:320-400`）。

### 4.2 分支一：HRR 指定了不同的组 → 必须生成新份额

`client/hs.rs:416-430`：

```rust
let key_share = match hrr.key_share {
    Some(group) if group != offered_key_share.share.group() => {
        let Some(skxg) = config.provider().find_kx_group(group, TLSv1_3) else {
            return Err(IllegalHelloRetryRequestWithUnofferedNamedGroup);
        };
        GroupAndKeyShare::new(skxg)?   // 对新组重新 start()，全新密钥材料
    }
    _ => offered_key_share,            // 见 4.3
};
```

- 新组必须同时满足：在 provider 中存在、对 TLS 1.3 可用（隐含于 `find_kx_group`）。
  客户端 `supported_groups` 里没有的组名 → `IllegalHelloRetryRequestWithUnofferedNamedGroup`。
- `GroupAndKeyShare::new()`（`client/hs.rs:1008-1014`）对该组重新 `start()`，
  **旧的混合份额（含其传统密钥对）被整体丢弃**，不发生跨组材料复用。
- 因为 `retryreq.key_share.is_some()`，第 1.3 节的“免费第二份额”逻辑被显式抑制
  （`client/hs.rs:711-714`）：重试 ClientHello 只携带 HRR 指定组的**单个**份额。
  这符合 RFC 9846：重试后客户端只能发被请求组的份额。

### 4.3 分支二：HRR 无组名（仅 cookie 等）→ 原样复用

`hrr.key_share == None` 时落到 `_ => offered_key_share`，同一个 `GroupAndKeyShare`
（同一批密钥材料、相同公钥字节）重新编码进第二个 ClientHello。这是 RFC 8446/9846
允许的 cookie 式重试，不涉及组变更。此时第二份额追加条件
（`!retryreq.map(|r| r.key_share.is_some())`）仍然成立，混合组的组件第二份额会再次带上。

### 4.4 转录绑定（transcript binding）

HRR 路径不是“静默换组”：

- 客户端把第一个 ClientHello 做 `start_hash()` 生成 message_hash，再把 HRR 加入转录
  （`client/hs.rs:402-408`）；第二个 ClientHello 的 binder/密钥派生基于
  `Transcript-Hash(Trancript-Hash(CH1) || HRR || CH2)` 结构。
- 服务器侧 `emit_hello_retry_request` 同样 `rollup_for_hrr()` 后纳入 HRR
  （`server/tls13.rs:821-822`），并在重试 ClientHello 校验一致性。
- 因此网络攻击者无法把 HRR 的组名改成未提供的组而不被转录/组检查发现。

---

## 5. 共享秘密与实际协商组的对应关系

### 5.1 两种完成路径产生不同的秘密

| 服务器选择 | 客户端完成入口 | 共享秘密构成 | 长度（X25519MLKEM768 为例） | 协商 NamedGroup |
|---|---|---|---|---|
| 混合组整体 | `ActiveHybrid::complete` (`kx/mod.rs:108`) | `concat(PQ 秘密, 传统 ECDH 秘密)`，顺序由 `post_quantum_first` 决定 | 32 (MLKEM shared secret) + 32 (X25519) | 0x11ec |
| 传统组件 | `complete_component` (`kx/mod.rs:142`) | 仅传统 ECDH 秘密，PQ 部分被丢弃 | 32 | 0x001d (X25519) |

服务器侧 `Hybrid::start_and_complete`（`kx/mod.rs:47-72`）与客户端 `complete`
严格对称：同样的 layout 切分、同样的拼接顺序，保证两端 `SharedSecret` 字节一致。
`SharedSecret` 在 Drop 时 zeroize（`kx/mod.rs:633-638`）。

### 5.2 秘密进入 TLS 1.3 密钥调度的方式与组无关

无论哪种路径，产出的都是一个 `SharedSecret`，作为 `(EC)DHE` 输入交给
`KeySchedulePreHandshake::into_handshake(shared_secret)`（`client/tls13.rs:199-200`；
服务器在 `emit_server_hello` 内同理）。TLS 1.3 的 HKDF-Extract 以
`Derived-Secret || 共享秘密` 为输入，密钥调度本身不区分秘密来自单组还是混合拼接——
**组身份由线上 NamedGroup 与转录独立承载，秘密只是定长字节串**。

### 5.3 为什么复用同一传统密钥对不破坏安全性（域分离）

同一把 X25519 私钥同时出现在混合条目与独立条目里，两个协商的区分不靠密钥本身，而靠：

1. **NamedGroup 不同**（0x11ec vs 0x001d），服务器 ServerHello 的选择经
   `offered_key_shares` 与 `KeyExchangeChoice` 双重校验，客户端只按被选中的那条路径完成；
2. **转录与密钥调度域分离**：两种协商的 ClientHello/ServerHello 编码不同（组名、
   周边扩展、可能还有 HRR message_hash），派生 handshake/master 密钥时转录哈希不同，
   且混合路径的输入秘密前面拼接了 ML-KEM 共享秘密，天然与纯 X25519 的 32B 输入不同；
3. 混合设计的安全目标是“两个组件至少一个安全则整体安全”（hedge，
   见 `manual/defaults.rs` 脚注），draft-ietf-tls-hybrid-design §3.2 明确允许这种
   一次性传统密钥复用，避免重复做昂贵的 ECDHE 密钥生成。

### 5.4 密钥所有权（key ownership）

- 每个组件的临时私钥只存在于对应的 `ActiveKeyExchange` Box 中：传统私钥在
  `classical: Box<dyn ActiveKeyExchange>`，KEM 解封装密钥在 PQ 组件内
  （aws-lc-rs 的 `MlKem::Active.decaps_key`，`rustls-aws-lc-rs/src/kx.rs:143-147`）。
- 回退到传统组件时，`complete_component` 消费 `self.classical`，PQ Box 随
  `ActiveHybrid` 释放而丢弃——本端不会在纯传统协商里持有/使用任何 PQ 私钥材料，
  所有权边界与协商组一致。
- 混合完成时两个 Box 都被消费，各自的 `complete` 负责输出组件秘密后销毁私钥。
- 不会出现“用混合组的私钥去应答另一个 NamedGroup 的服务器份额”的情况：
  `KeyExchangeChoice` 按组名分派，且服务器份额在 `complete` 内还要通过长度/点编码/
  KEM 解封装校验（如 `kx.rs:293-299` 的 `pub_key_validator`、ML-KEM 的
  `PeerMisbehaved::InvalidKeyShare`）。

---

## 6. 允许的兼容回退 vs 未经提供的算法选择（汇总）

| # | 场景 | 材料处理 | 代码依据 | 合法性 |
|---|---|---|---|---|
| 1 | 初始 CH：混合组 + 同密钥对的独立传统组件份额 | 一次 `start()`，传统密钥对被两个条目引用 | `hs.rs:707-727`；`kx/mod.rs:137-140` | ✅ 规范允许（hybrid draft §3.2），且组件组必须独立配置 |
| 2 | SH 选择混合组整体 | 复用全部已生成材料，组合秘密 | `tls13.rs:328-331`；`kx/mod.rs:108-126` | ✅ 正常混合协商 |
| 3 | SH 选择传统组件组 | 复用传统密钥对，丢弃 PQ 材料，秘密仅含 ECDH | `tls13.rs:333-350`；`kx/mod.rs:142-144` | ✅ 允许的兼容回退，仅限第二份额实际发出 |
| 4 | 无组名 HRR（cookie 式） | 原样重发同一份额（含组件第二份额） | `hs.rs:429` + `711-714` | ✅ RFC 9846 cookie 重试 |
| 5 | HRR 指定另一个已支持组 | 丢弃旧份额，对新组重新 `start()`；重发 CH 只带新组单一份额 | `hs.rs:416-430`；`GroupAndKeyShare::new` | ✅ 标准 HRR 换组，必须新密钥 |
| 6 | HRR 要求已发过份额的组（混合整体或其组件） | —— | `hs.rs:309-318` | ❌ `IllegalHelloRetryRequestWithOfferedGroup` |
| 7 | HRR 要求 provider 不支持/版本不可用的组 | —— | `hs.rs:418-425` | ❌ `IllegalHelloRetryRequestWithUnofferedNamedGroup` |
| 8 | SH 选择未在 `key_share` 中出现的组（含未独立配置的混合组件、重试后被抑制的组件） | —— | `tls13.rs:134-139` | ❌ `WrongGroupForKeyShare` |
| 9 | SH 组名既非预判组也非混合组件组 | —— | `tls13.rs:338-344` | ❌ 同上（`KeyExchangeChoice` 返回 Err） |
| 10 | 同组重复份额、份额长度/编码不符 | —— | `server/tls13.rs:186`；`kx/mod.rs:190` | ❌ `OfferedDuplicateKeyShares` / `InvalidKeyShare` |

要点：**rustls 中唯一的跨条目材料复用是第 1/3 行——混合组与其已独立提供的传统组件之间
共享同一传统临时密钥对**。除此之外，任何组变更都伴随新的 `start()`，不存在凭“字节相似”
跨 NamedGroup 复用私钥的路径；服务器也永远不能协商客户端未提供的算法。

---

## 7. 对协议互通的影响

1. **与不支持混合组的服务器互通**：服务器忽略 0x11ec 条目，选择独立 X25519 条目，
   走情形 B 回退，无额外 RTT。这正是双份额优化的目的（`kx/mod.rs:453-457`）。
   若组件组未独立配置（如 FIPS 配置下没有独立 X25519），服务器只能走 HRR 要求
   X25519/secp256r1，多一个 RTT 但仍可完成；要求未提供组则被客户端拒绝。

2. **与支持混合组的服务器互通**：直接选中混合条目，一次 RTT 完成 PQ 握手。
   两端必须就 layout 达成一致——而 layout 由 NamedGroup 规范固定
   （X25519MLKEM768 PQ 在前、secp256r1MLKEM768 传统在前），长度不匹配的对端实现会在
   `split()` 处收到 `InvalidKeyShare` 警报，不会静默产生错误秘密。

3. **KEM 非对称性**：客户端份额（封装公钥 1184B）与服务器份额（密文 1088B）长度不同，
   `HybridLayout` 用两个独立长度字段处理；把对端当 DH 实现、假设等长份额的第三方栈
   无法互通，这是规范层面的硬约束而非 rustls 限制。

4. **TLS 1.2 边界**：`NamedGroup::usable_for_version` 禁止混合组与纯 MLKEM 用于 TLS 1.2
   （`kx/mod.rs:586-603`），`as_hybrid_checked` 也带版本检查，混合拆分优化只在 TLS 1.3
   （含 QUIC，QUIC 强制 TLS 1.3，相关代码路径共用，无单独分支）生效。

5. **Provider 差异**：混合组目前仅 aws-lc-rs provider 提供
   （`rustls-ring` 的 `ALL_KX_GROUPS` 只有 X25519/secp256r1/secp384r1，
   见 `rustls-ring/src/kx.rs:17`）；纯 MLKEM768/1024 与 secp256r1MLKEM768 在
   `ALL_KX_GROUPS` 中但不在默认集（`rustls-aws-lc-rs/src/kx.rs:19-36`）。
   FIPS 特性下默认集不含独立 X25519，默认不会出现 X25519 双份额；
   `Hybrid::fips()` 按 layout 中排在前面的组件决定 FIPS 状态（`kx/mod.rs:78-97`），
   与 SP800-56C 的拼接审批逻辑对应。

6. **恢复与下次连接**：实际协商组（组件回退后即组件组）经 `set_kx_hint` 缓存，
   下次连接的预判份额优先选择该组（`client/tls13.rs:365-373`），使回退决策具有粘性，
   减少后续 HRR；应用层通过 `negotiated_key_exchange_group()` 看到的也是真实组，
   不会把纯 X25519 连接误报为混合连接。

---

## 8. 结论

- 混合份额内嵌的传统公钥与独立传统份额字节相同，但二者是不同 NamedGroup 下的两个协议条目；
  rustls 用“实际发送份额列表 + 组名精确匹配 + `as_hybrid_checked` 配置闸门”三层机制，
  保证协商组身份永远由线上 NamedGroup 决定，而非由密钥字节推断。
- **合法复用**仅限：混合 `start()` 生成的传统密钥对同时用于混合条目与独立组件条目，
  以及无组名 HRR 时原样重发；服务器选择组件组时只消费传统子密钥、丢弃 PQ 材料，
  产生的是与纯传统组完全一致的共享秘密。
- **必须新建份额**：任何带新组名的 HRR——旧材料整体丢弃，重新 `start()`，
  且重试 ClientHello 被禁止再附带“免费”组件份额。
- **未经提供的算法选择**（未配置的组件、未发出的份额、未知组、对已提供组的冗余 HRR）
  全部以明确的 `PeerMisbehaved` 错误中止，不存在静默回退或跨组私钥复用。
- 共享秘密与协商组的对应由对称的 layout 切分/拼接保证，并通过 HRR message_hash 转录绑定、
  TLS 1.3 HKDF 域分离和严格的份额所有权/生命周期（zeroize、Box 消费即销毁）维持密钥隔离，
  与 draft-ietf-tls-hybrid-design §3.2 和 RFC 9846 §4.3.8 的要求一致。
