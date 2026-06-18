# Kerberos Gomoku

一个基于 Kerberos V4 认证协议的在线五子棋对战平台。完整实现了 Kerberos 三阶段认证流程（AS → TGS → V），并在此基础上加入了 RSA 数字签名以保证对局操作的不可否认性（Non-repudiation）。

## 项目结构

```
kerberos_gomoku/
├── common/                  # 公共库（所有模块共用）
│   ├── crypto.h / .cpp      # DES 加密、RSA 签名/验签、SHA256 哈希
│   ├── protocol.h / .cpp    # 网络协议定义、消息结构体、序列化
│   └── networkmessage.h/.cpp# 封包/解包：加密+签名+发送 / 接收+验签+解密
│
├── KerberosAS/              # 认证服务器 Authentication Server（默认端口 3000）
│   └── 处理 AS_REQ、用户注册，MySQL 用户持久化
│
├── KerberosTGS/             # 票据授权服务器 Ticket Granting Server（默认端口 5000）
│   └── 处理 TGS_REQ，颁发服务票据
│
├── GomokuServer/            # 游戏服务器（V 服务器）（默认端口 5173）
│   ├── servermainwindow     # 处理 AP_REQ、游戏消息路由、玩家匹配
│   └── gamesession          # 15×15 棋盘状态管理与胜负判定
│
└── GomokuClient/            # 客户端
    ├── clientmainwindow     # 注册/登录/匹配/对局 UI 与 Kerberos 客户端流程
    └── gomokuboard          # 15×15 围棋棋盘控件（绘制与鼠标交互）
```

## 功能特性

- **完整 Kerberos V4 认证流程**：AS_REQ → TGS_REQ → AP_REQ 三阶段认证，包含双向认证（Mutual Authentication）
- **手写密码算法**：纯 C++ 实现 DES（CBC 模式 + PKCS7 填充）和 RSA（密钥生成、签名、验签），无第三方加密库依赖
- **不可否认性**：每步落子和每条聊天消息均附带 RSA 数字签名，服务器转发前会验签，确保玩家无法否认自己的操作
- **防重放攻击**：多层防护——报文序列号、5 分钟时间戳窗口、服务端重放缓存
- **MySQL 用户持久化**：用户密码仅存储 SHA256 哈希和 DES 密钥，不保存原始密码
- **内网对战匹配**：支持多客户端同时在线匹配对战

## 构建

### 依赖

- **Qt 5**（Core / Gui / Widgets / Network 模块）
- **Qt 5 SQL**（仅 KerberosAS 需要，使用 QMYSQL 驱动）
- **MySQL Server**（可选，仅 KerberosAS 用户持久化需要；不使用数据库时 AS 可运行于纯内存模式）
- **C++17 编译器**（MSVC / MinGW / GCC）

### 构建步骤

本项目使用 qmake 构建系统（`.pro` 文件），四个模块需分别编译：

```bash
# 认证服务器
cd KerberosAS
qmake KerberosAS.pro
make    # Windows 使用 nmake 或 mingw32-make

# 票据授权服务器
cd ../KerberosTGS
qmake KerberosTGS.pro
make

# 游戏服务器
cd ../GomokuServer
qmake GomokuServer.pro
make

# 客户端
cd ../GomokuClient
qmake GomokuClient.pro
make
```

## 运行

按以下顺序启动各服务：

1. **启动 KerberosAS**（认证服务器）
   - 点击「连接数据库」（可选，跳过则使用内存模式）
   - 点击「启动 AS 服务」
2. **启动 KerberosTGS**（票据授权服务器）
   - 点击「启动 TGS 服务」
3. **启动 GomokuServer**（游戏服务器）
   - 点击「启动游戏服务器」
4. **启动 GomokuClient**（客户端）
   - 点击「注册新用户」注册账号
   - 点击「Kerberos 认证」完成三阶段认证
   - 点击「进入游戏大厅」进入匹配界面
   - 点击「匹配」寻找对手
   - 开始对弈，支持实时聊天

## 安全架构

### Kerberos 认证流程

```
Client                    AS                     TGS                    V
  |                        |                      |                      |
  |── AS_REQ (明文) ──────>|                      |                      |
  |<─ AS_REP (E(Kc)) ─────|                      |                      |
  |                        |                      |                      |
  |── TGS_REQ ──────────────────────────────────>|                      |
  |     (Ticket_tgs + Auth)                      |                      |
  |<─ TGS_REP ───────────────────────────────────|                      |
  |     (E(Kc_tgs): Kc_v + Ticket_v)             |                      |
  |                        |                      |                      |
  |── AP_REQ ────────────────────────────────────────────────────────>|
  |     (Ticket_v + Auth)                        |                      |
  |<─ AP_REP (E(Kc_v): TS+1) ──────────────────────────────────────────|
  |                        |                      |                      |
  |<═══ 后续对局通信，全部使用 Kc_v 加密 ════════════════════════════>|
```

### 共享密钥

| 密钥    | 派生方式                           | 使用方     |
|--------|-----------------------------------|-----------|
| Ktgs   | MD5("as_tgs_shared_secret_key_1234").left(8) | AS + TGS |
| Kv     | MD5("tgs_v_shared_secret_key_5678").left(8)  | TGS + V   |
| Kc     | MD5(用户密码).left(8)              | 客户端 + AS |

### 不可否认性

匹配阶段双方交换 RSA 公钥。此后的每一步落子（GAME_MOVE）和每条聊天消息（GAME_CHAT）均由发送方使用私钥签名，服务器使用对应公钥验签通过后才转发给对手。这确保了即使 DES 传输加密被攻破，RSA 签名仍能提供端到端的不可否认性——玩家无法否认自己下过的棋或发过的消息。

## 协议栈

```
┌─────────────────────────────────┐
│         应用消息                  │  GAME_MOVE / GAME_CHAT / GAME_MATCH
├─────────────────────────────────┤
│         RSA 签名层               │  报文头 + 载荷的 SHA256 签名
├─────────────────────────────────┤
│         DES 加密层               │  CBC 模式，PKCS7 填充
├─────────────────────────────────┤
│         报文格式                  │  4字节长度前缀 + 56字节固定头 + 签名 + 载荷
├─────────────────────────────────┤
│         TCP                      │
└─────────────────────────────────┘
```

## 默认端口

| 服务           | 端口 |
|---------------|------|
| KerberosAS    | 3000 |
| KerberosTGS   | 5000 |
| GomokuServer  | 5173 |

## 注意事项

- RSA 密钥使用 16 位素数（~32 位模数），为教学演示规模，不适合生产环境
- 票据有效期为 10 分钟，时间戳漂移容忍度为 5 分钟
- 密码处理：客户端本地计算 SHA256(password) 和 DES 密钥后才发送，服务端不接触原始密码
- KerberosAS 若未连接 MySQL 仍可运行于内存模式，但用户数据不会持久化
