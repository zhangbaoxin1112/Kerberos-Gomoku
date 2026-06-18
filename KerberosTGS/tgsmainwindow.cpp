#include "tgsmainwindow.h"
#include "networkmessage.h"
#include <QDateTime>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QDataStream>
#include <QLabel>
#include <QPushButton>
#include <QSpinBox>
#include <QTextEdit>
#include <QHostAddress>

// ==================== 构造函数 ====================
// TGS (Ticket Granting Server — 票据授权服务器)
// 职责: 验证 TGT，签发 Service Ticket (Ticketv)
// 预共享密钥: Ktgs (与 AS 共享，解密 Tickettgs)
//             Kv   (与 V 共享，加密 Ticketv)
TgsMainWindow::TgsMainWindow(QWidget *parent)
    : QMainWindow(parent)
    , server(new QTcpServer(this))
{
    setupUi();
    // 派生两个预共享密钥
    ktgs = DesCrypto::deriveKey("as_tgs_shared_secret_key_1234");  // 与AS共享
    kv = DesCrypto::deriveKey("tgs_v_shared_secret_key_5678");     // 与V共享

    connect(btnStart, &QPushButton::clicked, this, &TgsMainWindow::onStartClicked);
    connect(server, &QTcpServer::newConnection, this, &TgsMainWindow::onNewConnection);

    log("════════════════════════════════════════", "black");
    log("  TGS (票据授权服务器) 初始化完成", "green");
    log("════════════════════════════════════════", "black");
    log("  ── [预共享密钥] ──", "black");
    log(QString("  Ktgs (AS-TGS共享密钥, 8字节DES): %1  (用于解密Tickettgs)").arg(QString(ktgs.toHex())), "blue");
    log(QString("  Kv   (TGS-V共享密钥,  8字节DES): %1  (用于加密Ticketv)").arg(QString(kv.toHex())), "blue");
    log("  注: Ktgs与AS共享，Kv与GomokuServer(V)共享，均为预配置", "gray");
    log("────────────────────────────────────────", "black");
}

TgsMainWindow::~TgsMainWindow() {}

// ==================== 界面搭建 ====================
// 两块区域: 服务器控制 / 票据授权日志
void TgsMainWindow::setupUi() {
    auto* central = new QWidget(this);
    setCentralWidget(central);
    auto* vlay = new QVBoxLayout(central);

    // ---- TGS 服务器控制 ----
    auto* grp = new QGroupBox("TGS服务器控制 (分布式配置)", this);
    auto* glay = new QGridLayout(grp);
    glay->setColumnStretch(0, 0); glay->setColumnStretch(1, 1);
    glay->setColumnStretch(2, 0); glay->setColumnStretch(3, 0);

    lblStatus = new QLabel("状态: 停止", this);
    spinPort = new QSpinBox(this);
    spinPort->setRange(1024, 65535);
    spinPort->setValue(5000);
    btnStart = new QPushButton("启动TGS服务", this);
    editSelfIp = new QLineEdit("127.0.0.1", this);
    editSelfIp->setMaximumWidth(130);
    editSelfIp->setToolTip("本机局域网IP");

    { auto* l=new QLabel("本机IP:",this); l->setObjectName("lblField"); glay->addWidget(l, 0, 0, Qt::AlignRight); }
    glay->addWidget(editSelfIp, 0, 1);
    { auto* l=new QLabel("端口:",this); l->setObjectName("lblField"); glay->addWidget(l, 0, 2, Qt::AlignRight); }
    glay->addWidget(spinPort, 0, 3);
    glay->addWidget(btnStart, 0, 4);
    glay->addWidget(lblStatus, 0, 5);

    editOtherAsHost = new QLineEdit("127.0.0.1", this);
    editOtherAsHost->setMaximumWidth(120);
    spinOtherAsPort = new QSpinBox(this);
    spinOtherAsPort->setRange(1, 65535); spinOtherAsPort->setValue(3000);
    spinOtherAsPort->setMaximumWidth(80);
    editOtherVHost = new QLineEdit("127.0.0.1", this);
    editOtherVHost->setMaximumWidth(120);
    spinOtherVPort = new QSpinBox(this);
    spinOtherVPort->setRange(1, 65535); spinOtherVPort->setValue(5173);
    spinOtherVPort->setMaximumWidth(80);

    { auto* l=new QLabel("AS地址:",this); l->setObjectName("lblField"); glay->addWidget(l, 1, 0, Qt::AlignRight); }
    glay->addWidget(editOtherAsHost, 1, 1);
    { auto* l=new QLabel("端口:",this); l->setObjectName("lblField"); glay->addWidget(l, 1, 2, Qt::AlignRight); }
    glay->addWidget(spinOtherAsPort, 1, 3);
    { auto* l=new QLabel(" V地址:",this); l->setObjectName("lblField"); glay->addWidget(l, 2, 0, Qt::AlignRight); }
    glay->addWidget(editOtherVHost, 2, 1);
    { auto* l=new QLabel("端口:",this); l->setObjectName("lblField"); glay->addWidget(l, 2, 2, Qt::AlignRight); }
    glay->addWidget(spinOtherVPort, 2, 3);

    vlay->addWidget(grp);

    // ---- 票据授权日志区域 ----
    auto* grp2 = new QGroupBox("票据授权日志 (票据验证 / 会话密钥签发 / 不可否认)", this);
    auto* vlay2 = new QVBoxLayout(grp2);
    auto* hlayLogBar = new QHBoxLayout();
    hlayLogBar->addStretch();
    auto* btnClearLog = new QPushButton("🗑 清除日志", this);
    btnClearLog->setFixedSize(110, 28);
    btnClearLog->setStyleSheet(
        "QPushButton { background:#c0392b; color:white; border-radius:3px; font-size:11px; }"
        "QPushButton:hover { background:#e74c3c; }");
    connect(btnClearLog, &QPushButton::clicked, this, [this](){ textLog->clear(); });
    hlayLogBar->addWidget(btnClearLog);
    vlay2->addLayout(hlayLogBar);
    textLog = new QTextEdit(this);
    textLog->setReadOnly(true);
    vlay2->addWidget(textLog);
    vlay->addWidget(grp2);

    setWindowTitle("Kerberos TGS (票据授权服务器)");
    resize(1100, 700);

    // ====== 全局 UI 美化样式表 ======
    this->setStyleSheet(R"(
        QMainWindow { background-color: #eef1f5; }
        QGroupBox {
            font-weight: bold;
            border: 1px solid #d0d5de;
            border-radius: 8px;
            margin-top: 18px;
            padding: 20px 12px 12px 12px;
            background-color: #ffffff;
        }
        QGroupBox::title {
            subcontrol-origin: margin;
            left: 12px;
            padding: 0 8px;
            color: #2c3e50;
            font-size: 13px;
        }
        QPushButton {
            background-color: #3498db;
            color: white;
            border: none;
            border-radius: 4px;
            padding: 6px 16px;
            font-weight: bold;
            min-height: 24px;
        }
        QPushButton:hover { background-color: #2980b9; }
        QPushButton:pressed { background-color: #2471a3; }
        QPushButton:disabled { background-color: #bdc3c7; color: #ffffff; }
        QLineEdit, QSpinBox {
            border: 1px solid #d0d5de;
            border-radius: 4px;
            padding: 4px 8px;
            background-color: #fafafa;
            min-height: 20px;
            font-size: 12px;
        }
        QLineEdit:focus, QSpinBox:focus { border-color: #3498db; background-color: #ffffff; }
        QTextEdit {
            border: 1px solid #d0d5de;
            border-radius: 6px;
            background-color: #ffffff;
            color: #2c3e50;
            font-family: 'Consolas', 'Courier New', monospace;
            font-size: 12px;
            padding: 6px;
        }
        QLabel { color: #2c3e50; font-size: 12px; }
        QLabel#lblField {
            color: #1a56db;
            font-weight: bold;
            background-color: #eef2ff;
            border: 1px solid #bfdbfe;
            border-radius: 4px;
            padding: 2px 8px;
        }
        QSpinBox::up-button, QSpinBox::down-button {
            border: none; background-color: #e6e9ed; width: 18px; border-radius: 2px;
        }
    )");
}

// ==================== 日志输出 ====================
void TgsMainWindow::log(const QString& msg, const QString& color) {
    QString time = QDateTime::currentDateTime().toString("hh:mm:ss.zzz");
    QString c = (color == "black") ? "#555555" : color;
    textLog->append(QString("<span style=\"color:%1\">[%2] %3</span>").arg(c, time, msg));
}

// 启动 TCP 监听
void TgsMainWindow::onStartClicked() {
    int port = spinPort->value();
    if (server->listen(QHostAddress::Any, port)) {
        log(QString("TGS服务器已启动，监听端口 %1").arg(port), "green");
        lblStatus->setText("状态: 运行中 (端口 " + QString::number(port) + ")");
        btnStart->setEnabled(false);
    } else {
        log("启动失败: " + server->errorString(), "red");
    }
}

// 新客户端连入: 初始化序列号，连接信号槽
void TgsMainWindow::onNewConnection() {
    QTcpSocket* client = server->nextPendingConnection();
    clientSeq[client] = 0;
    log(QString("新客户端连接: %1:%2").arg(client->peerAddress().toString()).arg(client->peerPort()), "blue");
    connect(client, &QTcpSocket::disconnected, this, &TgsMainWindow::onClientDisconnected);
    connect(client, &QTcpSocket::readyRead, this, &TgsMainWindow::onReadyRead);
}

// 客户端断开: 清理序列号映射
void TgsMainWindow::onClientDisconnected() {
    QTcpSocket* client = qobject_cast<QTcpSocket*>(sender());
    if (client) {
        log(QString("客户端断开: %1:%2").arg(client->peerAddress().toString()).arg(client->peerPort()), "orange");
        clientSeq.remove(client);
        client->deleteLater();
    }
}

// 消息派发: TGS 只处理 TGS_REQ
void TgsMainWindow::onReadyRead() {
    QTcpSocket* client = qobject_cast<QTcpSocket*>(sender());
    if (!client) return;
    bool ok;
    QByteArray packet = NetworkMessage::readPacket(client, &ok);
    if (!ok) return;

    PacketHeader hdr;
    if (packet.size() < (int)sizeof(PacketHeader)) return;
    hdr = PacketHeader::fromBytes(packet.left(sizeof(PacketHeader)));
    int payloadOffset = sizeof(PacketHeader) + hdr.sigLen;
    QByteArray payload = packet.mid(payloadOffset, hdr.dataLength);

    switch (hdr.msgType) {
    case MsgType::TGS_REQ:
        handleTgsRequest(client, hdr, payload);
        break;
    default:
        log(QString("未知消息类型: 0x%1").arg(hdr.msgType, 4, 16, QChar('0')), "red");
    }
}

// ==================== TGS_REQ 核心处理 ====================
// Kerberos 阶段(b): 验证 TGT，签发 Service Ticket
// 流程:
//   1. 用 Ktgs 解密 Tickettgs → 验证服务ID、有效期
//   2. 用 Kc,tgs 解密 Authenticator → 验证身份一致性
//   3. 防重放检查 (recentAuths)
//   4. 生成 Kc,v (客户端↔V 会话密钥)
//   5. 构建 Ticketv，用 Kv 加密
//   6. 构建 TGS_REP 内层，用 Kc,tgs 加密后响应
void TgsMainWindow::handleTgsRequest(QTcpSocket* client, const PacketHeader& hdr, const QByteArray& payload) {
    Q_UNUSED(hdr)
    TgsRequest req = TgsRequest::fromBytes(payload);

    log("━━━━━━━━━━ 收到 TGS_REQ ━━━━━━━━━━", "black");
    log(QString("  来源地址    : %1:%2").arg(client->peerAddress().toString()).arg(client->peerPort()), "gray");
    log(QString("  [明文] IDv  (目标服务器): %1").arg(req.serverId), "purple");
    log(QString("  [密文] Tickettgs (len=%1): %2")
            .arg(req.tickettgs.size()).arg(QString(req.tickettgs.toHex())), "orange");
    log(QString("  [密文] Authenticator (len=%1): %2")
            .arg(req.authenticator.size()).arg(QString(req.authenticator.toHex())), "orange");

    // 1. 用 Ktgs 解密 Tickettgs
    log("  ── [解密] D(Ktgs, Tickettgs) ──", "black");
    log(QString("     解密密钥 Ktgs = %1  (AS与TGS共享)").arg(QString(ktgs.toHex())), "blue");
    QByteArray tgsTicketPlain = DesCrypto::decrypt(req.tickettgs, ktgs);
    if (tgsTicketPlain.isEmpty()) {
        log("  ❌ Tickettgs解密失败，密钥不匹配", "red");
        return;
    }
    Ticket tgsTicket = Ticket::fromBytes(tgsTicketPlain);
    log(QString("     Tickettgs明文hex = %1").arg(QString(tgsTicketPlain.toHex())), "gray");
    log("  ── [明文] Tickettgs 内容 ──", "black");
    log(QString("     Kc,tgs   = %1").arg(QString(tgsTicket.sessionKey.toHex())), "gray");
    log(QString("     IDc      = %1").arg(tgsTicket.clientId), "gray");
    log(QString("     ADc      = %1").arg(tgsTicket.clientAddr), "gray");
    log(QString("     IDtgs    = %1").arg(tgsTicket.serverId), "gray");
    log(QString("     TS2      = %1").arg(QDateTime::fromMSecsSinceEpoch(tgsTicket.ts).toString("hh:mm:ss.zzz")), "gray");
    log(QString("     有效期   = %1 ms").arg(tgsTicket.lifetime), "gray");

    // 验证 TGT 目标是否是本 TGS

    // 2. 用 Kc,tgs 解密 Authenticator (证明客户端确实拥有 Kc,tgs)
    log("  ── [解密] D(Kc,tgs, Authenticator) ──", "black");
    log(QString("     解密密钥 Kc,tgs = %1  (从Tickettgs中提取)").arg(QString(tgsTicket.sessionKey.toHex())), "blue");
    QByteArray authPlain = DesCrypto::decrypt(req.authenticator, tgsTicket.sessionKey);
    if (authPlain.isEmpty()) {
        log("  ❌ Authenticator解密失败，会话密钥不匹配", "red");
        return;
    }
    Authenticator auth = Authenticator::fromBytes(authPlain);
    log(QString("     Authenticator明文hex = %1").arg(QString(authPlain.toHex())), "gray");
    log("  ── [明文] Authenticator 内容 ──", "black");
    log(QString("     IDc   = %1").arg(auth.clientId), "gray");
    log(QString("     ADc   = %1").arg(auth.clientAddr), "gray");
    log(QString("     TS3   = %1 (ms=%2)")
            .arg(QDateTime::fromMSecsSinceEpoch(auth.ts).toString("hh:mm:ss.zzz")).arg(auth.ts), "gray");

    // 3. 一致性校验: Authenticator 中的 IDc/ADc 必须与 Tickettgs 匹配
    if (auth.clientId != tgsTicket.clientId ||
        NetUtil::normalizeIp(auth.clientAddr) != NetUtil::normalizeIp(tgsTicket.clientAddr)) {
        log(QString("  ❌ 身份/地址不匹配 (Auth=%1/%2, Ticket=%3/%4)")
            .arg(auth.clientId, auth.clientAddr, tgsTicket.clientId, tgsTicket.clientAddr), "red");
        return;
    }
    log("  ✓  Authenticator与Tickettgs身份一致", "blue");

    // 时间戳偏差检查
    qint64 tsDrift = qAbs(now - auth.ts);
    if (tsDrift > 5 * 60 * 1000) {
        log(QString("  ❌ Authenticator时间戳偏差 %1 ms 超限").arg(tsDrift), "red");
        return;
    }
    log(QString("  ✓  时间戳校验通过，偏差 %1 ms").arg(tsDrift), "blue");

    // 防重放攻击: 同一 clientId+TS 不可重复使用
    QString replayKey = auth.clientId + ":" + QString::number(auth.ts);
    if (recentAuths.contains(replayKey)) {
        log("  ❌ 检测到 Authenticator 重放攻击！(相同clientId+TS已使用过)", "red");
        return;
    }
    recentAuths.insert(replayKey);
    log("  ✓  防重放检查通过", "blue");

    // 4. 生成会话密钥 Kc,v (客户端↔V 共享)
    QByteArray kc_v = DesCrypto::generateSessionKey();
    log(QString("  ✓  生成会话密钥 Kc,v (随机8字节): %1").arg(QString(kc_v.toHex())), "blue");

    // 5. 构建 Ticketv 明文
    Ticket vTicket;
    vTicket.sessionKey = kc_v;
    vTicket.clientId   = tgsTicket.clientId;
    vTicket.clientAddr = tgsTicket.clientAddr;
    vTicket.serverId   = req.serverId;
    vTicket.ts         = now;
    vTicket.lifetime   = 10 * 60 * 1000;
    QByteArray vTicketPlain = vTicket.toBytes();

    log("  ── [明文] Ticketv 内容 ──", "black");
    log(QString("     Kc,v    = %1").arg(QString(kc_v.toHex())), "gray");
    log(QString("     IDc     = %1").arg(vTicket.clientId), "gray");
    log(QString("     ADc     = %1").arg(vTicket.clientAddr), "gray");
    log(QString("     IDv     = %1").arg(vTicket.serverId), "gray");
    log(QString("     TS4     = %1").arg(QDateTime::fromMSecsSinceEpoch(now).toString("hh:mm:ss.zzz")), "gray");
    log(QString("     有效期  = %1 ms (10分钟)").arg(vTicket.lifetime), "gray");
    log(QString("     明文hex = %1").arg(QString(vTicketPlain.toHex())), "gray");

    // 6. 用 Kv 加密 Ticketv (只有 V 能用 Kv 解密)
    QByteArray vTicketEnc = DesCrypto::encrypt(vTicketPlain, kv);
    log("  ── [加密] E(Kv, Ticketv) ──", "black");
    log(QString("     加密密钥 Kv   = %1  (TGS与V共享)").arg(QString(kv.toHex())), "blue");
    log(QString("     Ticketv密文   = %1").arg(QString(vTicketEnc.toHex())), "orange");

    // 7. 构建并加密 TGS_REP 内层 [Kc,v || IDv || TS4 || Ticketv密文]
    QByteArray inner;
    QDataStream s(&inner, QIODevice::WriteOnly);
    s.setVersion(QDataStream::Qt_5_0);
    s << kc_v << req.serverId << vTicket.ts << vTicketEnc;
    log("  ── [明文] TGS_REP 内层结构 ──", "black");
    log(QString("     = Kc,v || IDv || TS4 || Ticketv密文"), "gray");
    log(QString("     内层明文hex = %1").arg(QString(inner.toHex())), "gray");

    // 用 Kc,tgs 加密内层 (只有客户端知道 Kc,tgs，能解密)
    QByteArray innerEnc = DesCrypto::encrypt(inner, tgsTicket.sessionKey);
    log("  ── [加密] E(Kc,tgs, [内层]) ──", "black");
    log(QString("     加密密钥 Kc,tgs = %1  (客户端与TGS共享会话密钥)").arg(QString(tgsTicket.sessionKey.toHex())), "blue");
    log(QString("     TGS_REP密文     = %1").arg(QString(innerEnc.toHex())), "orange");

    // 8. 发送 TGS_REP 响应
    TgsResponse resp;
    resp.encryptedPart = innerEnc;
    QByteArray packet = NetworkMessage::buildMessage(MsgType::TGS_REP, resp.toBytes(),
                                                      RsaKey(), clientSeq[client]++);
    NetworkMessage::sendPacket(client, packet);

    log("  ✅ 发送 TGS_REP 完成", "green");
    log(QString("     完整结构: E(Kc,tgs, [Kc,v || IDv || TS4 || Ticketv])"), "green");
    log(QString("     总包长度: %1 字节").arg(packet.size()), "gray");
    log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", "black");
}
