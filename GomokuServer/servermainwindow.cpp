#include "servermainwindow.h"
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
#include <QListWidget>
#include <QHostAddress>

// ==================== 构造函数 ====================
// GomokuServer V (应用服务器)
// 职责: 验证 Service Ticket，主持五子棋对局
// 预共享密钥: Kv (与 TGS 共享，用于解密 Ticketv)
ServerMainWindow::ServerMainWindow(QWidget *parent)
    : QMainWindow(parent)
    , server(new QTcpServer(this))
    , nextSessionId(1)
{
    setupUi();
    // 派生预共享密钥 Kv (TGS 与 V 之间共享)
    kv = DesCrypto::deriveKey("tgs_v_shared_secret_key_5678");

    connect(btnStart, &QPushButton::clicked, this, &ServerMainWindow::onStartClicked);
    connect(server, &QTcpServer::newConnection, this, &ServerMainWindow::onNewConnection);

    log("════════════════════════════════════════", "black");
    log("  GomokuServer V (应用服务器) 初始化完成", "green");
    log("════════════════════════════════════════", "black");
    log("  ── [预共享密钥] ──", "black");
    log(QString("  Kv (TGS-V共享密钥, 8字节DES): %1  (用于解密Ticketv)").arg(QString(kv.toHex())), "blue");
    log("  注: Kv与TGS共享，用于解密客户端携带的Ticketv，验证客户端身份", "gray");
    log("  注: 认证后的游戏消息用 Kc,v (会话密钥) 进行DES加密保护", "gray");
    log("────────────────────────────────────────", "black");
}

ServerMainWindow::~ServerMainWindow() {
    for (auto* s : sessions) delete s;
    for (auto* p : clients) if (p) delete p;
}

// ==================== 界面搭建 ====================
// 两列布局:
//   左侧: V 服务器控制 + 认证与通信日志
//   右侧: 已连接客户端列表 + 进行中的对局列表
void ServerMainWindow::setupUi() {
    auto* central = new QWidget(this);
    setCentralWidget(central);
    auto* hlayMain = new QHBoxLayout(central);

    // 左侧: 控制+日志
    auto* vlayLeft = new QVBoxLayout();
    auto* grp = new QGroupBox("V服务器控制 (分布式配置)", this);
    auto* glay = new QGridLayout(grp);
    glay->setColumnStretch(0, 0); glay->setColumnStretch(1, 1);
    glay->setColumnStretch(2, 0); glay->setColumnStretch(3, 0);

    lblStatus = new QLabel("状态: 停止", this);
    spinPort = new QSpinBox(this);
    spinPort->setRange(1024, 65535);
    spinPort->setValue(5173);
    btnStart = new QPushButton("启动游戏服务器", this);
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
    editOtherTgsHost = new QLineEdit("127.0.0.1", this);
    editOtherTgsHost->setMaximumWidth(120);
    spinOtherTgsPort = new QSpinBox(this);
    spinOtherTgsPort->setRange(1, 65535); spinOtherTgsPort->setValue(5000);
    spinOtherTgsPort->setMaximumWidth(80);

    { auto* l=new QLabel("AS地址:",this); l->setObjectName("lblField"); glay->addWidget(l, 1, 0, Qt::AlignRight); }
    glay->addWidget(editOtherAsHost, 1, 1);
    { auto* l=new QLabel("端口:",this); l->setObjectName("lblField"); glay->addWidget(l, 1, 2, Qt::AlignRight); }
    glay->addWidget(spinOtherAsPort, 1, 3);
    { auto* l=new QLabel("TGS地址:",this); l->setObjectName("lblField"); glay->addWidget(l, 2, 0, Qt::AlignRight); }
    glay->addWidget(editOtherTgsHost, 2, 1);
    { auto* l=new QLabel("端口:",this); l->setObjectName("lblField"); glay->addWidget(l, 2, 2, Qt::AlignRight); }
    glay->addWidget(spinOtherTgsPort, 2, 3);

    vlayLeft->addWidget(grp);

    // ---- 认证与通信日志 ----
    auto* grp2 = new QGroupBox("认证与通信日志 (相互认证 / DES加密 / RSA签名)", this);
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
    vlayLeft->addWidget(grp2);
    hlayMain->addLayout(vlayLeft, 2);

    // 右侧: 客户端列表+对局列表
    auto* vlayRight = new QVBoxLayout();
    auto* grp3 = new QGroupBox("已连接客户端", this);
    auto* vlay3 = new QVBoxLayout(grp3);
    listClients = new QListWidget(this);
    vlay3->addWidget(listClients);
    vlayRight->addWidget(grp3);

    auto* grp4 = new QGroupBox("进行中的对局", this);
    auto* vlay4 = new QVBoxLayout(grp4);
    listGames = new QListWidget(this);
    vlay4->addWidget(listGames);
    vlayRight->addWidget(grp4);
    hlayMain->addLayout(vlayRight, 1);

    setWindowTitle("五子棋服务器 V (应用服务器)");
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
        QListWidget {
            border: 1px solid #d0d5de;
            border-radius: 6px;
            background-color: #ffffff;
            font-size: 12px;
            padding: 4px;
        }
        QListWidget::item { padding: 6px 8px; border-radius: 4px; }
        QListWidget::item:selected { background-color: #3498db; color: white; }
        QSpinBox::up-button, QSpinBox::down-button {
            border: none; background-color: #e6e9ed; width: 18px; border-radius: 2px;
        }
    )");
}

// ==================== 日志输出 ====================
void ServerMainWindow::log(const QString& msg, const QString& color) {
    QString time = QDateTime::currentDateTime().toString("hh:mm:ss.zzz");
    QString c = (color == "black") ? "#555555" : color;
    textLog->append(QString("<span style=\"color:%1\">[%2] %3</span>").arg(c, time, msg));
}

// 启动 TCP 监听
void ServerMainWindow::onStartClicked() {
    int port = spinPort->value();
    if (server->listen(QHostAddress::Any, port)) {
        log(QString("游戏服务器已启动，监听端口 %1").arg(port), "green");
        lblStatus->setText("状态: 运行中 (端口 " + QString::number(port) + ")");
        btnStart->setEnabled(false);
    } else {
        log("启动失败: " + server->errorString(), "red");
    }
}

// 新客户端连入: 初始化 Player 相关映射，在 UI 列表中添加条目
void ServerMainWindow::onNewConnection() {
    QTcpSocket* client = server->nextPendingConnection();
    clientSeq[client] = 0;
    serverSeq[client] = 0;
    clients[client] = nullptr;
    log(QString("新客户端连接: %1:%2").arg(client->peerAddress().toString()).arg(client->peerPort()), "blue");
    listClients->addItem(QString("%1:%2 [未认证]")
                         .arg(client->peerAddress().toString())
                         .arg(client->peerPort()));
    connect(client, &QTcpSocket::disconnected, this, &ServerMainWindow::onClientDisconnected);
    connect(client, &QTcpSocket::readyRead, this, &ServerMainWindow::onReadyRead);
}

// 客户端断开: 清理 Player、Session 引用、UI 列表
void ServerMainWindow::onClientDisconnected() {
    QTcpSocket* client = qobject_cast<QTcpSocket*>(sender());
    if (!client) return;
    log(QString("客户端断开: %1:%2").arg(client->peerAddress().toString()).arg(client->peerPort()), "orange");

    Player* p = clients.value(client, nullptr);
    if (p) {
        // 若玩家在某个对局中，从 session 移除，并结束对局
        int sid = p->sessionId;
        if (sid >= 0 && sessions.contains(sid)) {
            GameSession* s = sessions[sid];
            s->removePlayer(p);
            log(QString("玩家 %1 断线，对局 #%2 提前结束").arg(p->name).arg(sid), "orange");
            // 通知剩余玩家（如有）对手已断线
            for (auto* other : s->getPlayers()) {
                QByteArray msg = QString("对手 %1 断线，对局结束").arg(p->name).toUtf8();
                QByteArray pkt = NetworkMessage::buildMessage(MsgType::GAME_STATE, msg,
                                     RsaKey(), serverSeq[other->socket]++, other->sessionKey);
                NetworkMessage::sendPacket(other->socket, pkt);
            }
            // 清理 session（对局结束）
            onSessionEnded(sid, "");
        }
        delete p;  // 释放 Player 堆内存
    }

    clientSeq.remove(client);
    serverSeq.remove(client);
    clients.remove(client);

    for (int i = 0; i < listClients->count(); i++) {
        if (listClients->item(i)->text().contains(client->peerAddress().toString() + ":" +
                                                   QString::number(client->peerPort()))) {
            delete listClients->takeItem(i); break;
        }
    }
    client->deleteLater();
}

// 消息派发: 解析包头，根据是否已认证选择解密密钥，路由到对应处理函数
void ServerMainWindow::onReadyRead() {
    QTcpSocket* client = qobject_cast<QTcpSocket*>(sender());
    if (!client) return;
    bool ok;
    QByteArray packet = NetworkMessage::readPacket(client, &ok);
    if (!ok) return;

    // 先提取首部以确定消息类型
    PacketHeader hdr = PacketHeader::fromBytes(packet.left(sizeof(PacketHeader)));
    QByteArray payload;

    Player* p = clients.value(client, nullptr);
    QByteArray currentKey;
    if (p && p->authenticated) {
        currentKey = p->sessionKey;
    }

    // 根据消息类型决定是否需要 DES 解密载荷
    // 只有 GAME_* 系列消息在 buildMessage 时传入了 sessionKey
    bool useKey = (hdr.msgType == MsgType::GAME_MOVE ||
                   hdr.msgType == MsgType::GAME_CHAT ||
                   hdr.msgType == MsgType::GAME_MATCH ||
                   hdr.msgType == MsgType::GAME_LEAVE);

    // 提取加密密文（用于解密前日志展示）
    QByteArray encPayload;
    if (useKey && !currentKey.isEmpty()) {
        int encOffset = sizeof(PacketHeader) + hdr.sigLen;
        if (packet.size() >= encOffset + (int)hdr.dataLength) {
            encPayload = packet.mid(encOffset, hdr.dataLength);
        }
    }

    if (!NetworkMessage::parseMessage(packet, RsaKey(), hdr, payload, useKey ? currentKey : QByteArray())) {
        log("❌ 消息解析或验证失败", "red");
        return;
    }

    switch (hdr.msgType) {
    case MsgType::AP_REQ:
        handleApRequest(client, hdr, payload);
        break;
    case MsgType::GAME_MOVE:
    case MsgType::GAME_CHAT:
    case MsgType::GAME_MATCH:
    case MsgType::GAME_LEAVE:
        handleGameMessage(client, hdr, payload, encPayload);
        break;
    default:
        log(QString("未知消息类型: 0x%1").arg(hdr.msgType, 4, 16, QChar('0')), "red");
    }
}

// ==================== AP_REQ 核心处理 ====================
// Kerberos 阶段(c): 验证 Service Ticket，完成相互认证
// 流程:
//   1. 用 Kv 解密 Ticketv → 验证服务ID、有效期
//   2. 用 Kc,v 解密 Authenticator → 验证身份一致性、时间戳、防重放
//   3. 相互认证: 返回 E(Kc,v, [TS5+1]) 证明自己是合法 V
//   4. 创建 Player 记录，标记已认证
void ServerMainWindow::handleApRequest(QTcpSocket* client, const PacketHeader& hdr, const QByteArray& payload) {
    Q_UNUSED(hdr)
    ApRequest req = ApRequest::fromBytes(payload);

    log("━━━━━━━━━━ 收到 AP_REQ ━━━━━━━━━━", "black");
    log(QString("  来源地址    : %1:%2").arg(client->peerAddress().toString()).arg(client->peerPort()), "gray");
    log(QString("  [密文] Ticketv (len=%1)      : %2")
            .arg(req.ticketv.size()).arg(QString(req.ticketv.toHex())), "orange");
    log(QString("  [密文] Authenticator (len=%1) : %2")
            .arg(req.authenticator.size()).arg(QString(req.authenticator.toHex())), "orange");

    // 1. 用 Kv 解密 Ticketv
    log("  ── [解密] D(Kv, Ticketv) ──", "black");
    log(QString("     解密密钥 Kv = %1  (TGS与V共享)").arg(QString(kv.toHex())), "blue");
    QByteArray vTicketPlain = DesCrypto::decrypt(req.ticketv, kv);
    if (vTicketPlain.isEmpty()) {
        log("  ❌ Ticketv解密失败，密钥不匹配", "red");
        return;
    }
    Ticket vTicket = Ticket::fromBytes(vTicketPlain);
    log(QString("     Ticketv明文hex = %1").arg(QString(vTicketPlain.toHex())), "gray");
    log("  ── [明文] Ticketv 内容 ──", "black");
    log(QString("     Kc,v    = %1").arg(QString(vTicket.sessionKey.toHex())), "gray");
    log(QString("     IDc     = %1").arg(vTicket.clientId), "gray");
    log(QString("     ADc     = %1").arg(vTicket.clientAddr), "gray");
    log(QString("     IDv     = %1").arg(vTicket.serverId), "gray");
    log(QString("     TS4     = %1").arg(QDateTime::fromMSecsSinceEpoch(vTicket.ts).toString("hh:mm:ss.zzz")), "gray");
    log(QString("     有效期  = %1 ms").arg(vTicket.lifetime), "gray");

    // 验证 Ticket 目标是否是本 V
    if (vTicket.serverId != "GomokuV1") {
        log("  ❌ Ticketv目标服务不匹配 (期望=GomokuV1, 实际=" + vTicket.serverId + ")", "red");
        return;
    }

    qint64 now = QDateTime::currentDateTimeUtc().toMSecsSinceEpoch();
    qint64 remaining = vTicket.ts + vTicket.lifetime - now;
    if (remaining <= 0) {
        log("  ❌ Ticketv已过期", "red");
        return;
    }
    log(QString("  ✓  Ticketv有效，剩余有效期 %1 ms").arg(remaining), "blue");

    // 2. 用 Kc,v 解密 Authenticator (证明客户端拥有 Kc,v)
    log("  ── [解密] D(Kc,v, Authenticator) ──", "black");
    log(QString("     解密密钥 Kc,v = %1  (从Ticketv中提取)").arg(QString(vTicket.sessionKey.toHex())), "blue");
    QByteArray authPlain = DesCrypto::decrypt(req.authenticator, vTicket.sessionKey);
    if (authPlain.isEmpty()) {
        log("  ❌ Authenticator解密失败，会话密钥不匹配", "red");
        return;
    }
    Authenticator auth = Authenticator::fromBytes(authPlain);
    log(QString("     Authenticator明文hex = %1").arg(QString(authPlain.toHex())), "gray");
    log("  ── [明文] Authenticator 内容 ──", "black");
    log(QString("     IDc  = %1").arg(auth.clientId), "gray");
    log(QString("     ADc  = %1").arg(auth.clientAddr), "gray");
    log(QString("     TS5  = %1 (ms=%2)")
            .arg(QDateTime::fromMSecsSinceEpoch(auth.ts).toString("hh:mm:ss.zzz")).arg(auth.ts), "gray");

    qint64 tsDrift = qAbs(now - auth.ts);
    if (tsDrift > 5 * 60 * 1000) {
        log(QString("  ❌ Authenticator时间戳偏差 %1 ms 超限").arg(tsDrift), "red");
        return;
    }
    log(QString("  ✓  时间戳校验通过，偏差 %1 ms").arg(tsDrift), "blue");

    // 防重放攻击
    QString replayKey = auth.clientId + ":" + QString::number(auth.ts);
    if (recentAuths.contains(replayKey)) {
        log("  ❌ 检测到 Authenticator 重放攻击！(相同clientId+TS已使用过)", "red");
        return;
    }
    recentAuths.insert(replayKey);
    log("  ✓  防重放检查通过", "blue");

    // 身份一致性校验
    if (auth.clientId != vTicket.clientId ||
        NetUtil::normalizeIp(auth.clientAddr) != NetUtil::normalizeIp(vTicket.clientAddr)) {
        log(QString("  ❌ 身份/地址不匹配 (Auth=%1/%2, Ticket=%3/%4)")
            .arg(auth.clientId, auth.clientAddr, vTicket.clientId, vTicket.clientAddr), "red");
        return;
    }
    log("  ✓  Authenticator与Ticketv身份一致，客户端身份确认", "blue");

    // 3. 相互认证: 构建 E(Kc,v, [TS5+1])
    qint64 ts5plus1 = auth.ts + 1;
    QByteArray tsData;
    QDataStream ds(&tsData, QIODevice::WriteOnly);
    ds.setVersion(QDataStream::Qt_5_0);
    ds << ts5plus1;
    log("  ── [相互认证] 构建 AP_REP: E(Kc,v, [TS5+1]) ──", "black");
    log(QString("     TS5     = %1 (ms)").arg(auth.ts), "gray");
    log(QString("     TS5+1   = %1 (ms)  <-- 客户端将验证此值").arg(ts5plus1), "gray");
    log(QString("     明文hex = %1").arg(QString(tsData.toHex())), "gray");

    QByteArray encTs = DesCrypto::encrypt(tsData, vTicket.sessionKey);
    log(QString("     加密密钥 Kc,v = %1").arg(QString(vTicket.sessionKey.toHex())), "blue");
    log(QString("     AP_REP密文    = %1").arg(QString(encTs.toHex())), "orange");

    ApResponse resp;
    resp.encryptedTs = encTs;
    QByteArray respPayload = resp.toBytes();
    QByteArray packet = NetworkMessage::buildMessage(MsgType::AP_REP, respPayload,
                                                      RsaKey(), serverSeq[client]++);
    NetworkMessage::sendPacket(client, packet);

    // 创建玩家记录 (已认证)
    if (clients.value(client, nullptr)) {
        delete clients[client];
    }
    Player* p = new Player();
    p->socket = client;
    p->name = vTicket.clientId;
    p->isBlack = false;
    p->authenticated = true;
    p->sessionKey = vTicket.sessionKey;
    p->sessionId = -1;
    clients[client] = p;

    log("  ✅ 发送 AP_REP 完成，相互认证成功", "green");
    log(QString("     结构: E(Kc,v, [TS5+1])").arg(QString(vTicket.sessionKey.toHex())), "green");
    log(QString("     用户 [%1] 已通过Kerberos完整认证，会话密钥 Kc,v = %2")
            .arg(vTicket.clientId).arg(QString(vTicket.sessionKey.toHex())), "green");
    log(QString("     后续所有游戏消息将用 Kc,v 进行DES加密传输"), "gray");
    log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", "black");

    // 更新客户端列表 (未认证 → 已认证)
    QString portStr = ":" + QString::number(client->peerPort());
    for (int i = 0; i < listClients->count(); i++) {
        QString itemText = listClients->item(i)->text();
        if (itemText.contains(client->peerAddress().toString()) && itemText.contains(portStr)) {
            listClients->item(i)->setText(client->peerAddress().toString() +
                portStr + " [已认证: " + vTicket.clientId + "]");
            break;
        }
    }
}

// ==================== 游戏消息处理 ====================
// 处理匹配、落子、聊天、退出等游戏消息
// 所有消息均需通过认证检查
void ServerMainWindow::handleGameMessage(QTcpSocket* client, const PacketHeader& hdr, const QByteArray& payload, const QByteArray& encPayload) {
    Player* p = findPlayer(client);
    if (!p || !p->authenticated) {
        log("❌ 未认证客户端发送游戏消息", "red");
        return;
    }

    if (hdr.msgType == MsgType::GAME_MATCH) {
        // 从载荷中读取客户端公钥（PEM格式）
        if (!payload.isEmpty()) {
            p->publicKey = payload;
            log(QString("  收到 %1 的公钥，长度=%2").arg(p->name).arg(payload.size()), "gray");
        }

        // 匹配逻辑: 查找有空位的 session，没有则新建
        GameSession* target = nullptr;
        for (auto* s : sessions) {
            if (!s->isFull()) { target = s; break; }
        }
        if (!target) {
            target = new GameSession(nextSessionId++, this);
            connect(target, &GameSession::gameEnded, this, &ServerMainWindow::onSessionEnded);
            connect(target, &GameSession::logMessage, this, &ServerMainWindow::log);
            sessions[target->getId()] = target;
            listGames->addItem(QString("对局 #%1: 等待玩家...").arg(target->getId()));
        }
        target->addPlayer(p);
        p->sessionId = target->getId();
        log(QString("用户 %1 加入对局 #%2 (%3)")
            .arg(p->name).arg(target->getId())
            .arg(target->isFull() ? "开始对局" : "等待对手"), "blue");

        // 若两人已满，向双方发送 MatchResult (含对方公钥)
        if (target->isFull()) {
            auto players = target->getPlayers();
            for (int i = 0; i < players.size(); ++i) {
                Player* cur = players[i];
                Player* opp = players[1 - i];
                GameMatchResult res;
                res.sessionId = target->getId();
                res.isBlack = cur->isBlack;
                res.opponentName = opp->name;
                res.opponentPublicKey = opp->publicKey; // 发送对方的公钥给当前玩家

                QByteArray resPayload = res.toBytes();
                QByteArray resPacket = NetworkMessage::buildMessage(MsgType::GAME_MATCH, resPayload,
                                                                   RsaKey(), serverSeq[cur->socket]++, cur->sessionKey);
                NetworkMessage::sendPacket(cur->socket, resPacket);
            }
        }

        // 更新对局列表
        for (int i = 0; i < listGames->count(); i++) {
            if (listGames->item(i)->text().contains(QString::number(target->getId()))) {
                listGames->item(i)->setText(QString("对局 #%1: %2")
                    .arg(target->getId()).arg(target->isFull() ? "进行中" : "等待玩家..."));
                break;
            }
        }
    }
    else if (hdr.msgType == MsgType::GAME_MOVE) {
        // 落子: 显示加解密信息 → 验证RSA签名 → 广播 → 检查胜负
        GameMove move = GameMove::fromBytes(payload);

        log("━━━━━━━━━━ 收到 GAME_MOVE ━━━━━━━━━━", "black");
        log(QString("  对局 #%1").arg(move.sessionId), "gray");
        log("  ── [明文] ──", "black");
        log(QString("     玩家      = %1").arg(p->name), "purple");
        log(QString("     落子      = (%1,%2)").arg(move.x).arg(move.y), "purple");
        log(QString("     颜色      = %1").arg(move.isBlack ? "黑方" : "白方"), "gray");
        log(QString("     时间戳    = %1 (ms=%2)")
                .arg(QDateTime::fromMSecsSinceEpoch(move.timestamp).toString("hh:mm:ss.zzz"))
                .arg(move.timestamp), "gray");
        if (!encPayload.isEmpty())
            log(QString("  [密文] E(Kc,v, payload) = %1").arg(QString(encPayload.toHex())), "orange");
        else
            log("  [密文] (未加密或无法获取加密前载荷)", "gray");

        // RSA签名验证 (非对称不可否认性)
        QByteArray signedData;
        QDataStream ss(&signedData, QIODevice::WriteOnly);
        ss.setVersion(QDataStream::Qt_5_0);
        ss << move.sessionId << move.x << move.y << move.isBlack << move.timestamp;
        log("  ── [RSA签名] ──", "black");
        log(QString("     被签数据hex = %1").arg(QString(signedData.toHex())), "gray");
        log(QString("     签名值(hex) = %1").arg(QString(move.signature.toHex())), "gray");
        log(QString("     签名长度    = %1 字节").arg(move.signature.size()), "gray");

        bool sigValid = false;
        if (!p->publicKey.isEmpty()) {
            RsaKey pubKey = RsaCrypto::keyFromBytes(p->publicKey);
            sigValid = RsaCrypto::verify(signedData, move.signature, pubKey);
            log(QString("  [验签] %1 (公钥指纹: %2)")
                    .arg(sigValid ? "✓ RSA验证通过" : "✗ RSA验证失败")
                    .arg(publicKeyFingerprint(p->publicKey)),
                sigValid ? "green" : "red");
        } else {
            log("  [验签] 跳过 (无对方公钥)", "orange");
        }

        if (!sigValid) {
            log("  ❌ 棋步RSA签名验证失败，拒绝落子", "red");
            log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", "black");
            return;
        }

        // 落子逻辑: 验证合法性 → 广播 → 检查胜负
        if (sessions.contains(move.sessionId)) {
            auto* s = sessions[move.sessionId];
            if (s->makeMove(move.x, move.y, move.isBlack)) {
                // 先广播落子，再处理结束判定，确保对手能收到第5子的位置
                broadcastToSession(move.sessionId, payload, MsgType::GAME_MOVE);
                if (s->isGameOver()) {
                    QByteArray statePayload = s->getWinner().toUtf8();
                    broadcastToSession(move.sessionId, statePayload, MsgType::GAME_STATE);
                    onSessionEnded(move.sessionId, s->getWinner());
                }
            } else {
                log("  ❌ 落子不合法 (位置已有棋子或顺序错误)", "red");
            }
        }
        log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", "black");
    }
    else if (hdr.msgType == MsgType::GAME_CHAT) {
        // 聊天: 显示加解密信息 → 验证RSA签名 → 广播
        GameChat chat = GameChat::fromBytes(payload);

        log("━━━━━━━━━━ 收到 GAME_CHAT ━━━━━━━━━━", "black");
        log(QString("  对局 #%1").arg(chat.sessionId), "gray");
        log("  ── [明文] ──", "black");
        log(QString("     发送者  = %1").arg(chat.sender), "purple");
        log(QString("     内容    = %1").arg(chat.content), "purple");
        log(QString("     时间戳  = %1 (ms=%2)")
                .arg(QDateTime::fromMSecsSinceEpoch(chat.timestamp).toString("hh:mm:ss.zzz"))
                .arg(chat.timestamp), "gray");
        if (!encPayload.isEmpty())
            log(QString("  [密文] E(Kc,v, payload) = %1").arg(QString(encPayload.toHex())), "orange");
        else
            log("  [密文] (未加密或无法获取加密前载荷)", "gray");

        // RSA签名验证 (端到端不可否认性)
        QByteArray signedData;
        QDataStream ss(&signedData, QIODevice::WriteOnly);
        ss.setVersion(QDataStream::Qt_5_0);
        ss << chat.sessionId << chat.sender << chat.content << chat.timestamp;
        log("  ── [RSA签名] ──", "black");
        log(QString("     被签数据hex = %1").arg(QString(signedData.toHex())), "gray");
        log(QString("     签名值(hex) = %1").arg(QString(chat.signature.toHex())), "gray");
        log(QString("     签名长度    = %1 字节").arg(chat.signature.size()), "gray");

        bool sigValid = false;
        if (!p->publicKey.isEmpty()) {
            RsaKey pubKey = RsaCrypto::keyFromBytes(p->publicKey);
            sigValid = RsaCrypto::verify(signedData, chat.signature, pubKey);
            log(QString("  [验签] %1 (公钥指纹: %2)")
                    .arg(sigValid ? "✓ RSA验证通过" : "✗ RSA验证失败")
                    .arg(publicKeyFingerprint(p->publicKey)),
                sigValid ? "green" : "red");
        } else {
            log("  [验签] 跳过 (无对方公钥)", "orange");
        }

        if (!sigValid) {
            log("  ❌ 聊天RSA签名验证失败，拒绝转发", "red");
            log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", "black");
            return;
        }

        broadcastToSession(chat.sessionId, payload, MsgType::GAME_CHAT);
        log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", "black");
    }
    else if (hdr.msgType == MsgType::GAME_LEAVE) {
        // 退出对局
        QDataStream stream(payload);
        stream.setVersion(QDataStream::Qt_5_0);
        int sid;
        stream >> sid;
        if (sessions.contains(sid)) {
            sessions[sid]->removePlayer(findPlayer(client));
            if (sessions[sid]->getPlayers().isEmpty()) {
                log(QString("对局 #%1 双方均已退出，清理对局").arg(sid), "red");
                onSessionEnded(sid, "");
            }
        }
    }
}

// 根据 QTcpSocket 查找 Player
Player* ServerMainWindow::findPlayer(QTcpSocket* sock) {
    return clients.value(sock, nullptr);
}

// 计算RSA公钥指纹 (SHA256截断前4字节, hex), 用于日志中标识身份
QString ServerMainWindow::publicKeyFingerprint(const QByteArray& pubKeyBytes) {
    QByteArray hash = HashUtil::sha256(pubKeyBytes);
    return hash.left(4).toHex(); // 8 hex chars, 紧凑标识
}

// 向对局中所有玩家广播消息 (自动使用各玩家的会话密钥加密)
void ServerMainWindow::broadcastToSession(int sid, const QByteArray& data, quint16 msgType) {
    if (!sessions.contains(sid)) return;
    for (auto* p : sessions[sid]->getPlayers()) {
        QByteArray packet = NetworkMessage::buildMessage(msgType, data, RsaKey(),
                                                          serverSeq[p->socket]++, p->sessionKey);
        NetworkMessage::sendPacket(p->socket, packet);
    }
}

// 对局结束: 更新 UI 列表，清理 session 对象
void ServerMainWindow::onSessionEnded(int id, const QString& winner) {
    for (int i = 0; i < listGames->count(); i++) {
        if (listGames->item(i)->text().contains(QString("#" + QString::number(id)))) {
            listGames->item(i)->setText(QString("对局 #%1: 已结束 (%2获胜)").arg(id).arg(winner));
            break;
        }
    }

    // 从sessions中删除已结束的对局，防止下一次匹配时进入旧session
    if (sessions.contains(id)) {
        GameSession* s = sessions.take(id);
        // 清除仍在session中的玩家的sessionId引用
        for (auto* p : s->getPlayers()) {
            p->sessionId = -1;
        }
        s->deleteLater();
    }
}
