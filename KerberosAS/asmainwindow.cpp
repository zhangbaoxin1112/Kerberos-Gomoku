#include "asmainwindow.h"
#include "networkmessage.h"
#include <QDateTime>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QMessageBox>
#include <QHeaderView>
#include <QDataStream>
#include <QLabel>
#include <QPushButton>
#include <QSpinBox>
#include <QLineEdit>
#include <QTextEdit>
#include <QHostAddress>
#include <QtSql/QSqlQuery>
#include <QtSql/QSqlError>

// ==================== 构造函数 ====================
// AS (Authentication Server — 认证服务器)
// 职责: 验证用户密码，签发 TGT (票据许可票据)
// 预共享密钥: Ktgs (与 TGS 共享，用于加密 Tickettgs)
AsMainWindow::AsMainWindow(QWidget *parent)
    : QMainWindow(parent)
    , server(new QTcpServer(this))
{
    setupUi();
    // 派生预共享密钥 Ktgs (AS 与 TGS 之间共享)
    ktgs = DesCrypto::deriveKey("as_tgs_shared_secret_key_1234");

    // 信号连接: 启动服务 / 连接数据库 / 新客户端接入
    connect(btnStart, &QPushButton::clicked, this, &AsMainWindow::onStartClicked);
    connect(btnDbConnect, &QPushButton::clicked, this, [this]() {
        if (initDatabase()) {
            loadUsersFromDB();
        }
    });
    connect(server, &QTcpServer::newConnection, this, &AsMainWindow::onNewConnection);

    // 启动日志输出
    log("════════════════════════════════════════", "black");
    log("  AS (认证服务器) 初始化完成", "green");
    log("════════════════════════════════════════", "black");
    log("  ── [预共享密钥] ──", "black");
    log(QString("  Ktgs (AS-TGS共享密钥, 8字节DES): %1").arg(QString(ktgs.toHex())), "blue");
    log("  注: Ktgs由AS和TGS预先协商共享，用于加密Tickettgs", "gray");
    log("  注: 用户密钥Kc由各用户注册时的密码派生，存于用户数据库", "gray");
    log("────────────────────────────────────────", "black");
    log("请先点击 [连接数据库] 加载用户，然后启动AS服务", "orange");
}

AsMainWindow::~AsMainWindow() {
    if (db.isOpen()) db.close();
}

// ==================== 界面搭建 ====================
// 三块区域: 数据库配置 / AS 服务器控制 / 认证日志
void AsMainWindow::setupUi() {
    auto* central = new QWidget(this);
    setCentralWidget(central);
    auto* vlay = new QVBoxLayout(central);

    // ---- 数据库配置 ----
    auto* grpDb = new QGroupBox("MySQL数据库配置 (用于用户注册与持久化)", this);
    auto* hlayDb = new QHBoxLayout(grpDb);
    editDbHost = new QLineEdit("127.0.0.1", this);
    editDbHost->setMaximumWidth(120);
    spinDbPort = new QSpinBox(this); spinDbPort->setRange(1, 65535); spinDbPort->setValue(3306);
    spinDbPort->setMaximumWidth(100);
    editDbName = new QLineEdit("GOMOUSER", this);
    editDbName->setMaximumWidth(120);
    editDbUser = new QLineEdit("root", this);
    editDbUser->setMaximumWidth(80);
    editDbPass = new QLineEdit(this);
    editDbPass->setEchoMode(QLineEdit::Password);
    editDbPass->setPlaceholderText("数据库密码");
    editDbPass->setMaximumWidth(120);
    btnDbConnect = new QPushButton("连接数据库", this);
    lblDbStatus = new QLabel("● 未连接", this);
    lblDbStatus->setStyleSheet("color: red; font-weight: bold;");

    { auto* l=new QLabel("主机:",this); l->setObjectName("lblField"); hlayDb->addWidget(l); }
    hlayDb->addWidget(editDbHost);
    { auto* l=new QLabel("端口:",this); l->setObjectName("lblField"); hlayDb->addWidget(l); }
    hlayDb->addWidget(spinDbPort);
    { auto* l=new QLabel("库名:",this); l->setObjectName("lblField"); hlayDb->addWidget(l); }
    hlayDb->addWidget(editDbName);
    { auto* l=new QLabel("用户:",this); l->setObjectName("lblField"); hlayDb->addWidget(l); }
    hlayDb->addWidget(editDbUser);
    { auto* l=new QLabel("密码:",this); l->setObjectName("lblField"); hlayDb->addWidget(l); }
    hlayDb->addWidget(editDbPass);
    hlayDb->addWidget(btnDbConnect);
    hlayDb->addWidget(lblDbStatus);
    hlayDb->addStretch();
    vlay->addWidget(grpDb);

    // ---- AS服务器控制 ----
    auto* grp = new QGroupBox("AS服务器控制 (分布式配置)", this);
    auto* glay = new QGridLayout(grp);
    glay->setColumnStretch(0, 0); glay->setColumnStretch(1, 1);
    glay->setColumnStretch(2, 0); glay->setColumnStretch(3, 0);

    lblStatus = new QLabel("状态: 停止", this);
    spinPort = new QSpinBox(this);
    spinPort->setRange(1024, 65535);
    spinPort->setValue(3000);
    btnStart = new QPushButton("启动AS服务", this);
    editSelfIp = new QLineEdit("127.0.0.1", this);
    editSelfIp->setMaximumWidth(130);
    editSelfIp->setToolTip("本机局域网IP，用于ticket中clientAddr的判定");

    { auto* l=new QLabel("本机IP:",this); l->setObjectName("lblField"); glay->addWidget(l, 0, 0, Qt::AlignRight); }
    glay->addWidget(editSelfIp, 0, 1);
    { auto* l=new QLabel("端口:",this); l->setObjectName("lblField"); glay->addWidget(l, 0, 2, Qt::AlignRight); }
    glay->addWidget(spinPort, 0, 3);
    glay->addWidget(btnStart, 0, 4);
    glay->addWidget(lblStatus, 0, 5);

    // 其它服务器地址 (分布式部署时手动配置，与客户端UI一致)
    editOtherTgsHost = new QLineEdit("127.0.0.1", this);
    editOtherTgsHost->setMaximumWidth(120);
    spinOtherTgsPort = new QSpinBox(this);
    spinOtherTgsPort->setRange(1, 65535); spinOtherTgsPort->setValue(5000);
    spinOtherTgsPort->setMaximumWidth(80);
    editOtherVHost = new QLineEdit("127.0.0.1", this);
    editOtherVHost->setMaximumWidth(120);
    spinOtherVPort = new QSpinBox(this);
    spinOtherVPort->setRange(1, 65535); spinOtherVPort->setValue(5173);
    spinOtherVPort->setMaximumWidth(80);

    { auto* l=new QLabel("TGS地址:",this); l->setObjectName("lblField"); glay->addWidget(l, 1, 0, Qt::AlignRight); }
    glay->addWidget(editOtherTgsHost, 1, 1);
    { auto* l=new QLabel("端口:",this); l->setObjectName("lblField"); glay->addWidget(l, 1, 2, Qt::AlignRight); }
    glay->addWidget(spinOtherTgsPort, 1, 3);
    { auto* l=new QLabel("V地址:",this); l->setObjectName("lblField"); glay->addWidget(l, 2, 0, Qt::AlignRight); }
    glay->addWidget(editOtherVHost, 2, 1);
    { auto* l=new QLabel("端口:",this); l->setObjectName("lblField"); glay->addWidget(l, 2, 2, Qt::AlignRight); }
    glay->addWidget(spinOtherVPort, 2, 3);

    vlay->addWidget(grp);

    // ---- 认证日志区域 ----
    auto* grp2 = new QGroupBox("认证日志 (消息认证 / 加密 / 不可否认)", this);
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

    setWindowTitle("Kerberos AS (认证服务器)");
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
// 向日志框追加带时间戳和颜色的消息
// color == "black" 时显示为深灰色 (#555555)，用于分隔线
void AsMainWindow::log(const QString& msg, const QString& color) {
    QString time = QDateTime::currentDateTime().toString("hh:mm:ss.zzz");
    QString c = (color == "black") ? "#555555" : color;
    textLog->append(QString("<span style=\"color:%1\">[%2] %3</span>").arg(c, time, msg));
}

// ==================== 数据库 ====================

// 初始化 MySQL 连接，自动建表 users (若不存在)
bool AsMainWindow::initDatabase() {
    if (db.isOpen()) db.close();
    if (QSqlDatabase::contains("as_conn"))
        QSqlDatabase::removeDatabase("as_conn");

    db = QSqlDatabase::addDatabase("QMYSQL", "as_conn");
    db.setHostName(editDbHost->text());
    db.setPort(spinDbPort->value());
    db.setDatabaseName(editDbName->text());
    db.setUserName(editDbUser->text());
    db.setPassword(editDbPass->text());

    if (!db.open()) {
        log("数据库连接失败: " + db.lastError().text(), "red");
        lblDbStatus->setText("● 连接失败");
        lblDbStatus->setStyleSheet("color: red; font-weight: bold;");
        QMessageBox::critical(this, "数据库错误",
            "无法连接到MySQL:\n" + db.lastError().text() +
            "\n\n请确认MySQL服务运行中，且用户名/密码正确。");
        return false;
    }

    // 建表（如果不存在）
    QSqlQuery q(db);
    bool ok = q.exec(
        "CREATE TABLE IF NOT EXISTS users ("
        "  id            INT AUTO_INCREMENT PRIMARY KEY,"
        "  username      VARCHAR(64) NOT NULL UNIQUE,"
        "  password_hash VARCHAR(64) NOT NULL,"
        "  des_key       VARCHAR(16) NOT NULL,"
        "  created_at    DATETIME DEFAULT CURRENT_TIMESTAMP"
        ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;"
    );
    if (!ok) {
        log("建表失败: " + q.lastError().text(), "red");
        return false;
    }

    log("数据库连接成功 (" + editDbHost->text() + ":" +
        QString::number(spinDbPort->value()) + "/" + editDbName->text() + ")", "green");
    lblDbStatus->setText("● 已连接");
    lblDbStatus->setStyleSheet("color: green; font-weight: bold;");
    return true;
}

// 从 MySQL 加载所有用户到内存缓存 userDB
// 每用户包含: password_hash (SHA256), desKey (8字节DES密钥)
bool AsMainWindow::loadUsersFromDB() {
    if (!db.isOpen()) return false;
    QSqlQuery q(db);
    q.exec("SELECT username, password_hash, des_key FROM users");
    int count = 0;
    while (q.next()) {
        QString uname = q.value(0).toString();
        QString hash  = q.value(1).toString();
        QByteArray dk = QByteArray::fromHex(q.value(2).toString().toUtf8());
        UserRecord rec;
        rec.passwordHash = hash;
        rec.desKey = dk;
        userDB[uname] = rec;
        count++;
    }
    log(QString("从数据库加载了 %1 个用户 (总缓存: %2)").arg(count).arg(userDB.size()), "blue");
    return true;
}

// 将新用户写入 MySQL (密码哈希 + DES密钥Hex)
bool AsMainWindow::saveUserToDB(const QString& username, const QString& passwordHash, const QString& desKeyHex) {
    if (!db.isOpen()) return false;
    QSqlQuery q(db);
    q.prepare("INSERT INTO users (username, password_hash, des_key) VALUES (:u, :h, :k)");
    q.bindValue(":u", username);
    q.bindValue(":h", passwordHash);
    q.bindValue(":k", desKeyHex);
    return q.exec();
}

// ==================== 网络 ====================

// 启动 TCP 监听
void AsMainWindow::onStartClicked() {
    int port = spinPort->value();
    if (server->listen(QHostAddress::Any, port)) {
        log(QString("AS服务器已启动，监听端口 %1").arg(port), "green");
        log("当前用户缓存: " + QString::number(userDB.size()) + " 用户", "blue");
        lblStatus->setText("状态: 运行中 (端口 " + QString::number(port) + ")");
        btnStart->setEnabled(false);
    } else {
        log("启动失败: " + server->errorString(), "red");
    }
}

// 新客户端连入: 初始化缓冲区与序列号，连接信号槽
void AsMainWindow::onNewConnection() {
    QTcpSocket* client = server->nextPendingConnection();
    clientBuffers[client] = QByteArray();
    clientSeq[client] = 0;
    log(QString("新客户端连接: %1:%2").arg(client->peerAddress().toString()).arg(client->peerPort()), "blue");
    connect(client, &QTcpSocket::disconnected, this, &AsMainWindow::onClientDisconnected);
    connect(client, &QTcpSocket::readyRead, this, &AsMainWindow::onReadyRead);
}

// 客户端断开: 清理资源
void AsMainWindow::onClientDisconnected() {
    QTcpSocket* client = qobject_cast<QTcpSocket*>(sender());
    if (client) {
        log(QString("客户端断开: %1:%2").arg(client->peerAddress().toString()).arg(client->peerPort()), "orange");
        clientBuffers.remove(client);
        clientSeq.remove(client);
        client->deleteLater();
    }
}

// 消息派发: 根据 MsgType 路由到对应的处理函数
void AsMainWindow::onReadyRead() {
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
    case MsgType::AS_REQ:
        handleAsRequest(client, hdr, payload);
        break;
    case MsgType::REGISTER_REQ:
        handleRegisterRequest(client, hdr, payload);
        break;
    default:
        log(QString("未知消息类型: 0x%1").arg(hdr.msgType, 4, 16, QChar('0')), "red");
    }
}

// ==================== 注册请求处理 ====================
// 客户端注册: 接收用户名 + SHA256密码哈希 + DES密钥Hex
// AS 不接触明文密码，仅存储哈希用于后续验证
void AsMainWindow::handleRegisterRequest(QTcpSocket* client, const PacketHeader& hdr, const QByteArray& payload) {
    Q_UNUSED(hdr)
    RegisterRequest req = RegisterRequest::fromBytes(payload);
    log(QString("【收到REGISTER_REQ】用户名=%1").arg(req.clientId), "purple");

    RegisterResponse resp;

    // 参数校验
    if (req.clientId.trimmed().isEmpty() || req.passwordHash.trimmed().isEmpty()) {
        resp.success = false;
        resp.message = "用户名或密码不能为空";
    } else if (req.clientId.length() < 3 || req.clientId.length() > 32) {
        resp.success = false;
        resp.message = "用户名长度须在3~32个字符之间";
    } else if (req.passwordHash.length() != 64 || req.desKeyHex.length() != 16) {
        resp.success = false;
        resp.message = "密码哈希或DES密钥格式错误";
    } else if (userDB.contains(req.clientId)) {
        resp.success = false;
        resp.message = "用户名 [" + req.clientId + "] 已存在";
    } else {
        // 客户端已计算好哈希和DES密钥，AS直接存储，不接触明文密码
        QByteArray desKey = QByteArray::fromHex(req.desKeyHex.toUtf8());

        bool dbSaved = false;
        if (db.isOpen()) {
            dbSaved = saveUserToDB(req.clientId, req.passwordHash, req.desKeyHex);
            if (!dbSaved)
                log("数据库写入失败: " + db.lastError().text(), "orange");
        }

        // 无论数据库是否成功，都写入内存缓存
        UserRecord rec;
        rec.passwordHash = req.passwordHash;
        rec.desKey = desKey;
        userDB[req.clientId] = rec;

        resp.success = true;
        if (db.isOpen() && dbSaved)
            resp.message = "注册成功！用户已持久化到数据库。";
        else if (db.isOpen())
            resp.message = "注册成功（内存），但数据库写入失败，重启后失效。";
        else
            resp.message = "注册成功（内存模式，数据库未连接，重启AS后失效）。";

        log("注册成功: " + req.clientId +
            (db.isOpen() && dbSaved ? " [已写入MySQL]" : " [仅内存]"), "green");
    }

    if (!resp.success)
        log("注册失败: " + resp.message, "red");

    QByteArray respPacket = NetworkMessage::buildMessage(MsgType::REGISTER_REP,
        resp.toBytes(), RsaKey(), clientSeq[client]++);
    NetworkMessage::sendPacket(client, respPacket);
}

// ==================== AS_REQ 核心处理 ====================
// Kerberos 阶段(a): 验证用户身份，颁发 TGT (票据许可票据)
// 流程: 查用户 → 验证时间戳 → 生成 Kc,tgs → 构建 Tickettgs → 用 Ktgs 加密 → 用 Kc 加密回复
void AsMainWindow::handleAsRequest(QTcpSocket* client, const PacketHeader& hdr, const QByteArray& payload) {
    Q_UNUSED(hdr)
    AsRequest req = AsRequest::fromBytes(payload);

    log("━━━━━━━━━━ 收到 AS_REQ ━━━━━━━━━━", "black");
    log(QString("  来源地址 : %1:%2").arg(client->peerAddress().toString()).arg(client->peerPort()), "gray");
    log(QString("  [明文] IDc  (客户端ID)  : %1").arg(req.clientId), "purple");
    log(QString("  [明文] IDtgs (目标TGS) : %1").arg(req.tgsId), "purple");
    log(QString("  [明文] TS1  (时间戳)   : %1 (ms=%2)")
            .arg(QDateTime::fromMSecsSinceEpoch(req.ts1).toString("yyyy-MM-dd hh:mm:ss.zzz"))
            .arg(req.ts1), "purple");
    log(QString("  [包头] 签名摘要(24B)   : %1")
            .arg(QString(QByteArray((char*)hdr.signature, 24).toHex())), "gray");

    // 1. 查找用户
    if (!userDB.contains(req.clientId)) {
        log(QString("  ❌ 用户 [%1] 不存在，拒绝请求").arg(req.clientId), "red");
        QByteArray err = NetworkMessage::buildMessage(MsgType::ERROR_MSG,
            QString("User not found").toUtf8(), RsaKey(), clientSeq[client]++);
        NetworkMessage::sendPacket(client, err);
        return;
    }

    UserRecord& user = userDB[req.clientId];
    log(QString("  ✓  用户存在，取出用户密钥 Kc (8字节DES密钥): %1")
            .arg(QString(user.desKey.toHex())), "blue");

    // 2. 验证时间戳 (防重放)
    qint64 now = QDateTime::currentDateTimeUtc().toMSecsSinceEpoch();
    qint64 drift = qAbs(now - req.ts1);
    if (drift > 5 * 60 * 1000) {
        log(QString("  ❌ 时间偏差 %1 ms 超过5分钟，疑似重放攻击，拒绝").arg(drift), "red");
        return;
    }
    log(QString("  ✓  时间戳校验通过，偏差 %1 ms").arg(drift), "blue");

    // 3. 生成会话密钥 Kc,tgs (客户端↔TGS 共享)
    QByteArray kc_tgs = DesCrypto::generateSessionKey();
    log(QString("  ✓  生成会话密钥 Kc,tgs (随机8字节): %1").arg(QString(kc_tgs.toHex())), "blue");

    // 4. 构建 Tickettgs 明文
    QString clientIp = NetUtil::normalizeIp(client->peerAddress().toString());
    if (clientIp == "127.0.0.1") {
        clientIp = editSelfIp->text().trimmed();
    }
    Ticket tgsTicket;
    tgsTicket.sessionKey = kc_tgs;
    tgsTicket.clientId   = req.clientId;
    tgsTicket.clientAddr = clientIp;
    tgsTicket.serverId   = req.tgsId;
    tgsTicket.ts         = now;
    tgsTicket.lifetime   = 10 * 60 * 1000;

    QByteArray tgsTicketPlain = tgsTicket.toBytes();
    log("  ── [明文] Tickettgs 内容 ──", "black");
    log(QString("     Kc,tgs  = %1").arg(QString(kc_tgs.toHex())), "gray");
    log(QString("     IDc     = %1").arg(tgsTicket.clientId), "gray");
    log(QString("     ADc     = %1").arg(tgsTicket.clientAddr), "gray");
    log(QString("     IDtgs   = %1").arg(tgsTicket.serverId), "gray");
    log(QString("     TS2     = %1").arg(QDateTime::fromMSecsSinceEpoch(now).toString("hh:mm:ss.zzz")), "gray");
    log(QString("     有效期  = %1 ms (10分钟)").arg(tgsTicket.lifetime), "gray");
    log(QString("     明文hex = %1").arg(QString(tgsTicketPlain.toHex())), "gray");

    // 5. 用 Ktgs 加密 Tickettgs (只有 TGS 能用 Ktgs 解密)
    QByteArray tgsTicketEnc = DesCrypto::encrypt(tgsTicketPlain, ktgs);
    log("  ── [加密] E(Ktgs, Tickettgs) ──", "black");
    log(QString("     加密密钥 Ktgs  = %1  (AS与TGS共享)").arg(QString(ktgs.toHex())), "blue");
    log(QString("     Tickettgs密文  = %1").arg(QString(tgsTicketEnc.toHex())), "orange");

    // 6. 构建 AS_REP 内层 [Kc,tgs || IDtgs || TS2 || Lifetime || ADc || Tickettgs(密文)]
    QByteArray inner;
    QDataStream s(&inner, QIODevice::WriteOnly);
    s.setVersion(QDataStream::Qt_5_0);
    s << kc_tgs << req.tgsId << tgsTicket.ts << tgsTicket.lifetime << clientIp << tgsTicketEnc;
    log("  ── [明文] AS_REP 内层结构 ──", "black");
    log(QString("     = Kc,tgs || IDtgs || TS2 || Lifetime || ADc || Tickettgs密文"), "gray");
    log(QString("     内层明文hex = %1").arg(QString(inner.toHex())), "gray");

    // 7. 用 Kc (用户密钥) 加密内层 (只有客户端知道 Kc，能解密)
    QByteArray innerEnc = DesCrypto::encrypt(inner, user.desKey);
    log("  ── [加密] E(Kc, [内层]) ──", "black");
    log(QString("     加密密钥 Kc    = %1  (用户密钥, 仅AS与客户端知晓)").arg(QString(user.desKey.toHex())), "blue");
    log(QString("     AS_REP密文     = %1").arg(QString(innerEnc.toHex())), "orange");

    // 8. 发送 AS_REP 响应
    AsResponse resp;
    resp.encryptedPart = innerEnc;
    QByteArray packet = NetworkMessage::buildMessage(MsgType::AS_REP, resp.toBytes(),
                                                      RsaKey(), clientSeq[client]++);
    NetworkMessage::sendPacket(client, packet);

    log("  ✅ 发送 AS_REP 完成", "green");
    log(QString("     完整结构: E(Kc, [Kc,tgs || IDtgs || TS2 || Lifetime || ADc || Tickettgs])"), "green");
    log(QString("     总包长度: %1 字节").arg(packet.size()), "gray");
    log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", "black");
}
