#include "clientmainwindow.h"
#include "networkmessage.h"
#include <QDateTime>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGroupBox>
#include <QGridLayout>
#include <QMessageBox>
#include <QDataStream>
#include <QTimer>
#include <QLabel>
#include <QPushButton>
#include <QSpinBox>
#include <QLineEdit>
#include <QTextEdit>
#include <QStackedWidget>
#include <QFrame>

// ==================== 构造函数 ====================
// Client — 五子棋客户端
// 职责: 完成 Kerberos 三阶段认证 (AS → TGS → V) 后与 V 进行对局
// 维护四个独立的 socket 连接: AS / TGS / V / 注册
ClientMainWindow::ClientMainWindow(QWidget *parent)
    : QMainWindow(parent)
    , asSocket(new QTcpSocket(this))
    , tgsSocket(new QTcpSocket(this))
    , vSocket(new QTcpSocket(this))
    , regSocket(new QTcpSocket(this))
    , seqNum(0)
    , sessionId(-1)
    , isMyTurn(false)
    , myColor(true)
    , inGame(false)
{
    setupUi();

    // AS socket (阶段a: 认证)
    connect(asSocket, &QTcpSocket::connected, this, &ClientMainWindow::onAsConnected);
    connect(asSocket, &QTcpSocket::readyRead, this, &ClientMainWindow::onAsReadyRead);
    connect(asSocket, &QTcpSocket::disconnected, this, &ClientMainWindow::onAsDisconnected);

    // TGS socket (阶段b: 票据授权)
    connect(tgsSocket, &QTcpSocket::connected, this, &ClientMainWindow::onTgsConnected);
    connect(tgsSocket, &QTcpSocket::readyRead, this, &ClientMainWindow::onTgsReadyRead);
    connect(tgsSocket, &QTcpSocket::disconnected, this, &ClientMainWindow::onTgsDisconnected);

    // V socket (阶段c: 服务请求 + 对局)
    connect(vSocket, &QTcpSocket::connected, this, &ClientMainWindow::onVConnected);
    connect(vSocket, &QTcpSocket::readyRead, this, &ClientMainWindow::onVReadyRead);
    connect(vSocket, &QTcpSocket::disconnected, this, &ClientMainWindow::onVDisconnected);

    // 注册 socket
    connect(regSocket, &QTcpSocket::connected, this, &ClientMainWindow::onRegSocketConnected);
    connect(regSocket, &QTcpSocket::readyRead, this, &ClientMainWindow::onRegSocketReadyRead);
    connect(regSocket, &QTcpSocket::disconnected, this, &ClientMainWindow::onRegSocketDisconnected);

    // 按钮信号
    connect(btnAuth, &QPushButton::clicked, this, &ClientMainWindow::onAuthClicked);
    connect(btnFinalLogin, &QPushButton::clicked, this, &ClientMainWindow::onFinalLoginClicked);
    connect(btnRegister, &QPushButton::clicked, this, &ClientMainWindow::onRegisterClicked);
    connect(btnMatch, &QPushButton::clicked, this, &ClientMainWindow::onMatchClicked);
    connect(btnSendChat, &QPushButton::clicked, this, &ClientMainWindow::onSendChat);
    connect(btnLeaveGame, &QPushButton::clicked, this, &ClientMainWindow::onLeaveGameClicked);
    connect(board, &GomokuBoard::moveMade, this, &ClientMainWindow::onMoveMade);

    log("客户端初始化完成", "green");
    log("请配置服务器地址并登录", "blue");
}

ClientMainWindow::~ClientMainWindow() {}

// ==================== 界面搭建 ====================
// 三页 QStackedWidget: 登录认证页 / 大厅页 / 游戏页
void ClientMainWindow::setupUi() {
    auto* central = new QWidget(this);
    setCentralWidget(central);
    auto* stack = new QStackedWidget(this);
    auto* mainLay = new QVBoxLayout(central);
    mainLay->addWidget(stack);

    // ========== 登录/认证页 ==========
    pageLogin = new QWidget(this);
    auto* vlay = new QVBoxLayout(pageLogin);
    vlay->setSpacing(8);

    // —— 服务器地址配置 ——
    auto* grpConfig = new QGroupBox("服务器地址配置", this);
    auto* grid = new QGridLayout(grpConfig);
    grid->setColumnStretch(1, 1);
    grid->setColumnStretch(4, 1);
    editAsHost  = new QLineEdit("127.0.0.1", this);
    spinAsPort  = new QSpinBox(this); spinAsPort->setRange(1,65535); spinAsPort->setValue(3000);
    editTgsHost = new QLineEdit("127.0.0.1", this);
    spinTgsPort = new QSpinBox(this); spinTgsPort->setRange(1,65535); spinTgsPort->setValue(5000);
    editVHost   = new QLineEdit("127.0.0.1", this);
    spinVPort   = new QSpinBox(this); spinVPort->setRange(1,65535); spinVPort->setValue(5173);
    // 行0: AS | 行1: TGS | 行2: V，两列并排
    { auto* l=new QLabel("AS (认证服务器):",this); l->setObjectName("lblField"); grid->addWidget(l,  0, 0, Qt::AlignRight); }
    grid->addWidget(editAsHost,  0, 1);
    { auto* l=new QLabel("端口:",this); l->setObjectName("lblField"); grid->addWidget(l, 0, 2, Qt::AlignRight); }
    grid->addWidget(spinAsPort,  0, 3);
    { auto* l=new QLabel("TGS (票据授权服务器):",this); l->setObjectName("lblField"); grid->addWidget(l, 0, 4, Qt::AlignRight); }
    grid->addWidget(editTgsHost, 0, 5);
    { auto* l=new QLabel("端口:",this); l->setObjectName("lblField"); grid->addWidget(l, 0, 6, Qt::AlignRight); }
    grid->addWidget(spinTgsPort, 0, 7);
    { auto* l=new QLabel("V (游戏服务器):",this); l->setObjectName("lblField"); grid->addWidget(l,   1, 0, Qt::AlignRight); }
    grid->addWidget(editVHost,   1, 1);
    { auto* l=new QLabel("端口:",this); l->setObjectName("lblField"); grid->addWidget(l, 1, 2, Qt::AlignRight); }
    grid->addWidget(spinVPort,   1, 3);
    vlay->addWidget(grpConfig);

    // —— 账号输入 ——
    auto* grpAccount = new QGroupBox("账号信息", this);
    auto* hlayAccount = new QHBoxLayout(grpAccount);
    editUser = new QLineEdit(this);
    editUser->setPlaceholderText("用户名");
    editUser->setMinimumWidth(160);
    editPass = new QLineEdit(this);
    editPass->setPlaceholderText("密码");
    editPass->setEchoMode(QLineEdit::Password);
    editPass->setMinimumWidth(160);
    { auto* l=new QLabel("用户名:",this); l->setObjectName("lblField"); hlayAccount->addWidget(l); }
    hlayAccount->addWidget(editUser);
    hlayAccount->addSpacing(20);
    { auto* l=new QLabel("密码:",this); l->setObjectName("lblField"); hlayAccount->addWidget(l); }
    hlayAccount->addWidget(editPass);
    hlayAccount->addStretch();
    vlay->addWidget(grpAccount);

    // —— 操作按钮区（注册 / Kerberos认证两步）——
    auto* grpOps = new QGroupBox("操作", this);
    auto* hlayOps = new QHBoxLayout(grpOps);

    // 注册侧
    btnRegister = new QPushButton("注册新用户", this);
    btnRegister->setMinimumHeight(40);
    btnRegister->setStyleSheet(
        "QPushButton { background-color: #27ae60; color: white; font-weight: bold; border-radius: 4px; }"
        "QPushButton:disabled { background-color: #95a5a6; }");
    btnRegister->setMinimumWidth(120);
    // 分隔线
    auto* sep = new QFrame(this);
    sep->setFrameShape(QFrame::VLine);
    sep->setFrameShadow(QFrame::Sunken);

    // 认证两步
    btnAuth = new QPushButton("① Kerberos 认证", this);
    btnAuth->setMinimumHeight(40);
    btnAuth->setStyleSheet(
        "QPushButton { background-color: #2980b9; color: white; font-weight: bold; border-radius: 4px; }"
        "QPushButton:disabled { background-color: #95a5a6; }");
    btnAuth->setMinimumWidth(150);
    btnFinalLogin = new QPushButton("② 进入游戏", this);
    btnFinalLogin->setMinimumHeight(40);
    btnFinalLogin->setEnabled(false);
    btnFinalLogin->setStyleSheet(
        "QPushButton { background-color: #8e44ad; color: white; font-weight: bold; border-radius: 4px; }"
        "QPushButton:disabled { background-color: #95a5a6; }");
    btnFinalLogin->setMinimumWidth(100);
    hlayOps->addWidget(btnRegister);
    hlayOps->addSpacing(8);
    hlayOps->addWidget(sep);
    hlayOps->addSpacing(8);
    hlayOps->addWidget(btnAuth);
    hlayOps->addSpacing(4);
    hlayOps->addWidget(btnFinalLogin);
    hlayOps->addStretch();
    vlay->addWidget(grpOps);

    // —— 认证状态 ——
    lblAuthStatus = new QLabel("状态: 未认证", this);
    lblAuthStatus->setStyleSheet("color: red; font-weight: bold; padding: 2px 4px;");
    vlay->addWidget(lblAuthStatus);

    // —— Kerberos 流程日志 ——
    auto* grpLog = new QGroupBox("Kerberos 认证流程日志", this);
    auto* vlayLog = new QVBoxLayout(grpLog);
    logAuth = new QTextEdit(this);
    logAuth->setReadOnly(true);
    vlayLog->addWidget(logAuth);
    vlay->addWidget(grpLog, 1);

    // ========== 大厅页 (Home) ==========
    pageHome = new QWidget(this);
    auto* vlayHome = new QVBoxLayout(pageHome);

    auto* grpPlayer = new QGroupBox("玩家信息 (认证成功)", this);
    auto* hlayPlayer = new QHBoxLayout(grpPlayer);
    lblPlayerName = new QLabel("玩家: 未知", this);
    lblPlayerName->setStyleSheet("font-size: 16px; font-weight: bold; color: #1e1e2e;");
    lblPlayerStatus = new QLabel("状态: 在线", this);
    lblPlayerStatus->setStyleSheet("color: #27ae60; font-weight: bold;");
    hlayPlayer->addWidget(lblPlayerName);
    hlayPlayer->addStretch();
    hlayPlayer->addWidget(lblPlayerStatus);
    vlayHome->addWidget(grpPlayer);

    auto* hlayHomeMain = new QHBoxLayout();

    // 左侧: 快速对战 + 五子棋规则
    auto* vlayHomeLeft = new QVBoxLayout();

    auto* grpMatch = new QGroupBox("快速对战", this);
    auto* vlayMatch = new QVBoxLayout(grpMatch);
    btnMatch = new QPushButton("点击匹配在线对手", this);
    btnMatch->setMinimumHeight(60);
    btnMatch->setStyleSheet("background-color: #3498db; color: white; font-weight: bold; font-size: 16px;");
    lblLobbyTip = new QLabel("点击按钮开始在线匹配...", this);
    lblLobbyTip->setAlignment(Qt::AlignCenter);
    vlayMatch->addWidget(btnMatch);
    vlayMatch->addWidget(lblLobbyTip);
    vlayHomeLeft->addWidget(grpMatch);

    auto* grpRules = new QGroupBox("五子棋对局规则", this);
    auto* vlayRules = new QVBoxLayout(grpRules);
    QLabel* lblRules = new QLabel(
        "1. 黑白双方轮流落子，黑方先手。\n"
        "2. 率先在横、竖、斜方向连成五子的玩家获胜。\n"
        "3. 全过程由 Kerberos 协议保护：\n"
        "   - 通讯载荷使用会话密钥 Kc,v 进行 DES 加密。\n"
        "   - 每个数据包均包含 RSA 数字签名，防止伪造。", this);
    lblRules->setWordWrap(true);
    lblRules->setAlignment(Qt::AlignTop | Qt::AlignLeft);
    vlayRules->addWidget(lblRules);
    vlayRules->addStretch();
    vlayHomeLeft->addWidget(grpRules, 1);
    hlayHomeMain->addLayout(vlayHomeLeft, 1);

    // 右侧: 大厅公告
    auto* grpNotice = new QGroupBox("大厅公告", this);
    auto* vlayNotice = new QVBoxLayout(grpNotice);
    QTextEdit* textNotice = new QTextEdit(this);
    textNotice->setReadOnly(true);
    textNotice->setStyleSheet(
        "QTextEdit { background-color: #fefefe; color: #2c3e50; "
        "border: 1px solid #d0d5de; border-radius: 6px; font-family: 'Microsoft YaHei', sans-serif; font-size: 13px; }");
    textNotice->setHtml("<b>欢迎来到五子棋对战系统!</b><br><br>"
                        "当前版本: v1.0 (Kerberos 安全认证版)<br>"
                        "系统状态: 运行良好<br><br>"
                        "安全提醒: 请勿泄露您的密码。系统使用 RSA 签名确保每一手棋都是由您本人发出。");
    vlayNotice->addWidget(textNotice);
    hlayHomeMain->addWidget(grpNotice, 1);

    vlayHome->addLayout(hlayHomeMain);

    // ========== 游戏页 ==========
    pageGame = new QWidget(this);
    auto* hlayGame = new QHBoxLayout(pageGame);

    auto* vlayLeft = new QVBoxLayout();
    lblGameInfo = new QLabel("对局中...", this);
    lblGameInfo->setStyleSheet("font-size: 14px; font-weight: bold;");
    vlayLeft->addWidget(lblGameInfo);
    board = new GomokuBoard(this);
    vlayLeft->addWidget(board, 1);

    auto* hlayBtns = new QHBoxLayout();
    btnLeaveGame = new QPushButton("退出对局", this);
    hlayBtns->addWidget(btnLeaveGame);
    hlayBtns->addStretch();
    vlayLeft->addLayout(hlayBtns);
    hlayGame->addLayout(vlayLeft, 2);

    // 右侧: 对局聊天
    auto* vlayRight = new QVBoxLayout();
    auto* grpChat = new QGroupBox("对局聊天 (DES加密传输)", this);
    auto* vlayChat = new QVBoxLayout(grpChat);
    logGame = new QTextEdit(this);
    logGame->setReadOnly(true);
    editChat = new QTextEdit(this);
    editChat->setMaximumHeight(60);
    editChat->setPlaceholderText("输入聊天内容...");
    editChat->setStyleSheet(
        "QTextEdit { background-color: #fefefe; color: #2c3e50; "
        "border: 1px solid #d0d5de; border-radius: 6px; font-size: 13px; }");
    btnSendChat = new QPushButton("发送", this);
    vlayChat->addWidget(logGame);
    vlayChat->addWidget(editChat);
    vlayChat->addWidget(btnSendChat);
    vlayRight->addWidget(grpChat, 1);
    hlayGame->addLayout(vlayRight, 1);

    stack->addWidget(pageLogin);
    stack->addWidget(pageHome);
    stack->addWidget(pageGame);
    stack->setCurrentIndex(0);

    setWindowTitle("五子棋客户端 - Kerberos认证");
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
            color: #cdd6f4;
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
void ClientMainWindow::log(const QString& msg, const QString& color) {
    QString time = QDateTime::currentDateTime().toString("hh:mm:ss.zzz");
    QString c = (color == "black") ? "#555555" : color;
    QString html = QString("<span style=\"color:%1\">[%2] %3</span>").arg(c, time, msg);
    logAuth->append(html);
}

// 切换 QStackedWidget 页面: 0=登录 1=大厅 2=游戏
void ClientMainWindow::switchPage(int idx) {
    auto* stack = qobject_cast<QStackedWidget*>(centralWidget()->layout()->itemAt(0)->widget());
    if (stack) stack->setCurrentIndex(idx);
}

// 对局聊天消息渲染: 己方靠右(蓝色)，对方靠左(绿色)
void ClientMainWindow::appendChatMessage(const QString& sender, const QString& content, bool isMine) {
    QTextCursor cursor = logGame->textCursor();
    cursor.movePosition(QTextCursor::End);

    // 每条消息前插入一个新段落（首条消息不需要额外换行）
    if (!logGame->document()->isEmpty()) {
        cursor.insertBlock();
    }

    QTextBlockFormat blockFmt;
    blockFmt.setAlignment(isMine ? Qt::AlignRight : Qt::AlignLeft);
    cursor.setBlockFormat(blockFmt);

    QTextCharFormat charFmt;
    charFmt.setForeground(isMine ? QColor("#000000") : QColor("#000000"));
    cursor.setCharFormat(charFmt);

    cursor.insertText(sender + ": " + content);
    logGame->setTextCursor(cursor);
    logGame->ensureCursorVisible();
}

// ==================== 阶段(a): AS认证 ====================

// 用户点击 "① Kerberos 认证": 读取配置，派生 Kc，发起 AS 连接
void ClientMainWindow::onAuthClicked() {
    username = editUser->text().trimmed();
    password = editPass->text().trimmed();
    if (username.isEmpty() || password.isEmpty()) {
        QMessageBox::warning(this, "提示", "请输入用户名和密码");
        return;
    }

    asHost = editAsHost->text();
    asPort = spinAsPort->value();
    tgsHost = editTgsHost->text();
    tgsPort = spinTgsPort->value();
    vHost = editVHost->text();
    vPort = spinVPort->value();

    logAuth->clear();
    btnAuth->setEnabled(false);
    btnFinalLogin->setEnabled(false);

    // 计算用户密钥 Kc = MD5(password).left(8)
    kc = DesCrypto::deriveKey(password);

    log("════════════════════════════════════════", "black");
    log("开始 Kerberos V4 认证流程", "green");
    log("════════════════════════════════════════", "black");
    log(QString("  用户名 (IDc)  = %1").arg(username), "purple");
    log(QString("  密码(不传输)  = %1").arg(QString("*").repeated(password.length())), "gray");
    log("  ── [本地密钥派生] ──", "black");
    log(QString("  Kc = MD5(password).left(8)"), "gray");
    log(QString("  Kc = %1  (8字节DES密钥，用于解密AS_REP)").arg(QString(kc.toHex())), "blue");
    log(QString("  注: 密码本身永远不离开客户端，Kc只在本地用于解密"), "gray");
    log("────────────────────────────────────────", "black");
    log("阶段(a): 向AS请求票据许可票据 (AS_REQ)", "blue");
    log(QString("  → 连接AS: %1:%2").arg(asHost).arg(asPort), "gray");

    asSocket->connectToHost(asHost, asPort);
}

// 用户点击 "② 进入游戏": 生成 RSA 密钥对，进入大厅页
void ClientMainWindow::onFinalLoginClicked() {
    // 从用户名确定性生成RSA密钥对（同一用户名永远得到相同密钥）
    auto pair = RsaCrypto::generateDeterministicKeyPair(username);
    myPrivateKey = pair.first;
    myPublicKey = pair.second;
    log("RSA密钥对已生成 (确定性，基于用户名)", "blue");

    lblPlayerName->setText("玩家: " + username);
    switchPage(1);
    log("进入游戏大厅", "green");
}

// 已连接 AS: 发送 AS_REQ (IDc || IDtgs || TS1)
void ClientMainWindow::onAsConnected() {
    log("  ✓ 已连接到AS", "green");

    // 构建 AS_REQ: IDC || IDtgs || TS1
    AsRequest req;
    req.clientId = username;
    req.tgsId    = "TGS1";
    req.ts1      = QDateTime::currentDateTimeUtc().toMSecsSinceEpoch();

    QByteArray payload = req.toBytes();
    QByteArray packet = NetworkMessage::buildMessage(MsgType::AS_REQ, payload,
        RsaKey(), seqNum++);
    NetworkMessage::sendPacket(asSocket, packet);

    log("  ── [发送 AS_REQ] 明文结构 ──", "black");
    log(QString("     IDc   (用户名)    = %1").arg(req.clientId), "purple");
    log(QString("     IDtgs (目标TGS)  = %1").arg(req.tgsId), "purple");
    log(QString("     TS1   (时间戳)   = %1 (ms=%2)")
            .arg(QDateTime::fromMSecsSinceEpoch(req.ts1).toString("hh:mm:ss.zzz")).arg(req.ts1), "purple");
    log(QString("     载荷hex          = %1").arg(QString(payload.toHex())), "gray");
    log(QString("     注: AS_REQ明文发送(无加密)，AS凭IDc查找用户密钥Kc"), "gray");
    log(QString("     总包长度: %1 字节").arg(packet.size()), "gray");
}

// 收到 AS_REP: 用 Kc 解密，提取 Kc,tgs 和 Tickettgs
void ClientMainWindow::onAsReadyRead() {
    bool ok;
    QByteArray packet = NetworkMessage::readPacket(asSocket, &ok);
    if (!ok) return;

    PacketHeader hdr;
    QByteArray payload;
    if (!NetworkMessage::parseMessage(packet, RsaKey(), hdr, payload)) {
        log("  ❌ AS_REP解析或签名验证失败", "red");
        return;
    }

    if (hdr.msgType == MsgType::AS_REP) {
        log("  ← 收到 AS_REP", "green");
        AsResponse resp = AsResponse::fromBytes(payload);

        log("  ── [收到 AS_REP] 密文内容 ──", "black");
        log(QString("     密文hex (len=%1) = %2")
                .arg(resp.encryptedPart.size()).arg(QString(resp.encryptedPart.toHex())), "orange");
        log(QString("     注: 该密文用 Kc (用户密钥) 加密，只有知道密码的客户端才能解密"), "gray");

        // 用用户DES密钥 Kc 解密
        log("  ── [解密] D(Kc, AS_REP) ──", "black");
        log(QString("     解密密钥 Kc = %1  (由密码派生: MD5(password).left(8))").arg(QString(kc.toHex())), "blue");
        QByteArray inner = DesCrypto::decrypt(resp.encryptedPart, kc);
        if (inner.isEmpty()) {
            log("  ❌ AS_REP解密失败，密码错误？Kc不匹配", "red");
            btnAuth->setEnabled(true);
            return;
        }

        QDataStream s(inner);
        s.setVersion(QDataStream::Qt_5_0);
        QString idtgs;
        qint64 ts2, lifetime;
        s >> kc_tgs >> idtgs >> ts2 >> lifetime >> asSeenIp >> tickettgs;

        log(QString("     明文hex = %1").arg(QString(inner.toHex())), "gray");
        log("  ── [明文] AS_REP 解密结果 ──", "black");
        log(QString("     Kc,tgs  (会话密钥) = %1").arg(QString(kc_tgs.toHex())), "green");
        log(QString("     IDtgs              = %1").arg(idtgs), "gray");
        log(QString("     TS2  (签发时间)    = %1").arg(QDateTime::fromMSecsSinceEpoch(ts2).toString("hh:mm:ss.zzz")), "gray");
        log(QString("     有效期             = %1 ms (10分钟)").arg(lifetime), "gray");
        log(QString("     ADc (AS见到的IP)   = %1").arg(asSeenIp), "gray");
        log(QString("     Tickettgs密文(len=%1) = %2").arg(tickettgs.size()).arg(QString(tickettgs.toHex())), "orange");
        log(QString("     注: Tickettgs由AS用Ktgs加密，客户端不可解密，只能转交给TGS"), "gray");
        log("  ✓  AS_REP解密成功，获得 Kc,tgs 和 Tickettgs", "green");

        asSocket->disconnectFromHost();

        log("════════════════════════════════════════", "black");
        log("阶段(b): 向TGS请求服务许可票据 (TGS_REQ)", "blue");
        log(QString("  → 连接TGS: %1:%2").arg(tgsHost).arg(tgsPort), "gray");
        tgsSocket->connectToHost(tgsHost, tgsPort);
    }
    else if (hdr.msgType == MsgType::ERROR_MSG) {
        log("  ❌ AS返回错误: " + QString(payload), "red");
        btnAuth->setEnabled(true);
    }
}

void ClientMainWindow::onAsDisconnected() {
    log("  与AS断开连接", "orange");
}

// ==================== 阶段(b): TGS票据授权 ====================

// 已连接 TGS: 构建 Authenticator，发送 TGS_REQ
void ClientMainWindow::onTgsConnected() {
    log("  ✓ 已连接到TGS", "green");

    // 构建 Authenticator 明文 = [IDc || ADc || TS3]
    Authenticator auth;
    auth.clientId   = username;
    auth.clientAddr = asSeenIp;
    auth.ts         = QDateTime::currentDateTimeUtc().toMSecsSinceEpoch();
    QByteArray authPlain = auth.toBytes();

    log("  ── [明文] Authenticator 内容 ──", "black");
    log(QString("     IDc  = %1").arg(auth.clientId), "gray");
    log(QString("     ADc  = %1").arg(auth.clientAddr), "gray");
    log(QString("     TS3  = %1 (ms=%2)")
            .arg(QDateTime::fromMSecsSinceEpoch(auth.ts).toString("hh:mm:ss.zzz")).arg(auth.ts), "gray");
    log(QString("     明文hex = %1").arg(QString(authPlain.toHex())), "gray");

    // 用 Kc,tgs 加密 Authenticator
    QByteArray authEnc = DesCrypto::encrypt(authPlain, kc_tgs);
    log("  ── [加密] E(Kc,tgs, Authenticator) ──", "black");
    log(QString("     加密密钥 Kc,tgs = %1").arg(QString(kc_tgs.toHex())), "blue");
    log(QString("     Authenticator密文 = %1").arg(QString(authEnc.toHex())), "orange");

    TgsRequest req;
    req.serverId      = "GomokuV1";
    req.tickettgs     = tickettgs;
    req.authenticator = authEnc;

    QByteArray payload = req.toBytes();
    QByteArray packet = NetworkMessage::buildMessage(MsgType::TGS_REQ, payload,
        RsaKey(), seqNum++);
    NetworkMessage::sendPacket(tgsSocket, packet);

    log("  ── [发送 TGS_REQ] 结构 ──", "black");
    log(QString("     IDv         (明文) = %1").arg(req.serverId), "purple");
    log(QString("     Tickettgs   (密文, len=%1) = %2")
            .arg(tickettgs.size()).arg(QString(tickettgs.toHex())), "orange");
    log(QString("     Authenticator (密文, len=%1) = %2")
            .arg(authEnc.size()).arg(QString(authEnc.toHex())), "orange");
    log(QString("     注: Tickettgs由AS签发，客户端不可解密；Authenticator由Kc,tgs加密"), "gray");
    log(QString("     总包长度: %1 字节").arg(packet.size()), "gray");
}

// 收到 TGS_REP: 用 Kc,tgs 解密，提取 Kc,v 和 Ticketv
void ClientMainWindow::onTgsReadyRead() {
    bool ok;
    QByteArray packet = NetworkMessage::readPacket(tgsSocket, &ok);
    if (!ok) return;

    PacketHeader hdr;
    QByteArray payload;
    if (!NetworkMessage::parseMessage(packet, RsaKey(), hdr, payload)) {
        log("  ❌ TGS_REP解析或签名验证失败", "red");
        return;
    }

    if (hdr.msgType == MsgType::TGS_REP) {
        log("  ← 收到 TGS_REP", "green");
        TgsResponse resp = TgsResponse::fromBytes(payload);

        log("  ── [收到 TGS_REP] 密文内容 ──", "black");
        log(QString("     密文hex (len=%1) = %2")
                .arg(resp.encryptedPart.size()).arg(QString(resp.encryptedPart.toHex())), "orange");
        log(QString("     注: 该密文用 Kc,tgs 加密，只有持有 Kc,tgs 的客户端才能解密"), "gray");

        log("  ── [解密] D(Kc,tgs, TGS_REP) ──", "black");
        log(QString("     解密密钥 Kc,tgs = %1  (从AS_REP中获得)").arg(QString(kc_tgs.toHex())), "blue");
        QByteArray inner = DesCrypto::decrypt(resp.encryptedPart, kc_tgs);
        if (inner.isEmpty()) {
            log("  ❌ TGS_REP解密失败，Kc,tgs不匹配", "red");
            return;
        }

        QDataStream s(inner);
        s.setVersion(QDataStream::Qt_5_0);
        QString idv;
        qint64 ts4;
        s >> kc_v >> idv >> ts4 >> ticketv;

        log(QString("     明文hex = %1").arg(QString(inner.toHex())), "gray");
        log("  ── [明文] TGS_REP 解密结果 ──", "black");
        log(QString("     Kc,v    (会话密钥) = %1").arg(QString(kc_v.toHex())), "green");
        log(QString("     IDv                = %1").arg(idv), "gray");
        log(QString("     TS4  (签发时间)    = %1").arg(QDateTime::fromMSecsSinceEpoch(ts4).toString("hh:mm:ss.zzz")), "gray");
        log(QString("     Ticketv密文(len=%1) = %2").arg(ticketv.size()).arg(QString(ticketv.toHex())), "orange");
        log(QString("     注: Ticketv由TGS用Kv加密，客户端不可解密，只能转交给V"), "gray");
        log("  ✓  TGS_REP解密成功，获得 Kc,v 和 Ticketv", "green");

        tgsSocket->disconnectFromHost();

        log("════════════════════════════════════════", "black");
        log("阶段(c): 向V请求服务 (AP_REQ + 相互认证)", "blue");
        log(QString("  → 连接V: %1:%2").arg(vHost).arg(vPort), "gray");
        vSocket->connectToHost(vHost, vPort);
    }
}

void ClientMainWindow::onTgsDisconnected() {
    log("  与TGS断开连接", "orange");
}

// ==================== 阶段(c): AP相互认证 ====================

// 已连接 V: 构建 Authenticator，发送 AP_REQ
void ClientMainWindow::onVConnected() {
    log("  ✓ 已连接到V (五子棋服务器)", "green");

    // 构建 Authenticator 明文 = [IDc || ADc || TS5]
    Authenticator auth;
    auth.clientId   = username;
    auth.clientAddr = asSeenIp;
    auth.ts         = QDateTime::currentDateTimeUtc().toMSecsSinceEpoch();
    authTs5         = auth.ts;
    QByteArray authPlain = auth.toBytes();

    log("  ── [明文] Authenticator (用于AP_REQ) ──", "black");
    log(QString("     IDc  = %1").arg(auth.clientId), "gray");
    log(QString("     ADc  = %1").arg(auth.clientAddr), "gray");
    log(QString("     TS5  = %1 (ms=%2)")
            .arg(QDateTime::fromMSecsSinceEpoch(auth.ts).toString("hh:mm:ss.zzz")).arg(auth.ts), "gray");
    log(QString("     明文hex = %1").arg(QString(authPlain.toHex())), "gray");

    // 用 Kc,v 加密 Authenticator
    QByteArray authEnc = DesCrypto::encrypt(authPlain, kc_v);
    log("  ── [加密] E(Kc,v, Authenticator) ──", "black");
    log(QString("     加密密钥 Kc,v = %1").arg(QString(kc_v.toHex())), "blue");
    log(QString("     Authenticator密文 = %1").arg(QString(authEnc.toHex())), "orange");

    ApRequest req;
    req.ticketv       = ticketv;
    req.authenticator = authEnc;

    QByteArray payload = req.toBytes();
    QByteArray packet = NetworkMessage::buildMessage(MsgType::AP_REQ, payload,
        RsaKey(), seqNum++);
    NetworkMessage::sendPacket(vSocket, packet);

    log("  ── [发送 AP_REQ] 结构 ──", "black");
    log(QString("     Ticketv       (密文, len=%1) = %2")
            .arg(ticketv.size()).arg(QString(ticketv.toHex())), "orange");
    log(QString("     Authenticator (密文, len=%1) = %2")
            .arg(authEnc.size()).arg(QString(authEnc.toHex())), "orange");
    log(QString("     注: Ticketv由TGS签发，V用Kv解密；Authenticator由Kc,v加密，V用Ticketv中的Kc,v解密"), "gray");
    log(QString("     总包长度: %1 字节").arg(packet.size()), "gray");
}

// 收到 V 的响应: 处理 AP_REP(相互认证) / GAME_MOVE / GAME_CHAT / GAME_STATE / GAME_MATCH
void ClientMainWindow::onVReadyRead() {
    // 循环处理缓冲区中所有完整报文，防止 GAME_MOVE + GAME_STATE 同时到达时后者被遗漏
    while (vSocket->bytesAvailable() > 0) {
        bool ok;
        QByteArray packet = NetworkMessage::readPacket(vSocket, &ok);
        if (!ok) break;

        PacketHeader hdr = PacketHeader::fromBytes(packet.left(sizeof(PacketHeader)));
        QByteArray payload;

        // 根据消息类型决定是否解密
        bool useKey = (hdr.msgType == MsgType::GAME_MOVE ||
                       hdr.msgType == MsgType::GAME_CHAT ||
                       hdr.msgType == MsgType::GAME_MATCH ||
                       hdr.msgType == MsgType::GAME_STATE);

        if (!NetworkMessage::parseMessage(packet, vPubKey, hdr, payload, useKey ? kc_v : QByteArray())) {
            log("  ❌ V_REP解析或解密失败", "red");
            break;
        }

        if (hdr.msgType == MsgType::AP_REP) {
        // 相互认证: 验证 V 返回的 TS5+1
        log("  ← 收到 AP_REP", "green");
        ApResponse resp = ApResponse::fromBytes(payload);

        log("  ── [收到 AP_REP] 密文内容 ──", "black");
        log(QString("     密文hex (len=%1) = %2")
                .arg(resp.encryptedTs.size()).arg(QString(resp.encryptedTs.toHex())), "orange");
        log(QString("     注: 该密文为 E(Kc,v, [TS5+1])，用于相互认证"), "gray");

        // 用 Kc,v 解密 AP_REP
        log("  ── [解密] D(Kc,v, AP_REP) ──", "black");
        log(QString("     解密密钥 Kc,v = %1").arg(QString(kc_v.toHex())), "blue");
        QByteArray tsData = DesCrypto::decrypt(resp.encryptedTs, kc_v);
        if (tsData.isEmpty()) {
            log("  ❌ AP_REP解密失败，Kc,v不匹配", "red");
            break;
        }
        QDataStream s(tsData);
        s.setVersion(QDataStream::Qt_5_0);
        qint64 ts5plus1;
        s >> ts5plus1;

        log(QString("     明文hex = %1").arg(QString(tsData.toHex())), "gray");
        log(QString("     解密得到值: TS5+1 = %1 (ms)").arg(ts5plus1), "gray");

        // 验证 TS5+1
        log("  ── [相互认证验证] ──", "black");
        log(QString("     我发出的 TS5      = %1 (ms)").arg(authTs5), "gray");
        log(QString("     期望收到 TS5+1    = %1 (ms)").arg(authTs5 + 1), "gray");
        log(QString("     V服务器返回       = %1 (ms)").arg(ts5plus1), "gray");
        if (ts5plus1 != authTs5 + 1) {
            log(QString("  ❌ 相互认证失败！TS5+1不匹配，可能遭受中间人攻击"), "red");
            break;
        }

        log("  ✓  相互认证完成！V服务器身份真实性已验证", "green");
        log(QString("     验证逻辑: V能正确加密 TS5+1，证明V持有 Kc,v，从而证明V是合法服务器"), "gray");
        log("════════════════════════════════════════", "black");
        log("🎉 Kerberos 三阶段认证全部完成！", "green");
        log(QString("     阶段(a) AS_REQ/REP  : 获得 Kc,tgs + Tickettgs"), "green");
        log(QString("     阶段(b) TGS_REQ/REP : 获得 Kc,v  + Ticketv"), "green");
        log(QString("     阶段(c) AP_REQ/REP  : 相互认证，建立会话 Kc,v = %1").arg(QString(kc_v.toHex())), "green");
        log("👉 请点击 [② 进入游戏] 按钮", "blue");

        lblAuthStatus->setText("状态: 已认证 ✓");
        lblAuthStatus->setStyleSheet("color: green; font-weight: bold;");

        btnAuth->setEnabled(true);
        btnFinalLogin->setEnabled(true);
    }
    else if (hdr.msgType == MsgType::GAME_MOVE) {
        // 收到对手落子广播: 更新棋盘，切换回合
        GameMove move = GameMove::fromBytes(payload);

        if (move.isBlack == myColor) {
            continue; // 忽略自己落子的广播，因为在本地已经更新了
        }

        // 验证对局不可否认性 (验签)
        QByteArray toVerify;
        QDataStream vs(&toVerify, QIODevice::WriteOnly);
        vs.setVersion(QDataStream::Qt_5_0);
        vs << move.sessionId << move.x << move.y << move.isBlack << move.timestamp;
        if (!RsaCrypto::verify(toVerify, move.signature, opponentPubKey)) {
            log("⚠️ 收到伪造的棋步（验签失败）!", "red");
            break;
        }

        board->setStone(move.x, move.y, move.isBlack);
        isMyTurn = (move.isBlack != myColor);
        lblGameInfo->setText(QString("对局 #%1 | 你是%2 | %3")
            .arg(sessionId).arg(myColor?"黑方":"白方")
            .arg(isMyTurn?"轮到你了":"等待对手..."));
        board->setCanMove(isMyTurn);
    }
    else if (hdr.msgType == MsgType::GAME_CHAT) {
        // 收到聊天广播
        GameChat chat = GameChat::fromBytes(payload);

        if (chat.sender == username) {
            continue; // 忽略自己发送的消息的广播
        }

        // 验证对局不可否认性 (验签)
        QByteArray toVerify;
        QDataStream vs(&toVerify, QIODevice::WriteOnly);
        vs.setVersion(QDataStream::Qt_5_0);
        vs << chat.sessionId << chat.sender << chat.content << chat.timestamp;
        if (!RsaCrypto::verify(toVerify, chat.signature, opponentPubKey)) {
            logGame->append("<p align='center' style='color:red;'><b>⚠️ 收到伪造的消息!</b></p>");
            break;
        }

        appendChatMessage(chat.sender, chat.content, false);
    }
    else if (hdr.msgType == MsgType::GAME_STATE) {
        // 游戏结束
        QString winnerInfo = QString::fromUtf8(payload);
        QMessageBox::information(this, "游戏结束", winnerInfo + "获胜！");
        isMyTurn = false;
        board->setCanMove(false);
        btnSendChat->setEnabled(false);
        lblGameInfo->setText("对局结束: " + winnerInfo + "获胜");
    }
    else if (hdr.msgType == MsgType::GAME_MATCH) {
        // 匹配成功: 进入游戏页
        GameMatchResult res = GameMatchResult::fromBytes(payload);
        this->sessionId = res.sessionId;
        this->myColor = res.isBlack;
        this->isMyTurn = res.isBlack; // 黑方先手
        this->opponentPubKey = RsaCrypto::keyFromBytes(res.opponentPublicKey);

        switchPage(2);
        board->resetBoard();
        board->setMyColor(res.isBlack);
        board->setCanMove(isMyTurn);

        lblGameInfo->setText(QString("对局 #%1 | 你是%2 | %3")
            .arg(sessionId).arg(myColor?"黑方":"白方")
            .arg(isMyTurn?"轮到你了":"等待对手..."));

        btnMatch->setEnabled(true);
        btnSendChat->setEnabled(true);
        lblLobbyTip->setText("匹配成功! 正在对局...");

        logGame->clear();
    }
    }
}

void ClientMainWindow::onVDisconnected() {
    log("  与V断开连接", "orange");
    lblAuthStatus->setText("状态: 连接断开");
    lblAuthStatus->setStyleSheet("color: red; font-weight: bold;");
}

// ==================== 游戏逻辑 ====================

// 点击匹配: 发送 GAME_MATCH (附带 RSA 公钥)
void ClientMainWindow::onMatchClicked() {
    if (!vSocket->isOpen()) {
        QMessageBox::warning(this, "错误", "未连接到服务器");
        return;
    }
    // 发送公钥PEM作为匹配请求载荷，由V转发给对手
    sendToServer(MsgType::GAME_MATCH, RsaCrypto::keyToBytes(myPublicKey));
    lblLobbyTip->setText("正在寻找对手，请稍候...");
    btnMatch->setEnabled(false);
}

// 发送聊天消息: 应用层 RSA 签名实现端到端不可否认性
void ClientMainWindow::onSendChat() {
    QString text = editChat->toPlainText().trimmed();
    if (text.isEmpty() || sessionId < 0) return;

    GameChat chat;
    chat.sessionId = sessionId;
    chat.sender = username;
    chat.content = text;
    chat.timestamp = QDateTime::currentDateTimeUtc().toMSecsSinceEpoch();

    // 对内容进行签名 (应用层签名，实现端到端不可否认性)
    QByteArray toSign;
    QDataStream ss(&toSign, QIODevice::WriteOnly);
    ss.setVersion(QDataStream::Qt_5_0);
    ss << chat.sessionId << chat.sender << chat.content << chat.timestamp;
    chat.signature = RsaCrypto::sign(toSign, myPrivateKey);

    // 发送消息
    QByteArray payload = chat.toBytes();
    QByteArray packet = NetworkMessage::buildMessage(MsgType::GAME_CHAT, payload,
                                                     RsaKey(), seqNum++, kc_v);
    NetworkMessage::sendPacket(vSocket, packet);

    editChat->clear();
    appendChatMessage("我", text, true);
}

// 本地落子: 应用层 RSA 签名 → 发送给 V
void ClientMainWindow::onMoveMade(int x, int y) {
    if (!isMyTurn || sessionId < 0) return;
    GameMove move;
    move.sessionId = sessionId;
    move.x = x;
    move.y = y;
    move.isBlack = myColor;
    move.timestamp = QDateTime::currentDateTimeUtc().toMSecsSinceEpoch();

    // 对内容进行签名 (应用层签名，实现端到端不可否认性)
    QByteArray toSign;
    QDataStream ss(&toSign, QIODevice::WriteOnly);
    ss.setVersion(QDataStream::Qt_5_0);
    ss << move.sessionId << move.x << move.y << move.isBlack << move.timestamp;
    move.signature = RsaCrypto::sign(toSign, myPrivateKey);

    // 发送棋步
    QByteArray payload = move.toBytes();
    QByteArray packet = NetworkMessage::buildMessage(MsgType::GAME_MOVE, payload,
                                          RsaKey(), seqNum++, kc_v);
    NetworkMessage::sendPacket(vSocket, packet);

    board->setStone(x, y, myColor);
    isMyTurn = false;
    board->setCanMove(false);
    lblGameInfo->setText(QString("对局 #%1 | 你是%2 | 等待对手...").arg(sessionId).arg(myColor?"黑方":"白方"));
}

// 退出对局: 通知 V，返回大厅
void ClientMainWindow::onLeaveGameClicked() {
    if (sessionId >= 0) {
        QByteArray payload;
        QDataStream stream(&payload, QIODevice::WriteOnly);
        stream.setVersion(QDataStream::Qt_5_0);
        stream << sessionId;
        QByteArray packet = NetworkMessage::buildMessage(MsgType::GAME_LEAVE, payload,
                                                         RsaKey(), seqNum++, kc_v);
        NetworkMessage::sendPacket(vSocket, packet);
    }
    sessionId = -1;
    inGame = false;
    switchPage(1);
    lblLobbyTip->setText("已退出对局。点击按钮重新匹配...");
}

// 通用发送函数 (向 V 发送加密消息)
void ClientMainWindow::sendToServer(quint16 msgType, const QByteArray& payload) {
    if (!vSocket->isOpen()) return;
    QByteArray packet = NetworkMessage::buildMessage(msgType, payload,
        RsaKey(), seqNum++, kc_v);
    NetworkMessage::sendPacket(vSocket, packet);
}

// ==================== 注册功能 ====================

// 点击注册: 连接 AS 发起注册
void ClientMainWindow::onRegisterClicked() {
    QString uname = editUser->text().trimmed();
    QString pass  = editPass->text().trimmed();
    if (uname.isEmpty() || pass.isEmpty()) {
        QMessageBox::warning(this, "提示", "请先填写用户名和密码再注册");
        return;
    }
    QString host = editAsHost->text();
    int port = spinAsPort->value();
    if (regSocket->state() != QAbstractSocket::UnconnectedState) {
        regSocket->abort();
    }
    log(QString("注册: 连接到AS %1:%2").arg(host).arg(port), "blue");
    btnRegister->setEnabled(false);
    regSocket->connectToHost(host, port);
}

// 已连接 AS: 发送 REGISTER_REQ (含 SHA256 密码哈希 + DES 密钥)
void ClientMainWindow::onRegSocketConnected() {
    log("注册: 已连接到AS，发送注册请求...", "blue");
    QString pass = editPass->text().trimmed();
    // 客户端本地计算哈希和DES密钥，不传输明文密码
    RegisterRequest req;
    req.clientId = editUser->text().trimmed();
    req.passwordHash = HashUtil::sha256Hex(pass);
    req.desKeyHex = QString(DesCrypto::deriveKey(pass).toHex());
    QByteArray payload = req.toBytes();
    QByteArray packet = NetworkMessage::buildMessage(
        MsgType::REGISTER_REQ, payload, RsaKey(), 0);
    NetworkMessage::sendPacket(regSocket, packet);
}

// 收到注册结果
void ClientMainWindow::onRegSocketReadyRead() {
    bool ok;
    QByteArray packet = NetworkMessage::readPacket(regSocket, &ok);
    if (!ok) return;

    PacketHeader hdr;
    QByteArray payload;
    if (!NetworkMessage::parseMessage(packet, RsaKey(), hdr, payload, QByteArray())) {
        log("注册: 响应解析失败", "red");
        btnRegister->setEnabled(true);
        regSocket->disconnectFromHost();
        return;
    }

    if (hdr.msgType == MsgType::REGISTER_REP) {
        RegisterResponse resp = RegisterResponse::fromBytes(payload);
        if (resp.success) {
            log("注册成功: " + resp.message, "green");
            QMessageBox::information(this, "注册成功",
                resp.message +
                "\n\n账号和密码已保留在输入框中。\n"
                "请依次点击 [① Kerberos 认证] → [② 进入游戏] 完成登录。");
        } else {
            log("注册失败: " + resp.message, "red");
            QMessageBox::warning(this, "注册失败", resp.message);
        }
    }
    btnRegister->setEnabled(true);
    regSocket->disconnectFromHost();
}

void ClientMainWindow::onRegSocketDisconnected() {
    btnRegister->setEnabled(true);
    log("注册: 与AS连接已断开", "gray");
}
