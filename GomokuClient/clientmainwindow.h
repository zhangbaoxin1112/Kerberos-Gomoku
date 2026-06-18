#ifndef CLIENTMAINWINDOW_H
#define CLIENTMAINWINDOW_H

#include <QMainWindow>
#include <QTcpSocket>
#include <QStackedWidget>
#include <QFrame>
#include <QLineEdit>
#include <QPushButton>
#include <QTextEdit>
#include <QLabel>
#include <QComboBox>
#include <QSpinBox>
#include "protocol.h"
#include "crypto.h"
#include "gomokuboard.h"

class ClientMainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit ClientMainWindow(QWidget *parent = nullptr);
    ~ClientMainWindow();

private slots:
    // 认证流程
    void onAuthClicked();
    void onFinalLoginClicked();
    void onAsConnected();
    void onAsReadyRead();
    void onAsDisconnected();

    // 注册
    void onRegisterClicked();
    void onRegSocketConnected();
    void onRegSocketReadyRead();
    void onRegSocketDisconnected();

    void onTgsConnected();
    void onTgsReadyRead();
    void onTgsDisconnected();

    void onVConnected();
    void onVReadyRead();
    void onVDisconnected();

    // 游戏
    void onMatchClicked();
    void onSendChat();
    void onMoveMade(int x, int y);
    void onLeaveGameClicked();

private:
    void setupUi();
    void log(const QString& msg, const QString& color = "black");
    void switchPage(int idx);
    void sendToServer(quint16 msgType, const QByteArray& payload);
    // 聊天气泡：isMine=true 则右对齐（蓝色），false 则左对齐（绿色）
    void appendChatMessage(const QString& sender, const QString& content, bool isMine);

    // 网络
    QTcpSocket* asSocket;
    QTcpSocket* tgsSocket;
    QTcpSocket* vSocket;
    // 注册用独立连接（注册完成后立即断开，不影响Kerberos流程）
    QTcpSocket* regSocket;

    // Kerberos状态
    QString username;
    QString password;
    QByteArray kc;      // 用户DES密钥
    QByteArray kc_tgs;  // AS-TGS会话密钥
    QByteArray kc_v;    // C-V会话密钥
    QByteArray tickettgs;
    QByteArray ticketv;
    quint32 seqNum;
    QString asSeenIp;       // AS告知的客户端IP，用于Authenticator

    // 服务器配置 (可手动修改)
    QString asHost; int asPort;
    QString tgsHost; int tgsPort;
    QString vHost; int vPort;

    // RSA公钥 (从服务器获取或预配置)
    RsaKey asPubKey, tgsPubKey, vPubKey;

    // 客户端自身RSA密钥对 (用于对局不可否认性)
    RsaKey myPrivateKey;
    RsaKey myPublicKey;
    RsaKey opponentPubKey;

    // UI - 登录页
    QWidget* pageLogin;
    QLineEdit* editUser;
    QLineEdit* editPass;
    QLineEdit* editAsHost;
    QSpinBox* spinAsPort;
    QLineEdit* editTgsHost;
    QSpinBox* spinTgsPort;
    QLineEdit* editVHost;
    QSpinBox* spinVPort;
    QPushButton* btnAuth;
    QPushButton* btnFinalLogin;
    QPushButton* btnRegister;  // 注册按钮
    QTextEdit* logAuth;
    QLabel* lblAuthStatus;

    // UI - 大厅页 (Home)
    QWidget* pageHome;
    QLabel* lblPlayerName;
    QLabel* lblPlayerStatus;
    QPushButton* btnMatch;
    QLabel* lblLobbyTip;

    // UI - 游戏页
    QWidget* pageGame;
    GomokuBoard* board;
    QTextEdit* logGame;
    QTextEdit* editChat;
    QPushButton* btnSendChat;
    QPushButton* btnLeaveGame;
    QLabel* lblGameInfo;

    // 游戏状态
    int sessionId;
    bool isMyTurn;
    bool myColor;
    bool inGame;
    qint64 authTs5;    // 记录 AP_REQ 的 TS5，用于验证 TS5+1
};

#endif // CLIENTMAINWINDOW_H
