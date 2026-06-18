#ifndef SERVERMAINWINDOW_H
#define SERVERMAINWINDOW_H

#include <QMainWindow>
#include <QTcpServer>
#include <QTcpSocket>
#include <QMap>
#include <QSet>
#include <QTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QLabel>
#include <QListWidget>
#include <QLineEdit>
#include "protocol.h"
#include "crypto.h"
#include "gamesession.h"

class ServerMainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit ServerMainWindow(QWidget *parent = nullptr);
    ~ServerMainWindow();

private slots:
    void onStartClicked();
    void onNewConnection();
    void onClientDisconnected();
    void onReadyRead();
    void onSessionEnded(int id, const QString& winner);

private:
    void log(const QString& msg, const QString& color = "black");
    void handleApRequest(QTcpSocket* client, const PacketHeader& hdr, const QByteArray& payload);
    void handleGameMessage(QTcpSocket* client, const PacketHeader& hdr, const QByteArray& payload, const QByteArray& encPayload = QByteArray());
    QString publicKeyFingerprint(const QByteArray& pubKeyBytes);
    void setupUi();
    Player* findPlayer(QTcpSocket* sock);
    void broadcastToSession(int sid, const QByteArray& data, quint16 msgType);

    QTcpServer* server;
    QMap<QTcpSocket*, quint32> clientSeq; // 接收计数
    QMap<QTcpSocket*, quint32> serverSeq; // 发送计数
    QMap<QTcpSocket*, Player*> clients;
    QMap<int, GameSession*> sessions;
    int nextSessionId;

    QByteArray kv; // TGS-V共享密钥
    QSet<QString> recentAuths; // 重放攻击缓存: "clientId:timestamp"

    QTextEdit* textLog;
    QListWidget* listClients;
    QListWidget* listGames;
    QPushButton* btnStart;
    QSpinBox* spinPort;
    QLabel* lblStatus;
    QLineEdit* editSelfIp;
    QLineEdit* editOtherAsHost;
    QSpinBox* spinOtherAsPort;
    QLineEdit* editOtherTgsHost;
    QSpinBox* spinOtherTgsPort;
};

#endif // SERVERMAINWINDOW_H
