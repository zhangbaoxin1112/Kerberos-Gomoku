#ifndef TGSMAINWINDOW_H
#define TGSMAINWINDOW_H

#include <QMainWindow>
#include <QTcpServer>
#include <QTcpSocket>
#include <QMap>
#include <QSet>
#include <QTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QLabel>
#include <QLineEdit>
#include "protocol.h"
#include "crypto.h"

class TgsMainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit TgsMainWindow(QWidget *parent = nullptr);
    ~TgsMainWindow();

private slots:
    void onStartClicked();
    void onNewConnection();
    void onClientDisconnected();
    void onReadyRead();

private:
    void log(const QString& msg, const QString& color = "black");
    void handleTgsRequest(QTcpSocket* client, const PacketHeader& hdr, const QByteArray& payload);
    void setupUi();

    QTcpServer* server;
    QMap<QTcpSocket*, quint32> clientSeq;
    QSet<QString> recentAuths;   // 重放攻击缓存: "clientId:timestamp"

    QByteArray ktgs; // AS-TGS共享密钥
    QByteArray kv;   // TGS-V共享密钥

    QTextEdit* textLog;
    QPushButton* btnStart;
    QSpinBox* spinPort;
    QLabel* lblStatus;
    QLineEdit* editSelfIp;
    QLineEdit* editOtherAsHost;
    QSpinBox* spinOtherAsPort;
    QLineEdit* editOtherVHost;
    QSpinBox* spinOtherVPort;
};

#endif // TGSMAINWINDOW_H
