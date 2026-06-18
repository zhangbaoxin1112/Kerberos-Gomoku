#ifndef ASMAINWINDOW_H
#define ASMAINWINDOW_H

#include <QMainWindow>
#include <QTcpServer>
#include <QTcpSocket>
#include <QMap>
#include <QTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QLabel>
#include <QLineEdit>
#include <QtSql/QSqlDatabase>
#include <QtSql/QSqlQuery>
#include <QtSql/QSqlError>
#include "protocol.h"
#include "crypto.h"

struct UserRecord {
    QString passwordHash;  // SHA256(password) hex string
    QByteArray desKey;      // MD5(password).left(8)，用于 AS_REP 加密
};

class AsMainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit AsMainWindow(QWidget *parent = nullptr);
    ~AsMainWindow();

private slots:
    void onStartClicked();
    void onNewConnection();
    void onClientDisconnected();
    void onReadyRead();

private:
    void log(const QString& msg, const QString& color = "black");
    void handleAsRequest(QTcpSocket* client, const PacketHeader& hdr, const QByteArray& payload);
    void handleRegisterRequest(QTcpSocket* client, const PacketHeader& hdr, const QByteArray& payload);
    void setupUi();

    // 数据库
    bool initDatabase();
    bool loadUsersFromDB();
    bool saveUserToDB(const QString& username, const QString& passwordHash, const QString& desKeyHex);

    QTcpServer* server;
    QMap<QTcpSocket*, QByteArray> clientBuffers;
    QMap<QTcpSocket*, quint32> clientSeq;

    QMap<QString, UserRecord> userDB;  // 内存缓存
    QByteArray ktgs;

    QSqlDatabase db;

    // UI
    QTextEdit* textLog;
    QPushButton* btnStart;
    QSpinBox* spinPort;
    QLabel* lblStatus;
    // 数据库配置UI
    QLineEdit* editDbHost;
    QSpinBox* spinDbPort;
    QLineEdit* editDbName;
    QLineEdit* editDbUser;
    QLineEdit* editDbPass;
    QPushButton* btnDbConnect;
    QLabel* lblDbStatus;
    QLineEdit* editSelfIp;
    QLineEdit* editOtherTgsHost;
    QSpinBox* spinOtherTgsPort;
    QLineEdit* editOtherVHost;
    QSpinBox* spinOtherVPort;
};

#endif // ASMAINWINDOW_H
