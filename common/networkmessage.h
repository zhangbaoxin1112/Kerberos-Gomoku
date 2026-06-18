#ifndef NETWORKMESSAGE_H
#define NETWORKMESSAGE_H

#include "protocol.h"
#include "crypto.h"
#include <QTcpSocket>

// 带完整认证的网络消息封装器
class NetworkMessage {
public:
    // 构建消息: 数据 -> 加密封装 -> 加首部 -> 签名
    static QByteArray buildMessage(quint16 msgType, const QByteArray& payload,
                                   const RsaKey& signKey, quint32 seq,
                                   const QByteArray& desKey = QByteArray());

    // 解析消息: 验证签名 -> 验证首部 -> 解密载荷 -> 解析数据
    static bool parseMessage(const QByteArray& raw, const RsaKey& verifyKey,
                             PacketHeader& header, QByteArray& payload,
                             const QByteArray& desKey = QByteArray());

    // 发送/接收辅助
    static bool sendPacket(QTcpSocket* socket, const QByteArray& packet);
    static QByteArray readPacket(QTcpSocket* socket, bool* ok = nullptr);

private:
    static QByteArray applyDes(const QByteArray& data, const QByteArray& key, bool encrypt);
};

#endif // NETWORKMESSAGE_H
