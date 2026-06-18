#include "networkmessage.h"
#include <QDataStream>

QByteArray NetworkMessage::buildMessage(quint16 msgType, const QByteArray& payload,
                                        const RsaKey& signKey, quint32 seq,
                                        const QByteArray& desKey) {
    // 1. 可选DES加密载荷
    QByteArray encPayload = payload;
    if (!desKey.isEmpty()) {
        encPayload = DesCrypto::encrypt(payload, desKey);
    }

    // 2. 构建首部
    PacketHeader hdr;
    hdr.init(msgType, encPayload.size(), seq);

    // 3. 签名: 对(首部+载荷)进行RSA签名，摘要存入首部
    // 注意: 签名时 sigLen 必须为0，且 signature 区域全0，保证双端一致
    hdr.sigLen = 0;
    memset(hdr.signature, 0, 24);
    QByteArray toSign = hdr.toBytes() + encPayload;
    QByteArray sig = RsaCrypto::sign(toSign, signKey);
    hdr.sigLen = sig.size();
    QByteArray sig24 = HashUtil::hash24(sig); // 存储摘要用于快速校验
    memcpy(hdr.signature, sig24.data(), 24);

    // 4. 组装: 首部 + 签名(变长) + 载荷
    QByteArray packet = hdr.toBytes() + sig + encPayload;
    return packet;
}

bool NetworkMessage::parseMessage(const QByteArray& raw, const RsaKey& verifyKey,
                                  PacketHeader& header, QByteArray& payload,
                                  const QByteArray& desKey) {
    if (raw.size() < (int)sizeof(PacketHeader)) return false;

    header = PacketHeader::fromBytes(raw.left(sizeof(PacketHeader)));
    if (!header.validate()) return false;

    int sigOffset = sizeof(PacketHeader);
    int payloadOffset = sigOffset + header.sigLen;
    if (raw.size() < payloadOffset + (int)header.dataLength) return false;

    QByteArray sig = raw.mid(sigOffset, header.sigLen);
    QByteArray encPayload = raw.mid(payloadOffset, header.dataLength);

    // 验证签名 (仅当提供了公钥时)
    if (!verifyKey.isNull()) {
        PacketHeader hdrForVerify = header;
        hdrForVerify.sigLen = 0;
        memset(hdrForVerify.signature, 0, 24);
        QByteArray toVerify = hdrForVerify.toBytes() + encPayload;
        
        if (!RsaCrypto::verify(toVerify, sig, verifyKey)) {
            return false;
        }
    }

    // 验证首部中的摘要匹配
    QByteArray sig24 = HashUtil::hash24(sig);
    if (memcmp(header.signature, sig24.data(), 24) != 0) return false;

    // 可选DES解密
    if (!desKey.isEmpty()) {
        payload = DesCrypto::decrypt(encPayload, desKey);
        // 如果输入不为空但解密结果为空，通常说明解密逻辑有问题，
        // 但在我们的DES实现中，0字节数据加密后为8字节，解密后回到0字节是正常的。
        // 所以我们只检查解密函数是否因为输入不合法（如长度不对）而返回空。
        if (encPayload.size() % 8 != 0) return false;
    } else {
        payload = encPayload;
    }

    return true;
}

bool NetworkMessage::sendPacket(QTcpSocket* socket, const QByteArray& packet) {
    if (!socket || !socket->isOpen()) return false;
    qint32 size = packet.size();
    QByteArray sizePrefix;
    QDataStream stream(&sizePrefix, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_5_0);
    stream << size;
    socket->write(sizePrefix + packet);
    return socket->waitForBytesWritten(5000);
}

QByteArray NetworkMessage::readPacket(QTcpSocket* socket, bool* ok) {
    if (ok) *ok = false;
    if (!socket || !socket->isOpen()) return QByteArray();

    // 先读4字节长度
    if (socket->bytesAvailable() < 4) {
        if (!socket->waitForReadyRead(10000)) return QByteArray();
    }
    QDataStream stream(socket);
    stream.setVersion(QDataStream::Qt_5_0);
    qint32 size = 0;
    stream >> size;
    if (size <= 0 || size > 10*1024*1024) return QByteArray();

    while (socket->bytesAvailable() < size) {
        if (!socket->waitForReadyRead(10000)) return QByteArray();
    }
    if (ok) *ok = true;
    return socket->read(size);
}
