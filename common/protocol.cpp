#include "protocol.h"
#include <QHostInfo>
#include <QNetworkInterface>
#include <QDataStream>
#include <QDateTime>
#include <cstring>

void PacketHeader::init(quint16 type, quint32 len, quint32 seq) {
    magic = 0x4B524253;
    version = 0x0001;
    msgType = type;
    dataLength = len;
    timestamp = QDateTime::currentDateTimeUtc().toMSecsSinceEpoch();
    sequenceNum = seq;
    reserved = 0;
    sigLen = 0;
    memset(signature, 0, 24);
}

bool PacketHeader::validate() const {
    return magic == 0x4B524253 && version == 0x0001;
}

QByteArray PacketHeader::toBytes() const {
    QByteArray data;
    data.resize(sizeof(PacketHeader));
    memcpy(data.data(), this, sizeof(PacketHeader));
    return data;
}

PacketHeader PacketHeader::fromBytes(const QByteArray& data) {
    PacketHeader h;
    if (data.size() >= (int)sizeof(PacketHeader)) {
        memcpy(&h, data.data(), sizeof(PacketHeader));
    }
    return h;
}

// 辅助: 写入/读取带长度的QByteArray
static void writeByteArray(QDataStream& s, const QByteArray& arr) {
    s << arr;
}

static QByteArray readByteArray(QDataStream& s) {
    QByteArray arr;
    s >> arr;
    return arr;
}

// AsRequest
QByteArray AsRequest::toBytes() const {
    QByteArray data;
    QDataStream stream(&data, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_5_0);
    stream << clientId << tgsId << ts1;
    return data;
}
AsRequest AsRequest::fromBytes(const QByteArray& data) {
    AsRequest req;
    QDataStream stream(data);
    stream.setVersion(QDataStream::Qt_5_0);
    stream >> req.clientId >> req.tgsId >> req.ts1;
    return req;
}

// AsResponse
QByteArray AsResponse::toBytes() const {
    QByteArray data;
    QDataStream stream(&data, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_5_0);
    writeByteArray(stream, encryptedPart);
    return data;
}
AsResponse AsResponse::fromBytes(const QByteArray& data) {
    AsResponse rep;
    QDataStream stream(data);
    stream.setVersion(QDataStream::Qt_5_0);
    rep.encryptedPart = readByteArray(stream);
    return rep;
}

// TgsRequest
QByteArray TgsRequest::toBytes() const {
    QByteArray data;
    QDataStream stream(&data, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_5_0);
    stream << serverId;
    writeByteArray(stream, tickettgs);
    writeByteArray(stream, authenticator);
    return data;
}
TgsRequest TgsRequest::fromBytes(const QByteArray& data) {
    TgsRequest req;
    QDataStream stream(data);
    stream.setVersion(QDataStream::Qt_5_0);
    stream >> req.serverId;
    req.tickettgs = readByteArray(stream);
    req.authenticator = readByteArray(stream);
    return req;
}

// TgsResponse
QByteArray TgsResponse::toBytes() const {
    QByteArray data;
    QDataStream stream(&data, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_5_0);
    writeByteArray(stream, encryptedPart);
    return data;
}
TgsResponse TgsResponse::fromBytes(const QByteArray& data) {
    TgsResponse rep;
    QDataStream stream(data);
    stream.setVersion(QDataStream::Qt_5_0);
    rep.encryptedPart = readByteArray(stream);
    return rep;
}

// ApRequest
QByteArray ApRequest::toBytes() const {
    QByteArray data;
    QDataStream stream(&data, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_5_0);
    writeByteArray(stream, ticketv);
    writeByteArray(stream, authenticator);
    return data;
}
ApRequest ApRequest::fromBytes(const QByteArray& data) {
    ApRequest req;
    QDataStream stream(data);
    stream.setVersion(QDataStream::Qt_5_0);
    req.ticketv = readByteArray(stream);
    req.authenticator = readByteArray(stream);
    return req;
}

// ApResponse
QByteArray ApResponse::toBytes() const {
    QByteArray data;
    QDataStream stream(&data, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_5_0);
    writeByteArray(stream, encryptedTs);
    return data;
}
ApResponse ApResponse::fromBytes(const QByteArray& data) {
    ApResponse rep;
    QDataStream stream(data);
    stream.setVersion(QDataStream::Qt_5_0);
    rep.encryptedTs = readByteArray(stream);
    return rep;
}

// Ticket
QByteArray Ticket::toBytes() const {
    QByteArray data;
    QDataStream stream(&data, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_5_0);
    writeByteArray(stream, sessionKey);
    stream << clientId << clientAddr << serverId << ts << lifetime;
    return data;
}
Ticket Ticket::fromBytes(const QByteArray& data) {
    Ticket t;
    QDataStream stream(data);
    stream.setVersion(QDataStream::Qt_5_0);
    t.sessionKey = readByteArray(stream);
    stream >> t.clientId >> t.clientAddr >> t.serverId >> t.ts >> t.lifetime;
    return t;
}

// Authenticator
QByteArray Authenticator::toBytes() const {
    QByteArray data;
    QDataStream stream(&data, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_5_0);
    stream << clientId << clientAddr << ts;
    return data;
}
Authenticator Authenticator::fromBytes(const QByteArray& data) {
    Authenticator auth;
    QDataStream stream(data);
    stream.setVersion(QDataStream::Qt_5_0);
    stream >> auth.clientId >> auth.clientAddr >> auth.ts;
    return auth;
}

// GameMove
QByteArray GameMove::toBytes() const {
    QByteArray data;
    QDataStream stream(&data, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_5_0);
    stream << sessionId << x << y << isBlack << timestamp << signature;
    return data;
}
GameMove GameMove::fromBytes(const QByteArray& data) {
    GameMove m;
    QDataStream stream(data);
    stream.setVersion(QDataStream::Qt_5_0);
    stream >> m.sessionId >> m.x >> m.y >> m.isBlack >> m.timestamp >> m.signature;
    return m;
}

// GameChat
QByteArray GameChat::toBytes() const {
    QByteArray data;
    QDataStream stream(&data, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_5_0);
    stream << sessionId << sender << content << timestamp << signature;
    return data;
}
GameChat GameChat::fromBytes(const QByteArray& data) {
    GameChat c;
    QDataStream stream(data);
    stream.setVersion(QDataStream::Qt_5_0);
    stream >> c.sessionId >> c.sender >> c.content >> c.timestamp >> c.signature;
    return c;
}

// GameMatchResult
QByteArray GameMatchResult::toBytes() const {
    QByteArray data;
    QDataStream stream(&data, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_5_0);
    stream << sessionId << isBlack << opponentName << opponentPublicKey;
    return data;
}
GameMatchResult GameMatchResult::fromBytes(const QByteArray& data) {
    GameMatchResult r;
    QDataStream stream(data);
    stream.setVersion(QDataStream::Qt_5_0);
    stream >> r.sessionId >> r.isBlack >> r.opponentName >> r.opponentPublicKey;
    return r;
}

QByteArray NetUtil::intToBytes(qint64 val) {
    QByteArray data(8, 0);
    QDataStream stream(&data, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_5_0);
    stream << val;
    return data;
}
qint64 NetUtil::bytesToInt(const QByteArray& data) {
    if (data.size() < 8) return 0;
    QDataStream stream(data);
    stream.setVersion(QDataStream::Qt_5_0);
    qint64 val;
    stream >> val;
    return val;
}
QString NetUtil::getLocalIp() {
    auto list = QNetworkInterface::allAddresses();
    for (const auto& addr : list) {
        if (addr.protocol() == QAbstractSocket::IPv4Protocol
            && addr != QHostAddress::LocalHost
            && !addr.isLinkLocal()) {            // 过滤 169.254.x.x (APIPA)
            return addr.toString();
        }
    }
    return "127.0.0.1";
}

QString NetUtil::normalizeIp(const QString& ip) {
    QHostAddress addr(ip);
    if (addr.isNull()) return ip;
    if (addr.isLoopback()) return "127.0.0.1";
    bool ok;
    quint32 ipv4 = addr.toIPv4Address(&ok);
    if (ok) return QHostAddress(ipv4).toString();
    return addr.toString();
}

QByteArray RegisterRequest::toBytes() const {
    QByteArray data;
    QDataStream s(&data, QIODevice::WriteOnly);
    s.setVersion(QDataStream::Qt_5_0);
    s << clientId << passwordHash << desKeyHex;
    return data;
}
RegisterRequest RegisterRequest::fromBytes(const QByteArray& data) {
    RegisterRequest r;
    QDataStream s(data);
    s.setVersion(QDataStream::Qt_5_0);
    s >> r.clientId >> r.passwordHash >> r.desKeyHex;
    return r;
}

QByteArray RegisterResponse::toBytes() const {
    QByteArray data;
    QDataStream s(&data, QIODevice::WriteOnly);
    s.setVersion(QDataStream::Qt_5_0);
    s << success << message;
    return data;
}
RegisterResponse RegisterResponse::fromBytes(const QByteArray& data) {
    RegisterResponse r;
    QDataStream s(data);
    s.setVersion(QDataStream::Qt_5_0);
    s >> r.success >> r.message;
    return r;
}
