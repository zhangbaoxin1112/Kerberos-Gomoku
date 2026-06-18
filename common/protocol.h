#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <QtGlobal>
#include <QByteArray>
#include <QString>
#include <QDataStream>
#include <QHostAddress>

// ==================== 数据包首部定义 (56 bytes) ====================
/*
 * 偏移    字段              长度      说明
 * 0       Magic            4 bytes   魔数 0x4B524253 ("KRBS")
 * 4       Version          2 bytes   协议版本 0x0001
 * 6       MsgType          2 bytes   消息类型
 * 8       DataLength       4 bytes   载荷数据长度
 * 12      Timestamp        8 bytes   时间戳 ( qint64, ms since epoch )
 * 20      SequenceNum      4 bytes   序列号 (防重放)
 * 24      Reserved         4 bytes   保留
 * 28      SignatureLen     4 bytes   RSA签名长度
 * 32      Signature        24 bytes  RSA签名摘要 (SHA256 trunc to 24bytes) 或完整签名长度指示
 * 总计: 56 bytes 固定首部
 */

#pragma pack(push, 1)
struct PacketHeader {
    quint32 magic;          // 0x4B524253
    quint16 version;        // 0x0001
    quint16 msgType;        // 消息类型
    quint32 dataLength;     // 载荷长度
    qint64  timestamp;      // 时间戳
    quint32 sequenceNum;    // 序列号
    quint32 reserved;       // 保留
    quint32 sigLen;         // 实际签名长度
    uchar   signature[24];  // 签名摘要/截断

    void init(quint16 type, quint32 len, quint32 seq);
    bool validate() const;
    QByteArray toBytes() const;
    static PacketHeader fromBytes(const QByteArray& data);
};
#pragma pack(pop)

// ==================== 消息类型定义 ====================
namespace MsgType {
    constexpr quint16 AS_REQ       = 0x0101;  // C -> AS  认证请求
    constexpr quint16 AS_REP       = 0x0102;  // AS -> C  认证响应
    constexpr quint16 TGS_REQ      = 0x0201;  // C -> TGS 票据授权请求
    constexpr quint16 TGS_REP      = 0x0202;  // TGS -> C 服务票据响应
    constexpr quint16 AP_REQ       = 0x0301;  // C -> V   应用请求
    constexpr quint16 AP_REP       = 0x0302;  // V -> C   应用响应(相互认证)
    constexpr quint16 GAME_MOVE    = 0x0401;  // 游戏落子
    constexpr quint16 GAME_CHAT    = 0x0402;  // 对局聊天
    constexpr quint16 GAME_MATCH   = 0x0403;  // 匹配请求
    constexpr quint16 GAME_STATE   = 0x0404;  // 游戏状态同步
    constexpr quint16 GAME_LEAVE   = 0x0405;  // 退出对局
    constexpr quint16 ERROR_MSG    = 0x0501;  // 错误消息
    constexpr quint16 HEARTBEAT    = 0x0601;  // 心跳
    constexpr quint16 REGISTER_REQ = 0x0701;  // C -> AS  注册请求
    constexpr quint16 REGISTER_REP = 0x0702;  // AS -> C  注册响应
}

// ==================== Kerberos 数据结构 ====================
struct AsRequest {
    QString clientId;       // IDC
    QString tgsId;          // IDtgs
    qint64  ts1;            // TS1
    QByteArray toBytes() const;
    static AsRequest fromBytes(const QByteArray& data);
};

struct AsResponse {
    QByteArray encryptedPart;  // E(Kc, [Kc_tgs || IDtgs || TS2 || Lifetime2 || Tickettgs])
    QByteArray toBytes() const;
    static AsResponse fromBytes(const QByteArray& data);
};

struct TgsRequest {
    QString serverId;       // IDv
    QByteArray tickettgs;   // Tickettgs
    QByteArray authenticator; // Authenticator_c
    QByteArray toBytes() const;
    static TgsRequest fromBytes(const QByteArray& data);
};

struct TgsResponse {
    QByteArray encryptedPart; // E(Kc_tgs, [Kc_v || IDv || TS4 || Ticketv])
    QByteArray toBytes() const;
    static TgsResponse fromBytes(const QByteArray& data);
};

struct ApRequest {
    QByteArray ticketv;     // Ticketv
    QByteArray authenticator; // Authenticator_c
    QByteArray toBytes() const;
    static ApRequest fromBytes(const QByteArray& data);
};

struct ApResponse {
    QByteArray encryptedTs; // E(Kc_v, [TS5 + 1]) 相互认证
    QByteArray toBytes() const;
    static ApResponse fromBytes(const QByteArray& data);
};

// 票据结构 (内部明文，传输时加密)
struct Ticket {
    QByteArray sessionKey;  // Kc_tgs 或 Kc_v (8 bytes DES key)
    QString clientId;       // IDC
    QString clientAddr;     // ADC (IP字符串)
    QString serverId;       // IDtgs / IDv
    qint64  ts;             // 签发时间
    qint64  lifetime;       // 有效期 (ms)

    QByteArray toBytes() const;
    static Ticket fromBytes(const QByteArray& data);
};

struct Authenticator {
    QString clientId;
    QString clientAddr;
    qint64  ts;
    QByteArray toBytes() const;
    static Authenticator fromBytes(const QByteArray& data);
};

// 游戏数据结构
struct GameMove {
    int sessionId;
    int x, y;
    bool isBlack;
    qint64 timestamp;
    QByteArray signature;
    QByteArray toBytes() const;
    static GameMove fromBytes(const QByteArray& data);
};

struct GameChat {
    int sessionId;
    QString sender;
    QString content;
    qint64 timestamp;
    QByteArray signature;
    QByteArray toBytes() const;
    static GameChat fromBytes(const QByteArray& data);
};

struct GameMatchResult {
    int sessionId;
    bool isBlack;
    QString opponentName;
    QByteArray opponentPublicKey;
    QByteArray toBytes() const;
    static GameMatchResult fromBytes(const QByteArray& data);
};

// 注册数据结构
struct RegisterRequest {
    QString clientId;       // 用户名
    QString passwordHash;   // SHA256(password) hex — 客户端本地计算
    QString desKeyHex;      // DES密钥 hex — 客户端本地派生
    QByteArray toBytes() const;
    static RegisterRequest fromBytes(const QByteArray& data);
};

struct RegisterResponse {
    bool success;
    QString message;    // 成功提示或错误原因
    QByteArray toBytes() const;
    static RegisterResponse fromBytes(const QByteArray& data);
};

// 工具函数
namespace NetUtil {
    QByteArray intToBytes(qint64 val);
    qint64 bytesToInt(const QByteArray& data);
    QString getLocalIp();
    QString normalizeIp(const QString& ip);
}

#endif // PROTOCOL_H
