#ifndef CRYPTO_H
#define CRYPTO_H

#include <QByteArray>
#include <QString>
#include <QPair>

// ==================== 轻量级 DES 实现 (教学用, 8字节密钥, 8字节分组) ====================
class DesCrypto {
public:
    // 使用8字节密钥加密/解密数据 (CBC模式, PKCS7填充)
    static QByteArray encrypt(const QByteArray& data, const QByteArray& key);
    static QByteArray decrypt(const QByteArray& data, const QByteArray& key);

    // 从密码派生8字节DES密钥
    static QByteArray deriveKey(const QString& password);

    // 生成随机8字节会话密钥
    static QByteArray generateSessionKey();

private:
    static void encryptBlock(const uchar in[8], uchar out[8], const uchar key[8]);
    static void decryptBlock(const uchar in[8], uchar out[8], const uchar key[8]);
    static void keySchedule(const uchar key[8], uchar subKeys[16][6]);
    static void feistel(uchar left[4], uchar right[4], const uchar subKey[6], bool decrypt);
    static void initialPermutation(const uchar in[8], uchar out[8]);
    static void finalPermutation(const uchar in[8], uchar out[8]);
    static void expand(const uchar in[4], uchar out[6]);
    static void sBoxSubstitute(const uchar in[6], uchar out[4]);
    static void permuteP(const uchar in[4], uchar out[4]);
    static void xorBlock(uchar a[4], const uchar b[4]);
    static void xorBlock6(uchar a[6], const uchar b[6]);
};

// ==================== RSA 密钥结构 (16-bit素数, ~32-bit模数, 教学用小密钥) ====================
struct RsaKey {
    quint32 n = 0;       // 模数 modulus
    quint32 e = 0;       // 公钥指数 (public exponent)
    quint32 d = 0;       // 私钥指数 (private exponent, 公钥时为0)

    bool isNull() const { return n == 0; }
    QByteArray toBytes() const;                // 序列化为12字节
    static RsaKey fromBytes(const QByteArray& data);  // 从12字节反序列化
};

// ==================== RSA 非对称加密/签名 (手写实现, 无第三方库) ====================
class RsaCrypto {
public:
    // 生成RSA密钥对 (16-bit素数, ~32-bit模数)
    static QPair<RsaKey, RsaKey> generateKeyPair();

    // 私钥签名: 对数据的SHA256哈希前4字节进行RSA签名
    static QByteArray sign(const QByteArray& data, const RsaKey& privateKey);

    // 公钥验证签名
    static bool verify(const QByteArray& data, const QByteArray& signature, const RsaKey& publicKey);

    // 导出/导入密钥
    static QByteArray keyToBytes(const RsaKey& key);
    static RsaKey keyFromBytes(const QByteArray& data);

    // 从用户名确定性生成RSA密钥对（同一用户名永远得到相同密钥）
    static QPair<RsaKey, RsaKey> generateDeterministicKeyPair(const QString& username);

    // RSA加密(公钥加密, 分块处理)
    static QByteArray rsaEncrypt(const QByteArray& data, const RsaKey& publicKey);
    static QByteArray rsaDecrypt(const QByteArray& data, const RsaKey& privateKey);

private:
    // 模幂运算: base^exp mod mod, 使用平方乘算法
    static quint64 modPow(quint64 base, quint64 exp, quint64 mod);
    // 扩展欧几里得算法求模逆元
    static quint64 modInverse(quint64 a, quint64 m);
    // 最大公约数
    static quint64 gcd(quint64 a, quint64 b);
    // Miller-Rabin素性测试 (确定性, 32-bit范围)
    static bool isPrime(quint32 n);
    // 随机素数生成 (16-bit范围)
    static quint32 generateRandomPrime();
    // 确定性素数生成 (基于种子)
    static quint32 generatePrimeFromSeed(quint32& seed);
};

// ==================== 安全哈希 ====================
class HashUtil {
public:
    static QByteArray sha256(const QByteArray& data);
    static QString sha256Hex(const QString& input);
    // 生成用于首部签名的24字节截断哈希
    static QByteArray hash24(const QByteArray& data);
};

#endif // CRYPTO_H
