#include "crypto.h"
#include <cstring>
#include <QRandomGenerator>
#include <QCryptographicHash>
#include <QDataStream>
#include <QIODevice>

// ==================== DES 常量表 ====================
static const uchar IP_Table[64] = {
    58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,
    62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
    57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,
    61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7
};
static const uchar FP_Table[64] = {
    40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,
    38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
    36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,
    34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25
};
static const uchar E_Table[48] = {
    32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,
    12,13,14,15,16,17,16,17,18,19,20,21,20,21,
    22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1
};
static const uchar P_Table[32] = {
    16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,
    2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25
};
static const uchar S_Box[8][4][16] = {
    { {14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7},
      {0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8},
      {4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0},
      {15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13} },
    { {15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10},
      {3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5},
      {0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15},
      {13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9} },
    { {10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8},
      {13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1},
      {13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7},
      {1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12} },
    { {7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15},
      {13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9},
      {10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4},
      {3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14} },
    { {2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9},
      {14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6},
      {4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14},
      {11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3} },
    { {12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11},
      {10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8},
      {9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6},
      {4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13} },
    { {4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1},
      {13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6},
      {1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2},
      {6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12} },
    { {13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7},
      {1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2},
      {7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8},
      {2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11} }
};
static const uchar PC1_Table[56] = {
    57,49,41,33,25,17,9,1,58,50,42,34,26,18,
    10,2,59,51,43,35,27,19,11,3,60,52,44,36,
    63,55,47,39,31,23,15,7,62,54,46,38,30,22,
    14,6,61,53,45,37,29,21,13,5,28,20,12,4
};
static const uchar PC2_Table[48] = {
    14,17,11,24,1,5,3,28,15,6,21,10,
    23,19,12,4,26,8,16,7,27,20,13,2,
    41,52,31,37,47,55,30,40,51,45,33,48,
    44,49,39,56,34,53,46,42,50,36,29,32
};
static const uchar Shift_Table[16] = {1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1};

// 位操作辅助
static bool getBit(const uchar* data, int pos) {
    int idx = (pos - 1) / 8;
    int bit = 7 - ((pos - 1) % 8);
    return (data[idx] >> bit) & 1;
}
static void setBit(uchar* data, int pos, bool val) {
    int idx = (pos - 1) / 8;
    int bit = 7 - ((pos - 1) % 8);
    if (val) data[idx] |= (1 << bit);
    else data[idx] &= ~(1 << bit);
}
static void permute(const uchar* in, uchar* out, const uchar* table, int nIn, int nOut) {
    memset(out, 0, nOut / 8);
    for (int i = 0; i < nOut; i++) {
        setBit(out, i + 1, getBit(in, table[i]));
    }
}

// DES核心
void DesCrypto::initialPermutation(const uchar in[8], uchar out[8]) {
    permute(in, out, IP_Table, 64, 64);
}
void DesCrypto::finalPermutation(const uchar in[8], uchar out[8]) {
    permute(in, out, FP_Table, 64, 64);
}
void DesCrypto::expand(const uchar in[4], uchar out[6]) {
    permute(in, out, E_Table, 32, 48);
}
void DesCrypto::sBoxSubstitute(const uchar in[6], uchar out[4]) {
    memset(out, 0, 4);
    for (int i = 0; i < 8; i++) {
        int off = i * 6;
        int b1 = getBit(in, off + 1);
        int b2 = getBit(in, off + 2);
        int b3 = getBit(in, off + 3);
        int b4 = getBit(in, off + 4);
        int b5 = getBit(in, off + 5);
        int b6 = getBit(in, off + 6);
        int row = b1 * 2 + b6;
        int col = b2 * 8 + b3 * 4 + b4 * 2 + b5;
        uchar val = S_Box[i][row][col];
        for (int j = 0; j < 4; j++) {
            setBit(out, i * 4 + j + 1, (val >> (3 - j)) & 1);
        }
    }
}
void DesCrypto::permuteP(const uchar in[4], uchar out[4]) {
    permute(in, out, P_Table, 32, 32);
}
void DesCrypto::xorBlock(uchar a[4], const uchar b[4]) {
    for (int i = 0; i < 4; i++) a[i] ^= b[i];
}
void DesCrypto::xorBlock6(uchar a[6], const uchar b[6]) {
    for (int i = 0; i < 6; i++) a[i] ^= b[i];
}

void DesCrypto::keySchedule(const uchar key[8], uchar subKeys[16][6]) {
    uchar pc1[7];
    permute(key, pc1, PC1_Table, 64, 56);
    uchar c[4] = {0}, d[4] = {0};
    for (int i = 0; i < 28; i++) setBit(c, i + 1, getBit(pc1, i + 1));
    for (int i = 0; i < 28; i++) setBit(d, i + 1, getBit(pc1, i + 28 + 1));

    for (int round = 0; round < 16; round++) {
        int shift = Shift_Table[round];
        uchar tc[4] = {0}, td[4] = {0};
        // 循环左移: 新位置 i+1 来自原位置 (i + shift) % 28 + 1
        for (int i = 0; i < 28; i++) {
            setBit(tc, i + 1, getBit(c, (i + shift) % 28 + 1));
            setBit(td, i + 1, getBit(d, (i + shift) % 28 + 1));
        }
        memcpy(c, tc, 4); memcpy(d, td, 4);
        uchar cd[7] = {0};
        for (int i = 0; i < 28; i++) setBit(cd, i + 1, getBit(c, i + 1));
        for (int i = 0; i < 28; i++) setBit(cd, i + 28 + 1, getBit(d, i + 1));
        permute(cd, subKeys[round], PC2_Table, 56, 48);
    }
}

void DesCrypto::feistel(uchar left[4], uchar right[4], const uchar subKey[6], bool decrypt) {
    uchar er[6];
    expand(right, er);
    xorBlock6(er, subKey);
    uchar sboxOut[4];
    sBoxSubstitute(er, sboxOut);
    uchar pout[4];
    permuteP(sboxOut, pout);
    xorBlock(left, pout);
}

void DesCrypto::encryptBlock(const uchar in[8], uchar out[8], const uchar key[8]) {
    uchar subKeys[16][6];
    keySchedule(key, subKeys);
    uchar ip[8];
    initialPermutation(in, ip);
    uchar left[4], right[4];
    memcpy(left, ip, 4);
    memcpy(right, ip + 4, 4);
    for (int i = 0; i < 16; i++) {
        uchar temp[4];
        memcpy(temp, right, 4);
        feistel(left, right, subKeys[i], false); // 更新 left
        memcpy(right, left, 4);
        memcpy(left, temp, 4);
    }
    uchar preout[8];
    memcpy(preout, right, 4);   // R16
    memcpy(preout + 4, left, 4); // L16
    finalPermutation(preout, out);
}

void DesCrypto::decryptBlock(const uchar in[8], uchar out[8], const uchar key[8]) {
    uchar subKeys[16][6];
    keySchedule(key, subKeys);
    uchar ip[8];
    initialPermutation(in, ip);
    uchar left[4], right[4];
    memcpy(left, ip, 4);
    memcpy(right, ip + 4, 4);
    for (int i = 15; i >= 0; i--) {
        uchar temp[4];
        memcpy(temp, right, 4);
        feistel(left, right, subKeys[i], true); // 更新 left
        memcpy(right, left, 4);
        memcpy(left, temp, 4);
    }
    uchar preout[8];
    memcpy(preout, right, 4);   // R16
    memcpy(preout + 4, left, 4); // L16
    finalPermutation(preout, out);
}

QByteArray DesCrypto::encrypt(const QByteArray& data, const QByteArray& key) {
    if (key.size() != 8) return QByteArray();
    QByteArray padded = data;
    int pad = 8 - (padded.size() % 8);
    padded.append(QByteArray(pad, (char)pad));
    QByteArray out;
    out.reserve(padded.size());
    uchar iv[8] = {0};
    for (int i = 0; i < padded.size(); i += 8) {
        uchar block[8];
        for (int j = 0; j < 8; j++) block[j] = padded[i+j] ^ iv[j];
        uchar eblock[8];
        encryptBlock(block, eblock, (const uchar*)key.data());
        out.append((const char*)eblock, 8);
        memcpy(iv, eblock, 8);
    }
    return out;
}

QByteArray DesCrypto::decrypt(const QByteArray& data, const QByteArray& key) {
    if (key.size() != 8 || data.size() % 8 != 0) return QByteArray();
    QByteArray out;
    out.reserve(data.size());
    uchar iv[8] = {0};
    for (int i = 0; i < data.size(); i += 8) {
        uchar block[8];
        memcpy(block, data.data()+i, 8);
        uchar dblock[8];
        decryptBlock(block, dblock, (const uchar*)key.data());
        for (int j = 0; j < 8; j++) dblock[j] ^= iv[j];
        out.append((const char*)dblock, 8);
        memcpy(iv, block, 8);
    }
    if (!out.isEmpty()) {
        int pad = (uchar)out.back();
        if (pad > 0 && pad <= 8) out.chop(pad);
    }
    return out;
}

QByteArray DesCrypto::deriveKey(const QString& password) {
    QByteArray hash = QCryptographicHash::hash(password.toUtf8(), QCryptographicHash::Md5);
    return hash.left(8);
}

QByteArray DesCrypto::generateSessionKey() {
    QByteArray key(8, 0);
    for (int i = 0; i < 8; i++) key[i] = (char)QRandomGenerator::global()->bounded(256);
    return key;
}

// ==================== RsaKey 序列化 ====================
QByteArray RsaKey::toBytes() const {
    QByteArray data;
    QDataStream s(&data, QIODevice::WriteOnly);
    s.setVersion(QDataStream::Qt_5_0);
    s << n << e << d;
    return data;
}

RsaKey RsaKey::fromBytes(const QByteArray& data) {
    RsaKey key;
    if (data.size() < 12) return key;
    QDataStream s(data);
    s.setVersion(QDataStream::Qt_5_0);
    s >> key.n >> key.e >> key.d;
    return key;
}

// ==================== RSA 数学工具 ====================
quint64 RsaCrypto::gcd(quint64 a, quint64 b) {
    while (b != 0) {
        quint64 t = b;
        b = a % b;
        a = t;
    }
    return a;
}

// 模幂运算:   (平方乘算法)
quint64 RsaCrypto::modPow(quint64 base, quint64 exp, quint64 mod) {
    if (mod == 1) return 0;
    quint64 result = 1;
    base = base % mod;
    while (exp > 0) {
        if (exp & 1) {
            result = (result * base) % mod;
        }
        exp >>= 1;
        base = (base * base) % mod;
    }
    return result;
}

// 扩展欧几里得算法: ax + my = gcd(a,m), 返回 x = a^(-1) mod m
quint64 RsaCrypto::modInverse(quint64 a, quint64 m) {
    qint64 m0 = m;
    qint64 y = 0, x = 1;
    if (m == 1) return 0;
    while (a > 1) {
        qint64 q = a / m;
        qint64 t = m;
        m = a % m;
        a = t;
        t = y;
        y = x - q * y;
        x = t;
    }
    if (x < 0) x += m0;
    return x;
}

// Miller-Rabin 素性测试 (确定性, 适用于 32-bit 整数)
// 使用已知的确定性基 {2, 7, 61} (对 < 2^32 足够)
bool RsaCrypto::isPrime(quint32 n) {
    if (n < 2) return false;
    if (n == 2 || n == 3) return true;
    if (n % 2 == 0) return false;

    // 将 n-1 写成 d * 2^s
    quint32 d = n - 1;
    int s = 0;
    while (d % 2 == 0) {
        d /= 2;
        s++;
    }

    // 对 < 2^32 的整数, 基 {2, 7, 61} 是确定性的
    quint32 bases[] = {2, 7, 61};
    for (quint32 a : bases) {
        if (a >= n) continue;
        quint64 x = modPow(a, d, n);
        if (x == 1 || x == n - 1) continue;
        bool composite = true;
        for (int r = 0; r < s - 1; r++) {
            x = (x * x) % n;
            if (x == n - 1) {
                composite = false;
                break;
            }
        }
        if (composite) return false;
    }
    return true;
}

// 生成随机 16-bit 素数
quint32 RsaCrypto::generateRandomPrime() {
    auto* rng = QRandomGenerator::global();
    while (true) {
        // 生成 10000 ~ 65535 之间的奇数 (约 16-bit)
        quint32 n = 10000 + (rng->generate() % 55535);
        n |= 1; // 确保奇数
        if (isPrime(n)) return n;
    }
}

// 基于种子生成素数 (确定性)
quint32 RsaCrypto::generatePrimeFromSeed(quint32& seed) {
    // 简单 LCG: X_{n+1} = (X_n * 1103515245 + 12345) mod 2^31
    while (true) {
        seed = (quint32)((quint64)seed * 1103515245 + 12345) & 0x7FFFFFFF;
        quint32 n = 10000 + (seed % 55535);
        n |= 1;
        if (isPrime(n)) return n;
    }
}

// ==================== RSA 密钥生成 ====================
QPair<RsaKey, RsaKey> RsaCrypto::generateKeyPair() {
    quint32 p, q;
    quint64 phi;

    // 选择 p, q 确保 n = p*q 唯一且 phi 与 e 互质
    do {
        p = generateRandomPrime();
        q = generateRandomPrime();
        if (p == q) continue; // p 和 q 必须不同
        phi = (quint64)(p - 1) * (quint64)(q - 1);
    } while (gcd(65537, phi) != 1);

    quint64 n = (quint64)p * (quint64)q;
    quint32 e = 65537;
    quint64 d = modInverse(e, phi);

    RsaKey privateKey;
    privateKey.n = (quint32)n;
    privateKey.e = e;
    privateKey.d = (quint32)d;

    RsaKey publicKey;
    publicKey.n = (quint32)n;
    publicKey.e = e;
    publicKey.d = 0;

    return qMakePair(privateKey, publicKey);
}

QPair<RsaKey, RsaKey> RsaCrypto::generateDeterministicKeyPair(const QString& username) {
    // 从用户名派生种子
    QByteArray hash = QCryptographicHash::hash(username.toUtf8(), QCryptographicHash::Sha256);
    quint32 seed = 0;
    for (int i = 0; i < qMin(4, hash.size()); i++) {
        seed = (seed << 8) | (uchar)hash[i];
    }
    if (seed == 0) seed = 1; // 确保非零

    // 确定性生成两个素数
    quint32 p = generatePrimeFromSeed(seed);
    quint32 q = generatePrimeFromSeed(seed);

    // 确保 p != q, 如果相同则重新生成 q
    while (q == p) {
        q = generatePrimeFromSeed(seed);
    }

    quint64 phi = (quint64)(p - 1) * (quint64)(q - 1);

    // 确保 e=65537 与 phi 互质, 否则重新生成 (极端情况)
    while (gcd(65537, phi) != 1) {
        p = generatePrimeFromSeed(seed);
        q = generatePrimeFromSeed(seed);
        phi = (quint64)(p - 1) * (quint64)(q - 1);
    }

    quint64 n = (quint64)p * (quint64)q;
    quint32 e = 65537;
    quint64 d = modInverse(e, phi);

    RsaKey privateKey;
    privateKey.n = (quint32)n;
    privateKey.e = e;
    privateKey.d = (quint32)d;

    RsaKey publicKey;
    publicKey.n = (quint32)n;
    publicKey.e = e;
    publicKey.d = 0;

    return qMakePair(privateKey, publicKey);
}

// ==================== RSA 签名/验证 ====================
QByteArray RsaCrypto::sign(const QByteArray& data, const RsaKey& privateKey) {
    if (privateKey.isNull() || privateKey.d == 0) return QByteArray();

    // SHA256 哈希 → 取前 4 字节作为消息 m, 然后 m % n 确保 m < n
    QByteArray hash = QCryptographicHash::hash(data, QCryptographicHash::Sha256);
    quint32 m = 0;
    for (int i = 0; i < qMin(4, hash.size()); i++) {
        m = (m << 8) | (uchar)hash[i];
    }
    m = m % privateKey.n;  // 关键: 确保 m < n, 否则 RSA 无法正确回环

    // RSA 签名: s = m^d mod n
    quint64 s = modPow(m, privateKey.d, privateKey.n);

    // 序列化为 4 字节大端
    QByteArray sig;
    QDataStream stream(&sig, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_5_0);
    stream << (quint32)s;
    return sig;
}

bool RsaCrypto::verify(const QByteArray& data, const QByteArray& signature, const RsaKey& publicKey) {
    if (publicKey.isNull() || signature.size() < 4) return false;

    // 从签名中恢复 s
    QDataStream sigStream(signature);
    sigStream.setVersion(QDataStream::Qt_5_0);
    quint32 s;
    sigStream >> s;

    // RSA 验证: m' = s^e mod n
    quint64 mPrime = modPow(s, publicKey.e, publicKey.n);

    // 重新计算原始哈希 (必须与 sign() 保持一致的 m % n)
    QByteArray hash = QCryptographicHash::hash(data, QCryptographicHash::Sha256);
    quint32 m = 0;
    for (int i = 0; i < qMin(4, hash.size()); i++) {
        m = (m << 8) | (uchar)hash[i];
    }
    m = m % publicKey.n;  // 与 sign() 保持一致

    return mPrime == m;
}

// ==================== RSA 密钥导入/导出 ====================
QByteArray RsaCrypto::keyToBytes(const RsaKey& key) {
    return key.toBytes();
}

RsaKey RsaCrypto::keyFromBytes(const QByteArray& data) {
    return RsaKey::fromBytes(data);
}

// ==================== RSA 加密/解密 (分块, 用于小数据) ====================
QByteArray RsaCrypto::rsaEncrypt(const QByteArray& data, const RsaKey& publicKey) {
    if (publicKey.isNull() || data.isEmpty()) return QByteArray();

    // 每块最多 3 字节 (24-bit < 32-bit modulus)
    QByteArray result;
    QDataStream out(&result, QIODevice::WriteOnly);
    out.setVersion(QDataStream::Qt_5_0);

    for (int i = 0; i < data.size(); i += 3) {
        quint32 block = 0;
        int blockSize = qMin(3, data.size() - i);
        for (int j = 0; j < blockSize; j++) {
            block = (block << 8) | (uchar)data[i + j];
        }
        quint64 encrypted = modPow(block, publicKey.e, publicKey.n);
        out << (quint32)encrypted;
    }
    return result;
}

QByteArray RsaCrypto::rsaDecrypt(const QByteArray& data, const RsaKey& privateKey) {
    if (privateKey.isNull() || privateKey.d == 0 || data.isEmpty() || data.size() % 4 != 0) return QByteArray();

    QByteArray result;
    QDataStream in(data);
    in.setVersion(QDataStream::Qt_5_0);

    while (!in.atEnd()) {
        quint32 cipher;
        in >> cipher;
        quint64 decrypted = modPow(cipher, privateKey.d, privateKey.n);
        // 输出 3 字节 (原始块)
        result.append((char)((decrypted >> 16) & 0xFF));
        result.append((char)((decrypted >> 8) & 0xFF));
        result.append((char)(decrypted & 0xFF));
    }
    return result;
}

// ==================== Hash ====================
QByteArray HashUtil::sha256(const QByteArray& data) {
    return QCryptographicHash::hash(data, QCryptographicHash::Sha256);
}
QString HashUtil::sha256Hex(const QString& input) {
    return QString(sha256(input.toUtf8()).toHex());
}
QByteArray HashUtil::hash24(const QByteArray& data) {
    QByteArray h = sha256(data);
    return h.left(24);
}
