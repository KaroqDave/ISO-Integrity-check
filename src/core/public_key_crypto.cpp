#include "core/public_key_crypto.h"

#include <QCryptographicHash>

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

namespace iso::crypto {
namespace {

// ---------------------------------------------------------------------------
// Unsigned integers of any size, as little-endian 32-bit limbs.
// ---------------------------------------------------------------------------

using Limbs = std::vector<std::uint32_t>;

QByteArray stripLeadingZeros(const QByteArray& value)
{
    qsizetype start = 0;
    while (start < value.size() && value.at(start) == '\0') {
        ++start;
    }
    return value.mid(start);
}

// `bytes` must fit in `limbCount` limbs.
Limbs limbsFromBigEndian(const QByteArray& bytes, size_t limbCount)
{
    Limbs limbs(limbCount, 0);
    const qsizetype size = bytes.size();
    for (qsizetype i = 0; i < size; ++i) {
        const auto byte = static_cast<std::uint32_t>(static_cast<unsigned char>(bytes.at(size - 1 - i)));
        limbs[static_cast<size_t>(i / 4)] |= byte << (8 * (i % 4));
    }
    return limbs;
}

Limbs limbsFromLittleEndian(const unsigned char* bytes, size_t byteCount, size_t limbCount)
{
    Limbs limbs(limbCount, 0);
    for (size_t i = 0; i < byteCount; ++i) {
        limbs[i / 4] |= static_cast<std::uint32_t>(bytes[i]) << (8 * (i % 4));
    }
    return limbs;
}

QByteArray limbsToBigEndian(const Limbs& limbs, qsizetype byteCount)
{
    QByteArray bytes(byteCount, '\0');
    for (qsizetype i = 0; i < byteCount; ++i) {
        const auto limb = static_cast<size_t>(i / 4);
        const std::uint32_t value = limb < limbs.size() ? limbs[limb] : 0;
        bytes[byteCount - 1 - i] = static_cast<char>((value >> (8 * (i % 4))) & 0xff);
    }
    return bytes;
}

// Both the same size.
int compareLimbs(const Limbs& a, const Limbs& b)
{
    for (size_t i = a.size(); i-- > 0;) {
        if (a[i] != b[i]) {
            return a[i] < b[i] ? -1 : 1;
        }
    }
    return 0;
}

// a -= b modulo 2^(32 * size); both the same size.
void subtractInPlace(Limbs& a, const Limbs& b)
{
    std::uint64_t borrow = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        const std::uint64_t subtrahend = static_cast<std::uint64_t>(b[i]) + borrow;
        const std::uint64_t minuend = a[i];
        a[i] = static_cast<std::uint32_t>(minuend - subtrahend);
        borrow = minuend < subtrahend ? 1 : 0;
    }
}

// Shifts left by one bit, shifting `lowBit` in. Returns the bit shifted out.
std::uint32_t shiftLeftInPlace(Limbs& value, std::uint32_t lowBit)
{
    std::uint32_t carry = lowBit;
    for (std::uint32_t& limb : value) {
        const std::uint32_t next = limb >> 31;
        limb = (limb << 1) | carry;
        carry = next;
    }
    return carry;
}

// Modular arithmetic in Montgomery form for an odd modulus n: multiplying a by
// b yields a * b / R mod n, R = 2^(32k), which needs no division.
class MontgomeryContext {
  public:
    explicit MontgomeryContext(const Limbs& modulus) : n_(modulus), k_(modulus.size())
    {
        // -n^-1 mod 2^32 by Newton's iteration. n is odd, so n * n = 1 mod 8
        // and every step doubles the bits that are right: 3, 6, 12, 24, 48.
        std::uint32_t inverse = n_[0];
        for (int i = 0; i < 4; ++i) {
            inverse *= 2u - n_[0] * inverse;
        }
        n0Inverse_ = 0u - inverse;

        // R^2 mod n, by doubling 1 modulo n 64k times.
        Limbs value(k_, 0);
        value[0] = 1;
        for (size_t i = 0; i < 64 * k_; ++i) {
            const std::uint32_t overflow = shiftLeftInPlace(value, 0);
            if (overflow != 0 || compareLimbs(value, n_) >= 0) {
                subtractInPlace(value, n_);
            }
        }
        rSquared_ = value;
    }

    // a * b / R mod n, for a and b below n (coarsely integrated operand
    // scanning: one interleaved multiply-and-reduce pass per limb of b).
    Limbs multiply(const Limbs& a, const Limbs& b) const
    {
        Limbs t(k_ + 2, 0);
        for (size_t i = 0; i < k_; ++i) {
            std::uint64_t carry = 0;
            for (size_t j = 0; j < k_; ++j) {
                const std::uint64_t sum =
                    static_cast<std::uint64_t>(t[j]) + static_cast<std::uint64_t>(a[j]) * b[i] + carry;
                t[j] = static_cast<std::uint32_t>(sum);
                carry = sum >> 32;
            }
            std::uint64_t sum = static_cast<std::uint64_t>(t[k_]) + carry;
            t[k_] = static_cast<std::uint32_t>(sum);
            t[k_ + 1] = static_cast<std::uint32_t>(sum >> 32);

            const std::uint32_t m = t[0] * n0Inverse_;
            sum = static_cast<std::uint64_t>(t[0]) + static_cast<std::uint64_t>(m) * n_[0];
            carry = sum >> 32;
            for (size_t j = 1; j < k_; ++j) {
                sum = static_cast<std::uint64_t>(t[j]) + static_cast<std::uint64_t>(m) * n_[j] + carry;
                t[j - 1] = static_cast<std::uint32_t>(sum);
                carry = sum >> 32;
            }
            sum = static_cast<std::uint64_t>(t[k_]) + carry;
            t[k_ - 1] = static_cast<std::uint32_t>(sum);
            t[k_] = t[k_ + 1] + static_cast<std::uint32_t>(sum >> 32);
        }

        // t < 2n here, in k + 1 limbs.
        Limbs result(t.begin(), t.begin() + static_cast<std::ptrdiff_t>(k_));
        if (t[k_] != 0 || compareLimbs(result, n_) >= 0) {
            subtractInPlace(result, n_);
        }
        return result;
    }

    // base^exponent mod n, for base below n and a big-endian exponent.
    Limbs power(const Limbs& base, const QByteArray& exponent) const
    {
        Limbs one(k_, 0);
        one[0] = 1;
        Limbs result = multiply(one, rSquared_);
        const Limbs montgomeryBase = multiply(base, rSquared_);
        for (const char byte : exponent) {
            for (int bit = 7; bit >= 0; --bit) {
                result = multiply(result, result);
                if (((static_cast<unsigned char>(byte) >> bit) & 1) != 0) {
                    result = multiply(result, montgomeryBase);
                }
            }
        }
        return multiply(result, one);
    }

  private:
    Limbs n_;
    size_t k_;
    std::uint32_t n0Inverse_ = 0;
    Limbs rSquared_;
};

// DER-encoded DigestInfo up to the digest itself (RFC 8017, section 9.2).
QByteArray digestInfoPrefix(DigestAlgorithm algorithm)
{
    switch (algorithm) {
    case DigestAlgorithm::Sha1:
        return QByteArray::fromHex("3021300906052b0e03021a05000414");
    case DigestAlgorithm::Sha224:
        return QByteArray::fromHex("302d300d06096086480165030402040500041c");
    case DigestAlgorithm::Sha256:
        return QByteArray::fromHex("3031300d060960864801650304020105000420");
    case DigestAlgorithm::Sha384:
        return QByteArray::fromHex("3041300d060960864801650304020205000430");
    case DigestAlgorithm::Sha512:
        return QByteArray::fromHex("3051300d060960864801650304020305000440");
    }
    return {};
}

qsizetype digestLength(DigestAlgorithm algorithm)
{
    switch (algorithm) {
    case DigestAlgorithm::Sha1:
        return 20;
    case DigestAlgorithm::Sha224:
        return 28;
    case DigestAlgorithm::Sha256:
        return 32;
    case DigestAlgorithm::Sha384:
        return 48;
    case DigestAlgorithm::Sha512:
        return 64;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Ed25519: field arithmetic modulo p = 2^255 - 19 in sixteen 16-bit limbs held
// in 64-bit integers, after TweetNaCl (public domain), and the twisted Edwards
// curve -x^2 + y^2 = 1 + d x^2 y^2 in extended coordinates (X : Y : Z : T).
// ---------------------------------------------------------------------------

using Fe = std::array<std::int64_t, 16>;
using Point = std::array<Fe, 4>;
using Bytes32 = std::array<unsigned char, 32>;

Fe feConstant(std::int64_t value)
{
    Fe result{};
    result[0] = value;
    return result;
}

void feCarry(Fe& o)
{
    for (int i = 0; i < 16; ++i) {
        o[i] += std::int64_t{1} << 16;
        const std::int64_t carry = o[i] >> 16;
        if (i < 15) {
            o[i + 1] += carry - 1;
        } else {
            o[0] += 38 * (carry - 1);
        }
        o[i] -= carry * 65536;
    }
}

void feSwap(Fe& p, Fe& q, int bit)
{
    const std::int64_t mask = -static_cast<std::int64_t>(bit);
    for (int i = 0; i < 16; ++i) {
        const std::int64_t t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

// The canonical encoding: fully reduced below p, little-endian.
Bytes32 fePack(const Fe& value)
{
    Fe t = value;
    feCarry(t);
    feCarry(t);
    feCarry(t);
    Fe m{};
    for (int pass = 0; pass < 2; ++pass) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        const int borrow = static_cast<int>((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        feSwap(t, m, 1 - borrow);
    }
    Bytes32 out{};
    for (int i = 0; i < 16; ++i) {
        out[static_cast<size_t>(2 * i)] = static_cast<unsigned char>(t[i] & 0xff);
        out[static_cast<size_t>(2 * i + 1)] = static_cast<unsigned char>((t[i] >> 8) & 0xff);
    }
    return out;
}

bool feEqual(const Fe& a, const Fe& b)
{
    return fePack(a) == fePack(b);
}

int feParity(const Fe& a)
{
    return fePack(a)[0] & 1;
}

// Ignores the top bit, which in a point encoding is the sign of x.
Fe feUnpack(const unsigned char* bytes)
{
    Fe o{};
    for (int i = 0; i < 16; ++i) {
        o[i] = bytes[2 * i] + (static_cast<std::int64_t>(bytes[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
    return o;
}

Fe feAdd(const Fe& a, const Fe& b)
{
    Fe o{};
    for (int i = 0; i < 16; ++i) {
        o[i] = a[i] + b[i];
    }
    return o;
}

Fe feSub(const Fe& a, const Fe& b)
{
    Fe o{};
    for (int i = 0; i < 16; ++i) {
        o[i] = a[i] - b[i];
    }
    return o;
}

Fe feMul(const Fe& a, const Fe& b)
{
    std::array<std::int64_t, 31> t{};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[static_cast<size_t>(i + j)] += a[i] * b[j];
        }
    }
    // 2^256 = 38 mod p.
    for (int i = 0; i < 15; ++i) {
        t[static_cast<size_t>(i)] += 38 * t[static_cast<size_t>(i + 16)];
    }
    Fe o{};
    for (int i = 0; i < 16; ++i) {
        o[i] = t[static_cast<size_t>(i)];
    }
    feCarry(o);
    feCarry(o);
    return o;
}

// An exponent of up to 256 bits, little-endian, written as a 32-byte constant
// whose low byte, middle bytes and top byte differ: every exponent this file
// needs is p - c for a small c, shifted.
Bytes32 exponentBytes(unsigned char low, unsigned char middle, unsigned char high)
{
    Bytes32 bytes{};
    bytes.fill(middle);
    bytes[0] = low;
    bytes[31] = high;
    return bytes;
}

Fe fePower(const Fe& base, const Bytes32& exponent)
{
    Fe result = feConstant(1);
    for (int bit = 255; bit >= 0; --bit) {
        result = feMul(result, result);
        if (((exponent[static_cast<size_t>(bit / 8)] >> (bit % 8)) & 1) != 0) {
            result = feMul(result, base);
        }
    }
    return result;
}

Fe feInvert(const Fe& value)
{
    // value^(p - 2), p - 2 = 2^255 - 21.
    static const Bytes32 exponent = exponentBytes(0xeb, 0xff, 0x7f);
    return fePower(value, exponent);
}

struct CurveConstants {
    Fe d;
    Fe d2;
    Fe sqrtMinusOne;
    Point base;
};

// Decodes a point and negates it, as verification needs -A rather than A.
// Fails on an encoding that is not canonical or not on the curve.
bool decodeNegatedPoint(Point& r, const unsigned char* bytes, const Fe& d, const Fe& sqrtMinusOne)
{
    Bytes32 yBytes{};
    std::copy(bytes, bytes + 32, yBytes.begin());
    yBytes[31] &= 0x7f;

    const Fe one = feConstant(1);
    r[2] = one;
    r[1] = feUnpack(bytes);
    if (fePack(r[1]) != yBytes) {
        return false; // y >= p
    }

    // x^2 = (y^2 - 1) / (d y^2 + 1) = num / den. Its root candidate is
    // num den^3 (num den^7)^((p - 5) / 8); multiplying by sqrt(-1) fixes the
    // root when the candidate squares to -num / den instead.
    static const Bytes32 rootExponent = exponentBytes(0xfd, 0xff, 0x0f); // (p - 5) / 8 = 2^252 - 3
    Fe num = feMul(r[1], r[1]);
    Fe den = feMul(num, d);
    num = feSub(num, one);
    den = feAdd(one, den);

    const Fe den2 = feMul(den, den);
    const Fe den4 = feMul(den2, den2);
    const Fe den6 = feMul(den4, den2);
    Fe t = feMul(feMul(den6, num), den);
    t = fePower(t, rootExponent);
    t = feMul(feMul(feMul(t, num), den), den);
    r[0] = feMul(t, den);

    if (!feEqual(feMul(feMul(r[0], r[0]), den), num)) {
        r[0] = feMul(r[0], sqrtMinusOne);
    }
    if (!feEqual(feMul(feMul(r[0], r[0]), den), num)) {
        return false; // not on the curve
    }

    const int sign = bytes[31] >> 7;
    if (sign == 1 && fePack(r[0]) == Bytes32{}) {
        return false; // x = 0 has no negative to encode
    }
    if (feParity(r[0]) == sign) {
        r[0] = feSub(Fe{}, r[0]);
    }
    r[3] = feMul(r[0], r[1]);
    return true;
}

CurveConstants makeCurveConstants()
{
    CurveConstants constants;
    // d = -121665 / 121666, sqrt(-1) = 2^((p - 1) / 4).
    constants.d = feSub(Fe{}, feMul(feConstant(121665), feInvert(feConstant(121666))));
    constants.d2 = feAdd(constants.d, constants.d);
    static const Bytes32 quarterExponent = exponentBytes(0xfb, 0xff, 0x1f); // (p - 1) / 4 = 2^253 - 5
    constants.sqrtMinusOne = fePower(feConstant(2), quarterExponent);

    // The base point is the one with y = 4/5 and an even x, encoded 0x58 0x66...
    Bytes32 encoded{};
    encoded.fill(0x66);
    encoded[0] = 0x58;
    Point negatedBase{};
    decodeNegatedPoint(negatedBase, encoded.data(), constants.d, constants.sqrtMinusOne);
    constants.base = negatedBase;
    constants.base[0] = feSub(Fe{}, negatedBase[0]);
    constants.base[3] = feSub(Fe{}, negatedBase[3]);
    return constants;
}

const CurveConstants& curveConstants()
{
    static const CurveConstants constants = makeCurveConstants();
    return constants;
}

// p += q. Safe when p and q are the same point.
void pointAdd(Point& p, const Point& q, const CurveConstants& curve)
{
    const Fe a = feMul(feSub(p[1], p[0]), feSub(q[1], q[0]));
    const Fe b = feMul(feAdd(p[0], p[1]), feAdd(q[0], q[1]));
    const Fe c = feMul(feMul(p[3], q[3]), curve.d2);
    Fe d = feMul(p[2], q[2]);
    d = feAdd(d, d);
    const Fe e = feSub(b, a);
    const Fe f = feSub(d, c);
    const Fe g = feAdd(d, c);
    const Fe h = feAdd(b, a);
    p[0] = feMul(e, f);
    p[1] = feMul(h, g);
    p[2] = feMul(g, f);
    p[3] = feMul(e, h);
}

void pointSwap(Point& p, Point& q, int bit)
{
    for (size_t i = 0; i < 4; ++i) {
        feSwap(p[i], q[i], bit);
    }
}

Point scalarMultiply(Point q, const Bytes32& scalar, const CurveConstants& curve)
{
    Point p{Fe{}, feConstant(1), feConstant(1), Fe{}};
    for (int i = 255; i >= 0; --i) {
        const int bit = (scalar[static_cast<size_t>(i / 8)] >> (i & 7)) & 1;
        pointSwap(p, q, bit);
        pointAdd(q, p, curve);
        pointAdd(p, p, curve);
        pointSwap(p, q, bit);
    }
    return p;
}

Bytes32 pointPack(const Point& p)
{
    const Fe zInverse = feInvert(p[2]);
    const Fe x = feMul(p[0], zInverse);
    const Fe y = feMul(p[1], zInverse);
    Bytes32 out = fePack(y);
    out[31] ^= static_cast<unsigned char>(feParity(x) << 7);
    return out;
}

// The order of the base point, L = 2^252 + 27742317777372353535851937790883648493.
const Limbs& groupOrder()
{
    static const Limbs order =
        limbsFromBigEndian(QByteArray::fromHex("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"), 8);
    return order;
}

// A little-endian integer of any length, reduced modulo L by long division.
Bytes32 reduceModuloOrder(const QByteArray& littleEndian)
{
    const Limbs& order = groupOrder();
    // The remainder stays below L < 2^253, so doubling it fits in 8 limbs.
    Limbs remainder(8, 0);
    for (qsizetype byte = littleEndian.size(); byte-- > 0;) {
        const auto value = static_cast<unsigned char>(littleEndian.at(byte));
        for (int bit = 7; bit >= 0; --bit) {
            shiftLeftInPlace(remainder, (value >> bit) & 1u);
            if (compareLimbs(remainder, order) >= 0) {
                subtractInPlace(remainder, order);
            }
        }
    }
    Bytes32 out{};
    for (size_t i = 0; i < 32; ++i) {
        out[i] = static_cast<unsigned char>((remainder[i / 4] >> (8 * (i % 4))) & 0xff);
    }
    return out;
}

} // namespace

int rsaModulusBits(const QByteArray& modulus)
{
    const QByteArray stripped = stripLeadingZeros(modulus);
    if (stripped.isEmpty()) {
        return 0;
    }
    int bits = static_cast<int>(stripped.size() - 1) * 8;
    for (auto top = static_cast<unsigned char>(stripped.at(0)); top != 0; top >>= 1) {
        ++bits;
    }
    return bits;
}

bool verifyRsaPkcs1(
    const QByteArray& modulus,
    const QByteArray& exponent,
    const QByteArray& signature,
    DigestAlgorithm algorithm,
    const QByteArray& digest)
{
    const QByteArray n = stripLeadingZeros(modulus);
    const QByteArray e = stripLeadingZeros(exponent);
    const QByteArray s = stripLeadingZeros(signature);
    // Bounds that keep the arithmetic sane; which sizes are strong enough to
    // trust is the caller's policy.
    if (n.size() < 64 || n.size() > 2048 || e.isEmpty() || e.size() > n.size() || s.size() > n.size()) {
        return false;
    }
    if ((static_cast<unsigned char>(n.back()) & 1) == 0 || digest.size() != digestLength(algorithm)) {
        return false;
    }

    // EM = 0x00 0x01 PS 0x00 T, where T is the DigestInfo and PS is 0xff bytes.
    const qsizetype k = n.size();
    const QByteArray t = digestInfoPrefix(algorithm) + digest;
    if (k < t.size() + 11) {
        return false;
    }
    QByteArray expected;
    expected.reserve(k);
    expected.append('\x00');
    expected.append('\x01');
    expected.append(QByteArray(k - t.size() - 3, '\xff'));
    expected.append('\x00');
    expected.append(t);

    const auto limbCount = static_cast<size_t>((k + 3) / 4);
    const Limbs nLimbs = limbsFromBigEndian(n, limbCount);
    const Limbs sLimbs = limbsFromBigEndian(s, limbCount);
    if (compareLimbs(sLimbs, nLimbs) >= 0) {
        return false;
    }

    const MontgomeryContext context(nLimbs);
    return limbsToBigEndian(context.power(sLimbs, e), k) == expected;
}

bool verifyEd25519(const QByteArray& publicKey, const QByteArray& signature, const QByteArray& message)
{
    if (publicKey.size() != 32 || signature.size() != 64) {
        return false;
    }
    const CurveConstants& curve = curveConstants();

    Point negatedKey{};
    if (!decodeNegatedPoint(
            negatedKey, reinterpret_cast<const unsigned char*>(publicKey.constData()), curve.d, curve.sqrtMinusOne)) {
        return false;
    }

    const auto* sBytes = reinterpret_cast<const unsigned char*>(signature.constData()) + 32;
    if (compareLimbs(limbsFromLittleEndian(sBytes, 32, 8), groupOrder()) >= 0) {
        return false; // S >= L: malleated
    }
    Bytes32 s{};
    std::copy(sBytes, sBytes + 32, s.begin());

    // Accept when [S]B - [k]A = R, k = SHA-512(R || A || M) mod L.
    QCryptographicHash hash(QCryptographicHash::Sha512);
    hash.addData(QByteArrayView(signature).first(32));
    hash.addData(publicKey);
    hash.addData(message);
    const Bytes32 k = reduceModuloOrder(hash.result());

    Point check = scalarMultiply(negatedKey, k, curve);
    pointAdd(check, scalarMultiply(curve.base, s, curve), curve);
    const Bytes32 encoded = pointPack(check);
    return std::equal(encoded.begin(), encoded.end(), reinterpret_cast<const unsigned char*>(signature.constData()));
}

} // namespace iso::crypto
