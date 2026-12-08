#include "core/checksum.h"
#include "core/verifier.h"

#include <QCryptographicHash>
#include <QCoreApplication>
#include <QFile>
#include <QTemporaryDir>
#include <QtTest>

using namespace iso;

class ChecksumTests : public QObject {
    Q_OBJECT

  private slots:
    void calculatesAllSupportedAlgorithms();
    void expectedHashIsCaseInsensitiveAndTrimmed();
    void invalidChecksumLengthRejected();
    void invalidChecksumCharactersRejected();
    void mismatchPositionsIncludeAllDifferences();
    void mismatchSummaryListsDifferences();
    void sha1ValidationUses40HexCharacters();
    void plainSha256FileIsParsed();
    void gnuStyleLineWithFilenameIsParsed();
    void gnuBinaryMarkerFilenameIsParsed();
    void matchingIsoFilenameWinsOverFirstSupportedHash();
    void exactIsoFilenameWinsOverPartialFilenameMatch();
    void firstSupportedHashUsedWithoutFilenameMatch();
    void unsupportedOrMalformedFileIsRejected();
    void loadChecksumFileReadsAndParsesFile();
    void loadChecksumFileRejectsOversizedFiles();
    void bsdStyleLineWithFilenameIsParsed();
    void matchingBsdStyleFilenameWinsOverFirstSupportedHash();
    void checksumFileWithBomAndCrlfIsParsed();
    void uppercaseChecksumIsNormalizedToLowercase();
    void commentAndBlankLinesAreSkipped();
    void blake2ChecksumFileIsNotMistakenForSha512();
    void labelledUnsupportedLineIsNotMistakenForSupportedType();
    void digestsSectionHeadersIdentifyAlgorithms();
    void unsupportedEntryForIsoIsReportedByName();
    void labelContradictingLengthIsSkipped();
    void strongAlgorithmPreferredAmongEntriesForSameFile();
    void entryMatchReportsHowTheEntryWasChosen();
    void openSslDgstLineIsParsed();
    void filenameFollowedByColonIsParsed();
    void extractChecksumAcceptsCommonPastedForms();
    void extractChecksumRejectsUnsupportedAlgorithm();
    void checksumAndImageFileNamesAreRecognised();
    void hashNamesAreCanonicalised();
    void sharedChecksumLengthListsEveryAlgorithm();
    void untaggedSha512LengthKeepsBlake2bAsAlternative();
    void bsdTagNamesTheAlgorithm();
    void prefixTagNamesTheAlgorithm();
    void unsupportedTagIsSkippedNotGuessed();
    void checksumFileNameSettlesSharedLength();
    void selectedEntryReportsWhetherItsFilenameMatched();
    void extractChecksumHandlesPastedText();
    void findEntryMatchingHashesRecognisesRenamedFile();
};

class VerifierTests : public QObject {
    Q_OBJECT

  private slots:
    void mismatchIsReported();
    void missingChecksumGeneratesHash();
    void missingFileIsReported();
    void parsedChecksumCanVerifyMatch();
    void parsedChecksumCanVerifyMismatch();
    void cancellationStopsVerification();
    void cancellationMidRunStopsParallelDigests();
    void unbufferedReadsMatchBufferedDigest();
    void unbufferedReadsHandleSmallAndEmptyFiles();
    void multiChunkFileHashMatchesReference();
    void emptyFileHashesToTheEmptyDigest();
    void directoryPathIsReportedAsError();
    void singlePassComputesEveryRequestedAlgorithm();
    void singlePassAgreesWithSequentialHashingAcrossChunks();
    void duplicateAlgorithmsAreCollapsed();
    void unsupportedAlgorithmInListIsRejected();
    void emptyAlgorithmListIsRejected();
    void alsoComputeReturnsExtraHashesWithoutAffectingTheVerdict();
    void singlePassReportsProgressOncePerChunk();
    void blake2bMatchesReferenceAcrossChunks();
    void acceptedAlternativeCanMatch();
    void mismatchAgainstAlternativesNamesThemAll();
    void alternativeOfAnotherLengthIsIgnored();
    void compareChecksumMatchesVerifyChecksum();
    void renamedDownloadIsReconciledWithItsListing();
    void namedEntryMismatchNotesTheEntryThatMatches();
    void fileChangedDuringReadIsReported();
};

void ChecksumTests::calculatesAllSupportedAlgorithms()
{
    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());

    const QString filePath = tempDir.path() + QStringLiteral("/sample.iso");
    QFile file(filePath);
    QVERIFY(file.open(QIODevice::WriteOnly));
    const QByteArray data = "iso integrity test data";
    QVERIFY(file.write(data) == data.size());
    file.close();

    QCryptographicHash sha256(QCryptographicHash::Sha256);
    sha256.addData(data);
    QCryptographicHash sha512(QCryptographicHash::Sha512);
    sha512.addData(data);
    QCryptographicHash sha1(QCryptographicHash::Sha1);
    sha1.addData(data);
    QCryptographicHash md5(QCryptographicHash::Md5);
    md5.addData(data);

    QCOMPARE(calculateFileHash(filePath, QStringLiteral("SHA256")), QString::fromLatin1(sha256.result().toHex()));
    QCOMPARE(calculateFileHash(filePath, QStringLiteral("SHA512")), QString::fromLatin1(sha512.result().toHex()));
    QCOMPARE(calculateFileHash(filePath, QStringLiteral("SHA1")), QString::fromLatin1(sha1.result().toHex()));
    QCOMPARE(calculateFileHash(filePath, QStringLiteral("MD5")), QString::fromLatin1(md5.result().toHex()));
}

void ChecksumTests::expectedHashIsCaseInsensitiveAndTrimmed()
{
    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());

    const QString filePath = tempDir.path() + QStringLiteral("/sample.iso");
    QFile file(filePath);
    QVERIFY(file.open(QIODevice::WriteOnly));
    const QByteArray data = "iso integrity test data";
    QVERIFY(file.write(data) == data.size());
    file.close();

    const QString expected =
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex()).toUpper();

    const auto result = verifyChecksum(filePath, QStringLiteral("  %1\n").arg(expected), QStringLiteral("SHA256"));
    QCOMPARE(result.status, VerificationStatus::Match);
    QVERIFY(result.matches.has_value());
    QVERIFY(*result.matches);
}

void ChecksumTests::invalidChecksumLengthRejected()
{
    const auto error = validateExpectedChecksum(QStringLiteral("abc"), QStringLiteral("SHA256"));
    QVERIFY(error.has_value());
    QVERIFY(error->contains(QStringLiteral("64 hexadecimal characters")));
}

void ChecksumTests::invalidChecksumCharactersRejected()
{
    const auto error = validateExpectedChecksum(QString(64, QLatin1Char('g')), QStringLiteral("SHA256"));
    QVERIFY(error.has_value());
    QVERIFY(error->contains(QStringLiteral("hexadecimal")));
}

void ChecksumTests::mismatchPositionsIncludeAllDifferences()
{
    const auto positions = checksumMismatchPositions(QStringLiteral("  aabbccdd\n"), QStringLiteral("aab0cceeff"));

    QCOMPARE(positions, QList<qsizetype>({3, 6, 7, 8, 9}));
}

void ChecksumTests::mismatchSummaryListsDifferences()
{
    const auto summary = formatChecksumMismatchSummary(QList<qsizetype>({0, 2, 4}), 2);

    QCOMPARE(summary, QStringLiteral("3 differences at characters 1, 3 and 1 more (1-based)."));
}

void ChecksumTests::sha1ValidationUses40HexCharacters()
{
    const auto error = validateExpectedChecksum(QString(39, QLatin1Char('a')), QStringLiteral("SHA1"));
    QVERIFY(error.has_value());
    QVERIFY(error->contains(QStringLiteral("40 hexadecimal characters")));
}

void ChecksumTests::plainSha256FileIsParsed()
{
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/sample.iso");
    QFile iso(isoPath);
    QVERIFY(iso.open(QIODevice::WriteOnly));
    const QByteArray data = "iso integrity test data";
    QVERIFY(iso.write(data) == data.size());
    iso.close();

    const QString checksum = QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex());
    const auto parsed = parseChecksumText(checksum, isoPath);

    QCOMPARE(parsed.algorithm, QStringLiteral("SHA256"));
    QCOMPARE(parsed.checksum, checksum);
    QCOMPARE(parsed.lineNumber, 1);
}

void ChecksumTests::gnuStyleLineWithFilenameIsParsed()
{
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/sample.iso");
    QFile iso(isoPath);
    QVERIFY(iso.open(QIODevice::WriteOnly));
    const QByteArray data = "iso integrity test data";
    QVERIFY(iso.write(data) == data.size());
    iso.close();

    const QString checksum = QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha512).toHex());
    const auto parsed = parseChecksumText(QStringLiteral("%1  sample.iso").arg(checksum), isoPath);

    QCOMPARE(parsed.algorithm, QStringLiteral("SHA512"));
    QCOMPARE(parsed.checksum, checksum);
    QCOMPARE(parsed.filename, QStringLiteral("sample.iso"));
}

void ChecksumTests::gnuBinaryMarkerFilenameIsParsed()
{
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/sample.iso");
    QFile iso(isoPath);
    QVERIFY(iso.open(QIODevice::WriteOnly));
    const QByteArray data = "iso integrity test data";
    QVERIFY(iso.write(data) == data.size());
    iso.close();

    const QString checksum = QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Md5).toHex());
    const auto parsed = parseChecksumText(QStringLiteral("%1 *sample.iso").arg(checksum), isoPath);

    QCOMPARE(parsed.algorithm, QStringLiteral("MD5"));
    QCOMPARE(parsed.filename, QStringLiteral("sample.iso"));
}

void ChecksumTests::matchingIsoFilenameWinsOverFirstSupportedHash()
{
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/sample.iso");
    QFile iso(isoPath);
    QVERIFY(iso.open(QIODevice::WriteOnly));
    const QByteArray data = "iso integrity test data";
    QVERIFY(iso.write(data) == data.size());
    iso.close();

    const QString matchingHash =
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex());
    const QString text =
        QStringLiteral("%1  other.iso\n%2  sample.iso\n").arg(QString(64, QLatin1Char('0')), matchingHash);
    const auto parsed = parseChecksumText(text, isoPath);

    QCOMPARE(parsed.checksum, matchingHash);
    QCOMPARE(parsed.filename, QStringLiteral("sample.iso"));
}

void ChecksumTests::exactIsoFilenameWinsOverPartialFilenameMatch()
{
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/sample.iso");
    QFile iso(isoPath);
    QVERIFY(iso.open(QIODevice::WriteOnly));
    const QByteArray data = "iso integrity test data";
    QVERIFY(iso.write(data) == data.size());
    iso.close();

    const QString matchingHash =
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex());
    const QString text =
        QStringLiteral("%1  sample.iso.zsync\n%2  sample.iso\n").arg(QString(64, QLatin1Char('0')), matchingHash);
    const auto parsed = parseChecksumText(text, isoPath);

    QCOMPARE(parsed.checksum, matchingHash);
    QCOMPARE(parsed.filename, QStringLiteral("sample.iso"));
}

void ChecksumTests::firstSupportedHashUsedWithoutFilenameMatch()
{
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/sample.iso");
    const QString firstHash = QString(40, QLatin1Char('1'));
    const QString secondHash = QString(64, QLatin1Char('2'));
    const QString text = QStringLiteral("%1  other.iso\n%2  another.iso\n").arg(firstHash, secondHash);

    const auto parsed = parseChecksumText(text, isoPath);
    QCOMPARE(parsed.algorithm, QStringLiteral("SHA1"));
    QCOMPARE(parsed.checksum, firstHash);
}

void ChecksumTests::unsupportedOrMalformedFileIsRejected()
{
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/sample.iso");

    bool threw = false;
    try {
        parseChecksumText(QStringLiteral("not a checksum\nalso not a checksum"), isoPath);
    } catch (const std::exception&) {
        threw = true;
    }
    QVERIFY(threw);
}

void ChecksumTests::loadChecksumFileReadsAndParsesFile()
{
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/sample.iso");
    QFile iso(isoPath);
    QVERIFY(iso.open(QIODevice::WriteOnly));
    const QByteArray data = "iso integrity test data";
    QVERIFY(iso.write(data) == data.size());
    iso.close();

    const QString checksum = QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha1).toHex());
    const QString checksumFilePath = tempDir.path() + QStringLiteral("/sample.sha1");
    QFile checksumFile(checksumFilePath);
    QVERIFY(checksumFile.open(QIODevice::WriteOnly | QIODevice::Text));
    QVERIFY(checksumFile.write(QStringLiteral("%1  sample.iso\n").arg(checksum).toUtf8()) > 0);
    checksumFile.close();

    const auto parsed = loadChecksumFile(checksumFilePath, isoPath);
    QCOMPARE(parsed.algorithm, QStringLiteral("SHA1"));
    QCOMPARE(parsed.checksum, checksum);
}

void ChecksumTests::loadChecksumFileRejectsOversizedFiles()
{
    QTemporaryDir tempDir;
    const QString checksumFilePath = tempDir.path() + QStringLiteral("/large.sha256");
    QFile checksumFile(checksumFilePath);
    QVERIFY(checksumFile.open(QIODevice::WriteOnly | QIODevice::Text));
    QVERIFY(checksumFile.write(QString(64, QLatin1Char('0')).toUtf8()) > 0);
    checksumFile.close();

    bool threw = false;
    try {
        loadChecksumFile(checksumFilePath, {}, 32);
    } catch (const std::exception& error) {
        threw = true;
        QVERIFY(QString::fromUtf8(error.what()).contains(QStringLiteral("too large")));
    }
    QVERIFY(threw);
}

void ChecksumTests::bsdStyleLineWithFilenameIsParsed()
{
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/sample.iso");
    QFile iso(isoPath);
    QVERIFY(iso.open(QIODevice::WriteOnly));
    const QByteArray data = "iso integrity test data";
    QVERIFY(iso.write(data) == data.size());
    iso.close();

    const QString checksum = QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex());
    const auto parsed = parseChecksumText(QStringLiteral("SHA256 (sample.iso) = %1").arg(checksum), isoPath);

    QCOMPARE(parsed.algorithm, QStringLiteral("SHA256"));
    QCOMPARE(parsed.checksum, checksum);
    QCOMPARE(parsed.filename, QStringLiteral("sample.iso"));
}

void ChecksumTests::matchingBsdStyleFilenameWinsOverFirstSupportedHash()
{
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/sample.iso");
    QFile iso(isoPath);
    QVERIFY(iso.open(QIODevice::WriteOnly));
    const QByteArray data = "iso integrity test data";
    QVERIFY(iso.write(data) == data.size());
    iso.close();

    const QString matchingHash =
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha512).toHex());
    const QString text = QStringLiteral("SHA256 (other.iso) = %1\nSHA512 (sample.iso) = %2\n")
                             .arg(QString(64, QLatin1Char('0')), matchingHash);
    const auto parsed = parseChecksumText(text, isoPath);

    QCOMPARE(parsed.algorithm, QStringLiteral("SHA512"));
    QCOMPARE(parsed.checksum, matchingHash);
    QCOMPARE(parsed.filename, QStringLiteral("sample.iso"));
}

void ChecksumTests::checksumFileWithBomAndCrlfIsParsed()
{
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/sample.iso");
    const QString checksum = QString(64, QLatin1Char('a'));

    const QString checksumFilePath = tempDir.path() + QStringLiteral("/sample.sha256");
    QFile checksumFile(checksumFilePath);
    QVERIFY(checksumFile.open(QIODevice::WriteOnly));
    QByteArray contents("\xEF\xBB\xBF", 3);
    contents += QStringLiteral("%1  sample.iso\r\n").arg(checksum).toUtf8();
    QVERIFY(checksumFile.write(contents) == contents.size());
    checksumFile.close();

    const auto parsed = loadChecksumFile(checksumFilePath, isoPath);
    QCOMPARE(parsed.algorithm, QStringLiteral("SHA256"));
    QCOMPARE(parsed.checksum, checksum);
    QCOMPARE(parsed.filename, QStringLiteral("sample.iso"));
}

void ChecksumTests::uppercaseChecksumIsNormalizedToLowercase()
{
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/sample.iso");
    const QString upperChecksum = QString(64, QLatin1Char('A'));

    const auto parsed = parseChecksumText(QStringLiteral("%1  sample.iso").arg(upperChecksum), isoPath);
    QCOMPARE(parsed.checksum, upperChecksum.toLower());
}

void ChecksumTests::commentAndBlankLinesAreSkipped()
{
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/sample.iso");
    const QString checksum = QString(64, QLatin1Char('b'));
    const QString text =
        QStringLiteral("# generated by sha256sum\n\n; another comment\n%1  sample.iso\n").arg(checksum);

    const auto parsed = parseChecksumText(text, isoPath);
    QCOMPARE(parsed.checksum, checksum);
    QCOMPARE(parsed.lineNumber, 4);
}

namespace {

QString writeTextFile(const QTemporaryDir& dir, const QString& name, const QString& contents)
{
    const QString path = dir.path() + QLatin1Char('/') + name;
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly) || file.write(contents.toUtf8()) < 0) {
        return {};
    }
    return path;
}

// Runs fn and returns the message of the std::exception it throws, or an empty
// string when it does not throw.
template <typename Fn>
QString thrownMessage(Fn&& fn)
{
    try {
        fn();
    } catch (const std::exception& error) {
        return QString::fromUtf8(error.what());
    }
    return {};
}

} // namespace

void ChecksumTests::blake2ChecksumFileIsNotMistakenForSha512()
{
    // Arch Linux publishes b2sums.txt next to sha256sums.txt. Its unlabelled
    // 128-character lines are BLAKE2b, and reading them as SHA512 would report
    // a perfectly good download as corrupt.
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/archlinux-x86_64.iso");
    const QString path = writeTextFile(
        tempDir,
        QStringLiteral("b2sums.txt"),
        QStringLiteral("%1  archlinux-x86_64.iso\n").arg(QString(128, QLatin1Char('c'))));
    QVERIFY(!path.isEmpty());

    const auto blake2b = loadChecksumFile(path, isoPath);
    QCOMPARE(blake2b.algorithm, QStringLiteral("BLAKE2b"));
    QVERIFY(blake2b.alternatives.isEmpty());
    QCOMPARE(blake2b.entryMatch, EntryMatch::MatchesIso);

    // Under a neutral name nothing says which it is, so both are kept.
    const QString neutralPath = writeTextFile(
        tempDir,
        QStringLiteral("checksums.txt"),
        QStringLiteral("%1  archlinux-x86_64.iso\n").arg(QString(128, QLatin1Char('c'))));
    const auto neutral = loadChecksumFile(neutralPath, isoPath);
    QCOMPARE(neutral.algorithm, QStringLiteral("SHA512"));
    QCOMPARE(neutral.alternatives, QStringList{QStringLiteral("BLAKE2b")});
}

void ChecksumTests::labelledUnsupportedLineIsNotMistakenForSupportedType()
{
    // Both as long as SHA256, and neither one.
    const QString blake2Line = QStringLiteral("BLAKE2b-256 (sample.iso) = %1").arg(QString(64, QLatin1Char('d')));
    QVERIFY(!parseChecksumLine(blake2Line, 1).has_value());

    const QString sha3Line = QStringLiteral("SHA3-256 (sample.iso) = %1").arg(QString(64, QLatin1Char('e')));
    QVERIFY(!parseChecksumLine(sha3Line, 1).has_value());

    const QString message = thrownMessage([&]() { parseChecksumText(blake2Line + QLatin1Char('\n') + sha3Line); });
    QVERIFY2(message.contains(QStringLiteral("BLAKE2B-256")), qPrintable(message));
    QVERIFY(message.contains(QStringLiteral("SHA3-256")));

    // SHA384 has a length no supported type shares; it is still named.
    const QString sha384Message = thrownMessage(
        [&]() { parseChecksumText(QStringLiteral("SHA384 (x.iso) = %1").arg(QString(96, QLatin1Char('f')))); });
    QVERIFY2(sha384Message.contains(QStringLiteral("SHA384")), qPrintable(sha384Message));
}

void ChecksumTests::digestsSectionHeadersIdentifyAlgorithms()
{
    // Gentoo's .DIGESTS layout: every file twice, BLAKE2b first, both 128 long.
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/install-amd64-minimal.iso");
    const QString blake2 = QString(128, QLatin1Char('a'));
    const QString sha512 = QString(128, QLatin1Char('b'));
    const QString text = QStringLiteral("# BLAKE2B HASH\n"
                                        "%1  install-amd64-minimal.iso\n"
                                        "# SHA512 HASH\n"
                                        "%2  install-amd64-minimal.iso\n"
                                        "# BLAKE2B HASH\n"
                                        "%1  install-amd64-minimal.iso.CONTENTS.gz\n")
                             .arg(blake2, sha512);

    // Both are strong, so the first listed for the ISO is used, with no
    // second reading left open.
    const auto parsed = parseChecksumText(text, isoPath);
    QCOMPARE(parsed.algorithm, QStringLiteral("BLAKE2b"));
    QCOMPARE(parsed.checksum, blake2);
    QCOMPARE(parsed.lineNumber, 2);
    QVERIFY(parsed.alternatives.isEmpty());

    const QList<ParsedChecksum> entries = parseChecksumEntries(text);
    QCOMPARE(entries.size(), 3);
    QCOMPARE(entries.at(1).algorithm, QStringLiteral("SHA512"));
    QVERIFY(entries.at(1).alternatives.isEmpty());
    QCOMPARE(entries.at(2).algorithm, QStringLiteral("BLAKE2b"));

    // An ordinary one-word comment is not taken for a header.
    const QString commented = QStringLiteral("# Ubuntu\n%1  sample.iso\n").arg(QString(64, QLatin1Char('1')));
    QCOMPARE(parseChecksumText(commented).algorithm, QStringLiteral("SHA256"));
}

void ChecksumTests::unsupportedEntryForIsoIsReportedByName()
{
    // Falling back to another file's SHA256 would end in a mismatch that hides
    // the real problem: this ISO's only checksum is one we cannot compute.
    QTemporaryDir tempDir;
    const QString isoPath = tempDir.path() + QStringLiteral("/sample.iso");
    const QString text = QStringLiteral("SHA3-256 (sample.iso) = %1\nSHA256 (other.iso) = %2\n")
                             .arg(QString(64, QLatin1Char('a')), QString(64, QLatin1Char('b')));

    const QString message = thrownMessage([&]() { parseChecksumText(text, isoPath); });
    QVERIFY2(message.contains(QStringLiteral("sample.iso")), qPrintable(message));
    QVERIFY(message.contains(QStringLiteral("SHA3-256")));
}

void ChecksumTests::labelContradictingLengthIsSkipped()
{
    const QString checksum = QString(64, QLatin1Char('2'));
    const QString text =
        QStringLiteral("SHA256 (sample.iso) = %1\n%2  sample.iso\n").arg(QString(128, QLatin1Char('1')), checksum);

    const auto parsed = parseChecksumText(text, QStringLiteral("/downloads/sample.iso"));
    QCOMPARE(parsed.algorithm, QStringLiteral("SHA256"));
    QCOMPARE(parsed.checksum, checksum);
    QCOMPARE(parsed.lineNumber, 2);
}

void ChecksumTests::strongAlgorithmPreferredAmongEntriesForSameFile()
{
    // Some checksum files list an image's MD5 and SHA1 ahead of SHA256 and SHA512.
    const QString sha256 = QString(64, QLatin1Char('3'));
    const QString text =
        QStringLiteral("%1 *sample.iso\n%2 *sample.iso\n%3 *sample.iso\n%4 *sample.iso\n")
            .arg(QString(32, QLatin1Char('1')), QString(40, QLatin1Char('2')), sha256, QString(128, QLatin1Char('4')));

    const auto matched = parseChecksumText(text, QStringLiteral("/downloads/sample.iso"));
    QCOMPARE(matched.algorithm, QStringLiteral("SHA256"));
    QCOMPARE(matched.checksum, sha256);

    const auto withoutIso = parseChecksumText(text);
    QCOMPARE(withoutIso.algorithm, QStringLiteral("SHA256"));
}

void ChecksumTests::entryMatchReportsHowTheEntryWasChosen()
{
    const QString isoPath = QStringLiteral("/downloads/sample.iso");
    const QString named = QStringLiteral("%1  other.iso\n%2  sample.iso\n")
                              .arg(QString(64, QLatin1Char('1')), QString(64, QLatin1Char('2')));

    QCOMPARE(parseChecksumText(named, isoPath).entryMatch, EntryMatch::MatchesIso);
    QCOMPARE(parseChecksumText(named).entryMatch, EntryMatch::NoIsoSelected);

    // A renamed download: the first entry is still used, but flagged.
    const auto renamed = parseChecksumText(named, QStringLiteral("/downloads/sample (1).iso"));
    QCOMPARE(renamed.entryMatch, EntryMatch::OtherFile);
    QCOMPARE(renamed.filename, QStringLiteral("other.iso"));
    QCOMPARE(renamed.lineNumber, 1);

    QCOMPARE(parseChecksumText(QString(64, QLatin1Char('5')), isoPath).entryMatch, EntryMatch::Unnamed);
}

void ChecksumTests::openSslDgstLineIsParsed()
{
    const QString checksum = QString(64, QLatin1Char('a'));
    const auto parsed = parseChecksumLine(QStringLiteral("SHA2-256(sample.iso)= %1").arg(checksum), 1);
    QVERIFY(parsed.has_value());
    QCOMPARE(parsed->algorithm, QStringLiteral("SHA256"));
    QCOMPARE(parsed->filename, QStringLiteral("sample.iso"));
    QCOMPARE(parsed->checksum, checksum);
}

void ChecksumTests::filenameFollowedByColonIsParsed()
{
    const QString checksum = QString(64, QLatin1Char('b'));
    const auto parsed = parseChecksumLine(QStringLiteral("sample.iso: %1").arg(checksum), 1);
    QVERIFY(parsed.has_value());
    QCOMPARE(parsed->filename, QStringLiteral("sample.iso"));
    QCOMPARE(parsed->checksum, checksum);
}

void ChecksumTests::extractChecksumAcceptsCommonPastedForms()
{
    const QString sha256 = QStringLiteral("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08");

    const auto expectSha256 = [&](const QString& pasted) {
        const auto extracted = extractChecksum(pasted);
        QVERIFY2(extracted.has_value(), qPrintable(pasted));
        QCOMPARE(extracted->algorithm, QStringLiteral("SHA256"));
        QCOMPARE(extracted->checksum, sha256);
    };

    expectSha256(sha256);
    expectSha256(QStringLiteral("  %1  ").arg(sha256.toUpper()));
    expectSha256(QStringLiteral("%1  ubuntu-24.04-desktop-amd64.iso").arg(sha256));
    expectSha256(QStringLiteral("%1 *ubuntu-24.04-desktop-amd64.iso").arg(sha256));
    expectSha256(QStringLiteral("sha256:%1").arg(sha256));
    expectSha256(QStringLiteral("SHA256: %1").arg(sha256));
    expectSha256(QStringLiteral("SHA-256 = %1").arg(sha256));
    expectSha256(QStringLiteral("SHA256 (ubuntu.iso) = %1").arg(sha256));

    QStringList groups;
    for (qsizetype i = 0; i < sha256.size(); i += 8) {
        groups.append(sha256.mid(i, 8));
    }
    expectSha256(groups.join(QLatin1Char(' ')));

    const auto labelled = extractChecksum(QStringLiteral("Checksum: %1").arg(sha256));
    QVERIFY(labelled.has_value());
    QVERIFY(labelled->filename.isEmpty());

    // Two digests side by side are not glued into one 128-character "SHA512".
    const auto pair = extractChecksum(QStringLiteral("%1 %2").arg(sha256, QString(64, QLatin1Char('0'))));
    QVERIFY(pair.has_value());
    QCOMPARE(pair->algorithm, QStringLiteral("SHA256"));
    QCOMPARE(pair->checksum, sha256);

    QVERIFY(!extractChecksum(QString()).has_value());
    QVERIFY(!extractChecksum(QStringLiteral("not a checksum")).has_value());
    QVERIFY(!extractChecksum(sha256.left(50)).has_value());
    QVERIFY(!extractChecksum(sha256 + QStringLiteral("0")).has_value());
}

void ChecksumTests::extractChecksumRejectsUnsupportedAlgorithm()
{
    const QString message = thrownMessage(
        []() { extractChecksum(QStringLiteral("SHA3-256 (sample.iso) = %1").arg(QString(64, QLatin1Char('a')))); });
    QVERIFY2(message.contains(QStringLiteral("SHA3-256")), qPrintable(message));
}

void ChecksumTests::checksumAndImageFileNamesAreRecognised()
{
    const QStringList checksumFiles = {
        QStringLiteral("SHA256SUMS"),
        QStringLiteral("MD5SUMS"),
        QStringLiteral("sha256sum.txt"),
        QStringLiteral("/downloads/ubuntu.iso.sha256"),
        QStringLiteral("ubuntu.iso.sha256sum"),
        QStringLiteral("b2sums.txt"),
        QStringLiteral("CHECKSUM"),
        QStringLiteral("Fedora-Workstation-Live-x86_64-41-1.4-CHECKSUM"),
        QStringLiteral("CHECKSUM.SHA512-FreeBSD-14.1-RELEASE-amd64"),
        QStringLiteral("install-amd64-minimal.iso.DIGESTS"),
    };
    for (const QString& name : checksumFiles) {
        QVERIFY2(isChecksumFileName(name), qPrintable(name));
        QVERIFY2(!isImageFileName(name), qPrintable(name));
    }

    const QStringList images = {
        QStringLiteral("ubuntu-24.04-desktop-amd64.iso"),
        QStringLiteral("WIN11.ISO"),
        QStringLiteral("raspios-bookworm-arm64.img.xz"),
        QStringLiteral("haos_ova-13.2.qcow2"),
        QStringLiteral("install.esd"),
        QStringLiteral("/downloads/ISO-Integrity-Check-1.4.0.zip"),
    };
    for (const QString& name : images) {
        QVERIFY2(isImageFileName(name), qPrintable(name));
        QVERIFY2(!isChecksumFileName(name), qPrintable(name));
    }

    // A detached signature is neither.
    QVERIFY(!isChecksumFileName(QStringLiteral("SHA256SUMS.gpg")));
    QVERIFY(!isImageFileName(QStringLiteral("SHA256SUMS.gpg")));
    QVERIFY(!isChecksumFileName(QStringLiteral("notes.pdf")));

    QVERIFY(imageFileNameFilters().contains(QStringLiteral("*.iso")));
}

void ChecksumTests::hashNamesAreCanonicalised()
{
    QCOMPARE(canonicalHashName(QStringLiteral("sha256")), std::optional<QString>(QStringLiteral("SHA256")));
    QCOMPARE(canonicalHashName(QStringLiteral("SHA-512")), std::optional<QString>(QStringLiteral("SHA512")));
    QCOMPARE(canonicalHashName(QStringLiteral("SHA2-256")), std::optional<QString>(QStringLiteral("SHA256")));
    QCOMPARE(canonicalHashName(QStringLiteral("BLAKE2b")), std::optional<QString>(QStringLiteral("BLAKE2b")));
    QCOMPARE(canonicalHashName(QStringLiteral("BLAKE2B-512")), std::optional<QString>(QStringLiteral("BLAKE2b")));
    QCOMPARE(canonicalHashName(QStringLiteral("b2sum")), std::optional<QString>(QStringLiteral("BLAKE2b")));
    QCOMPARE(canonicalHashName(QStringLiteral("SHA256SUMS")), std::optional<QString>(QStringLiteral("SHA256")));
    QVERIFY(!canonicalHashName(QStringLiteral("SHA3-256")).has_value());
    QVERIFY(!canonicalHashName(QStringLiteral("BLAKE2b-256")).has_value());
    QVERIFY(!canonicalHashName(QStringLiteral("SHA384")).has_value());
}

void ChecksumTests::sharedChecksumLengthListsEveryAlgorithm()
{
    QCOMPARE(algorithmsForChecksumLength(128), (QStringList{QStringLiteral("SHA512"), QStringLiteral("BLAKE2b")}));
    QCOMPARE(algorithmsForChecksumLength(64), QStringList{QStringLiteral("SHA256")});
    QVERIFY(algorithmsForChecksumLength(96).isEmpty());
    QCOMPARE(algorithmFromChecksumLength(128), std::optional<QString>(QStringLiteral("SHA512")));
}

void ChecksumTests::untaggedSha512LengthKeepsBlake2bAsAlternative()
{
    const QString checksum = QString(128, QLatin1Char('d'));
    const auto parsed = parseChecksumText(QStringLiteral("%1  sample.iso").arg(checksum));
    QCOMPARE(parsed.algorithm, QStringLiteral("SHA512"));
    QCOMPARE(parsed.alternatives, QStringList{QStringLiteral("BLAKE2b")});
}

void ChecksumTests::bsdTagNamesTheAlgorithm()
{
    const QString checksum = QString(128, QLatin1Char('d'));
    const auto blake2b = parseChecksumText(QStringLiteral("BLAKE2b (sample.iso) = %1").arg(checksum));
    QCOMPARE(blake2b.algorithm, QStringLiteral("BLAKE2b"));
    QVERIFY(blake2b.alternatives.isEmpty());
    QCOMPARE(blake2b.filename, QStringLiteral("sample.iso"));

    const auto sha512 = parseChecksumText(QStringLiteral("SHA512 (sample.iso) = %1").arg(checksum));
    QCOMPARE(sha512.algorithm, QStringLiteral("SHA512"));
    QVERIFY(sha512.alternatives.isEmpty());

    // A tag that contradicts the checksum's length describes nothing usable.
    QVERIFY(!parseChecksumLine(QStringLiteral("SHA256 (sample.iso) = %1").arg(checksum), 1).has_value());
}

void ChecksumTests::prefixTagNamesTheAlgorithm()
{
    const QString checksum = QString(128, QLatin1Char('a'));
    const auto parsed = parseChecksumText(QStringLiteral("BLAKE2b: %1").arg(checksum));
    QCOMPARE(parsed.algorithm, QStringLiteral("BLAKE2b"));
    QVERIFY(parsed.alternatives.isEmpty());
    QVERIFY(parsed.filename.isEmpty());

    // PowerShell's Get-FileHash table row: algorithm, hash, path.
    const QString sha256 = QString(64, QLatin1Char('A'));
    const auto powershell =
        parseChecksumText(QStringLiteral("SHA256          %1       C:\\Downloads\\sample.iso").arg(sha256));
    QCOMPARE(powershell.algorithm, QStringLiteral("SHA256"));
    QCOMPARE(powershell.filename, QStringLiteral("C:\\Downloads\\sample.iso"));
}

void ChecksumTests::unsupportedTagIsSkippedNotGuessed()
{
    // SHA3-256 is as long as SHA256; reading it as one would report an intact
    // download as corrupt.
    const QString sha3 = QString(64, QLatin1Char('1'));
    QVERIFY(!parseChecksumLine(QStringLiteral("SHA3-256 (sample.iso) = %1").arg(sha3), 1).has_value());

    bool threw = false;
    try {
        parseChecksumText(QStringLiteral("SHA3-256 (sample.iso) = %1").arg(sha3));
    } catch (const std::exception& error) {
        threw = true;
        QVERIFY(QString::fromUtf8(error.what()).contains(QStringLiteral("SHA3-256")));
    }
    QVERIFY(threw);

    // Alongside a supported entry, the supported one is used.
    const QString sha256 = QString(64, QLatin1Char('2'));
    const auto parsed = parseChecksumText(
        QStringLiteral("SHA3-256 (sample.iso) = %1\nSHA256 (sample.iso) = %2").arg(sha3, sha256),
        QStringLiteral("/downloads/sample.iso"));
    QCOMPARE(parsed.algorithm, QStringLiteral("SHA256"));
    QCOMPARE(parsed.checksum, sha256);
}

void ChecksumTests::checksumFileNameSettlesSharedLength()
{
    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());
    const QString checksum = QString(128, QLatin1Char('f'));

    // Arch Linux publishes b2sums.txt in the plain GNU layout.
    const QString b2Path = tempDir.path() + QStringLiteral("/b2sums.txt");
    QFile b2File(b2Path);
    QVERIFY(b2File.open(QIODevice::WriteOnly));
    b2File.write(QStringLiteral("%1  archlinux.iso\n").arg(checksum).toUtf8());
    b2File.close();
    const auto blake2b = loadChecksumFile(b2Path);
    QCOMPARE(blake2b.algorithm, QStringLiteral("BLAKE2b"));
    QVERIFY(blake2b.alternatives.isEmpty());

    const QString shaPath = tempDir.path() + QStringLiteral("/SHA512SUMS");
    QFile shaFile(shaPath);
    QVERIFY(shaFile.open(QIODevice::WriteOnly));
    shaFile.write(QStringLiteral("%1  distro.iso\n").arg(checksum).toUtf8());
    shaFile.close();
    const auto sha512 = loadChecksumFile(shaPath);
    QCOMPARE(sha512.algorithm, QStringLiteral("SHA512"));
    QVERIFY(sha512.alternatives.isEmpty());
}

void ChecksumTests::selectedEntryReportsWhetherItsFilenameMatched()
{
    const QString text = QStringLiteral("%1  other.iso\n%2  sample.iso\n")
                             .arg(QString(64, QLatin1Char('a')), QString(64, QLatin1Char('b')));
    const QList<ParsedChecksum> entries = parseChecksumEntries(text);
    QCOMPARE(entries.size(), 2);

    const auto named = selectChecksumEntry(entries, QStringLiteral("/downloads/sample.iso"));
    QCOMPARE(named.entryMatch, EntryMatch::MatchesIso);
    QCOMPARE(named.lineNumber, 2);

    const auto renamed = selectChecksumEntry(entries, QStringLiteral("/downloads/sample (1).iso"));
    QCOMPARE(renamed.entryMatch, EntryMatch::OtherFile);
    QCOMPARE(renamed.lineNumber, 1);
}

void ChecksumTests::extractChecksumHandlesPastedText()
{
    const QString sha256 = QStringLiteral("0123456789abcdef").repeated(4);

    QCOMPARE(extractChecksum(sha256.toUpper())->checksum, sha256);
    QCOMPARE(extractChecksum(QStringLiteral("  %1\n").arg(sha256))->checksum, sha256);

    // Groups separated by spaces or colons.
    QString spaced;
    QString colons;
    for (qsizetype i = 0; i < sha256.size(); i += 8) {
        spaced += sha256.mid(i, 8) + QLatin1Char(' ');
        colons += (i ? QStringLiteral(":") : QString()) + sha256.mid(i, 8);
    }
    QCOMPARE(extractChecksum(spaced)->checksum, sha256);
    QCOMPARE(extractChecksum(colons)->checksum, sha256);

    // Whole lines, in the GNU and BSD layouts.
    QCOMPARE(extractChecksum(QStringLiteral("%1  sample.iso").arg(sha256))->checksum, sha256);
    const auto bsd = extractChecksum(QStringLiteral("SHA256 (sample.iso) = %1").arg(sha256));
    QCOMPARE(bsd->checksum, sha256);
    QCOMPARE(bsd->filename, QStringLiteral("sample.iso"));

    // Several lines: the one for the ISO wins.
    const QString other = QString(64, QLatin1Char('9'));
    const auto picked = extractChecksum(
        QStringLiteral("%1  other.iso\n%2  sample.iso").arg(other, sha256), QStringLiteral("/x/sample.iso"));
    QCOMPARE(picked->checksum, sha256);

    // Two whole checksums side by side are not one checksum of twice the length.
    const auto twoChecksums = extractChecksum(QStringLiteral("%1 %2").arg(sha256, other));
    QVERIFY(twoChecksums.has_value());
    QCOMPARE(twoChecksums->algorithm, QStringLiteral("SHA256"));
    QCOMPARE(twoChecksums->checksum, sha256);

    // A bare 128-character checksum could be either type.
    const auto shared = extractChecksum(QString(128, QLatin1Char('c')));
    QCOMPARE(shared->alternatives, QStringList{QStringLiteral("BLAKE2b")});

    QVERIFY(!extractChecksum(QStringLiteral("not a checksum")).has_value());
    QVERIFY(!extractChecksum(QStringLiteral("abc123")).has_value());
    QVERIFY(!extractChecksum(QString()).has_value());
}

void ChecksumTests::findEntryMatchingHashesRecognisesRenamedFile()
{
    const QString sha256 = QString(64, QLatin1Char('b'));
    const QString blake2b = QString(128, QLatin1Char('c'));
    const QList<ParsedChecksum> entries =
        parseChecksumEntries(QStringLiteral("%1  other.iso\n%2  sample.iso\n%3  arch.iso\n")
                                 .arg(QString(64, QLatin1Char('a')), sha256, blake2b));

    const auto matched = findEntryMatchingHashes(entries, {{QStringLiteral("SHA256"), sha256}});
    QVERIFY(matched.has_value());
    QCOMPARE(matched->filename, QStringLiteral("sample.iso"));

    // An untagged 128-character entry matches through its alternative, which
    // then becomes its algorithm.
    const auto viaAlternative = findEntryMatchingHashes(
        entries, {{QStringLiteral("SHA512"), QString(128, QLatin1Char('0'))}, {QStringLiteral("BLAKE2b"), blake2b}});
    QVERIFY(viaAlternative.has_value());
    QCOMPARE(viaAlternative->algorithm, QStringLiteral("BLAKE2b"));
    QVERIFY(viaAlternative->alternatives.isEmpty());

    QVERIFY(!findEntryMatchingHashes(entries, {{QStringLiteral("SHA256"), QString(64, QLatin1Char('f'))}}));
}

void VerifierTests::mismatchIsReported()
{
    QTemporaryDir tempDir;
    const QString filePath = tempDir.path() + QStringLiteral("/sample.iso");
    QFile file(filePath);
    QVERIFY(file.open(QIODevice::WriteOnly));
    const QByteArray data = "iso integrity test data";
    QVERIFY(file.write(data) == data.size());
    file.close();

    const auto result = verifyChecksum(filePath, QString(64, QLatin1Char('0')), QStringLiteral("SHA256"));
    QCOMPARE(result.status, VerificationStatus::Mismatch);
    QVERIFY(result.matches.has_value());
    QVERIFY(!*result.matches);
}

void VerifierTests::missingChecksumGeneratesHash()
{
    QTemporaryDir tempDir;
    const QString filePath = tempDir.path() + QStringLiteral("/sample.iso");
    QFile file(filePath);
    QVERIFY(file.open(QIODevice::WriteOnly));
    const QByteArray data = "iso integrity test data";
    QVERIFY(file.write(data) == data.size());
    file.close();

    const auto result = verifyChecksum(filePath, {}, QStringLiteral("SHA256"));
    QCOMPARE(result.status, VerificationStatus::Generated);
    QVERIFY(!result.matches.has_value());
    QCOMPARE(result.computedHash.size(), 64);
}

void VerifierTests::missingFileIsReported()
{
    QTemporaryDir tempDir;
    const QString missingPath = tempDir.path() + QStringLiteral("/missing.iso");

    const auto result = verifyChecksum(missingPath, QString(64, QLatin1Char('0')), QStringLiteral("SHA256"));
    QCOMPARE(result.status, VerificationStatus::Error);
    QVERIFY(result.message.contains(QStringLiteral("does not exist")));
}

void VerifierTests::parsedChecksumCanVerifyMatch()
{
    QTemporaryDir tempDir;
    const QString filePath = tempDir.path() + QStringLiteral("/sample.iso");
    QFile file(filePath);
    QVERIFY(file.open(QIODevice::WriteOnly));
    const QByteArray data = "iso integrity test data";
    QVERIFY(file.write(data) == data.size());
    file.close();

    const auto parsed = parseChecksumText(
        QStringLiteral("%1  sample.iso")
            .arg(QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex())),
        filePath);
    const auto result = verifyChecksum(filePath, parsed.checksum, parsed.algorithm);
    QCOMPARE(result.status, VerificationStatus::Match);
    QVERIFY(result.matches.has_value());
    QVERIFY(*result.matches);
}

void VerifierTests::parsedChecksumCanVerifyMismatch()
{
    QTemporaryDir tempDir;
    const QString filePath = tempDir.path() + QStringLiteral("/sample.iso");
    QFile file(filePath);
    QVERIFY(file.open(QIODevice::WriteOnly));
    const QByteArray data = "iso integrity test data";
    QVERIFY(file.write(data) == data.size());
    file.close();

    const auto parsed =
        parseChecksumText(QStringLiteral("%1  sample.iso").arg(QString(64, QLatin1Char('0'))), filePath);
    const auto result = verifyChecksum(filePath, parsed.checksum, parsed.algorithm);
    QCOMPARE(result.status, VerificationStatus::Mismatch);
    QVERIFY(result.matches.has_value());
    QVERIFY(!*result.matches);
}

void VerifierTests::cancellationStopsVerification()
{
    QTemporaryDir tempDir;
    const QString filePath = tempDir.path() + QStringLiteral("/large.bin");
    QFile file(filePath);
    QVERIFY(file.open(QIODevice::WriteOnly));
    QByteArray chunk(1024 * 1024, 'x');
    for (int i = 0; i < 32; ++i) {
        QVERIFY(file.write(chunk) == chunk.size());
    }
    file.close();

    auto cancelToken = makeCancelToken();
    cancelToken->store(true);

    const auto result =
        verifyChecksum(filePath, QString(64, QLatin1Char('0')), QStringLiteral("SHA256"), {}, cancelToken);
    QCOMPARE(result.status, VerificationStatus::Cancelled);
}

void VerifierTests::cancellationMidRunStopsParallelDigests()
{
    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());
    const QString filePath = tempDir.path() + QStringLiteral("/large.bin");
    QFile file(filePath);
    QVERIFY(file.open(QIODevice::WriteOnly));
    // Several read-ahead buffers' worth, so the cancel below lands while the
    // per-algorithm worker threads are mid-file rather than before they start.
    QByteArray chunk(1024 * 1024, 'x');
    for (int i = 0; i < 48; ++i) {
        QVERIFY(file.write(chunk) == chunk.size());
    }
    file.close();

    auto cancelToken = makeCancelToken();
    // Requesting four algorithms puts three worker threads behind the caller;
    // cancelling from the progress callback tears them all down mid-chunk.
    const auto result = verifyChecksum(
        filePath,
        QString(64, QLatin1Char('0')),
        QStringLiteral("SHA256"),
        [&cancelToken](qint64) { cancelToken->store(true); },
        cancelToken,
        QStringList{QStringLiteral("SHA512"), QStringLiteral("SHA1"), QStringLiteral("MD5")});

    QCOMPARE(result.status, VerificationStatus::Cancelled);
    QVERIFY(result.computedHashes.isEmpty());
}

void VerifierTests::multiChunkFileHashMatchesReference()
{
    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());

    // Larger than the whole ring of read-ahead buffers (4 x 8 MB), so slots are
    // recycled at least once, and deliberately not a whole multiple of one, so
    // the digest also covers a partial tail chunk. Byte values vary so a dropped
    // or reordered chunk changes the hash.
    QByteArray data;
    const qsizetype totalSize = (35 * 1024 * 1024) + 12345;
    data.reserve(totalSize);
    for (qsizetype i = 0; i < totalSize; ++i) {
        data.append(static_cast<char>((i * 31 + (i >> 13)) & 0xFF));
    }

    const QString filePath = tempDir.path() + QStringLiteral("/large.iso");
    QFile file(filePath);
    QVERIFY(file.open(QIODevice::WriteOnly));
    QVERIFY(file.write(data) == data.size());
    file.close();

    QCOMPARE(
        calculateFileHash(filePath, QStringLiteral("SHA256")),
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex()));
    QCOMPARE(
        calculateFileHash(filePath, QStringLiteral("SHA512")),
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha512).toHex()));
}

void VerifierTests::unbufferedReadsMatchBufferedDigest()
{
    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());

    // The unbuffered path reads in whole sectors, so the interesting case is a
    // file whose size is not a sector multiple: its final read runs past the end
    // of the file and must still hash only the real bytes. The size also crosses
    // the buffer ring so requests are re-issued into recycled slots.
    QByteArray data;
    const qsizetype totalSize = (35 * 1024 * 1024) + 517;
    data.reserve(totalSize);
    for (qsizetype i = 0; i < totalSize; ++i) {
        data.append(static_cast<char>((i * 17 + (i >> 11)) & 0xFF));
    }

    const QString filePath = tempDir.path() + QStringLiteral("/unbuffered.iso");
    QFile file(filePath);
    QVERIFY(file.open(QIODevice::WriteOnly));
    QVERIFY(file.write(data) == data.size());
    file.close();

    if (!bench::unbufferedIoAvailable(filePath)) {
        QSKIP("Unbuffered reads are not available on this platform or filesystem.");
    }

    const QStringList algorithms{QStringLiteral("SHA256"), QStringLiteral("SHA512")};
    const auto unbuffered = bench::hashWithBackend(filePath, algorithms, true, true);

    QCOMPARE(
        unbuffered.value(QStringLiteral("SHA256")),
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex()));
    QCOMPARE(
        unbuffered.value(QStringLiteral("SHA512")),
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha512).toHex()));
}

void VerifierTests::unbufferedReadsHandleSmallAndEmptyFiles()
{
    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());

    // Fewer bytes than a single buffer, so most of the ring is never issued at
    // all, and then no bytes whatsoever.
    const QByteArray tiny = QByteArrayLiteral("iso-integrity-check");
    const QString tinyPath = tempDir.path() + QStringLiteral("/tiny.iso");
    QFile tinyFile(tinyPath);
    QVERIFY(tinyFile.open(QIODevice::WriteOnly));
    QVERIFY(tinyFile.write(tiny) == tiny.size());
    tinyFile.close();

    const QString emptyPath = tempDir.path() + QStringLiteral("/empty.iso");
    QFile emptyFile(emptyPath);
    QVERIFY(emptyFile.open(QIODevice::WriteOnly));
    emptyFile.close();

    if (!bench::unbufferedIoAvailable(tinyPath)) {
        QSKIP("Unbuffered reads are not available on this platform or filesystem.");
    }

    QCOMPARE(
        bench::hashWithBackend(tinyPath, {QStringLiteral("SHA256")}, true, true).value(QStringLiteral("SHA256")),
        QString::fromLatin1(QCryptographicHash::hash(tiny, QCryptographicHash::Sha256).toHex()));
    QCOMPARE(
        bench::hashWithBackend(emptyPath, {QStringLiteral("SHA256")}, true, true).value(QStringLiteral("SHA256")),
        QString::fromLatin1(QCryptographicHash::hash(QByteArray{}, QCryptographicHash::Sha256).toHex()));
}

void VerifierTests::emptyFileHashesToTheEmptyDigest()
{
    QTemporaryDir tempDir;
    const QString filePath = tempDir.path() + QStringLiteral("/empty.iso");
    QFile file(filePath);
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.close();

    QCOMPARE(
        calculateFileHash(filePath, QStringLiteral("SHA256")),
        QString::fromLatin1(QCryptographicHash::hash(QByteArray{}, QCryptographicHash::Sha256).toHex()));
}

void VerifierTests::directoryPathIsReportedAsError()
{
    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());

    const auto result = verifyChecksum(tempDir.path(), QString(64, QLatin1Char('0')), QStringLiteral("SHA256"));
    QCOMPARE(result.status, VerificationStatus::Error);
    QVERIFY(!result.matches.has_value());
}

namespace {

QString writeSampleFile(const QTemporaryDir& tempDir, const QByteArray& data, const QString& name)
{
    const QString filePath = tempDir.path() + QLatin1Char('/') + name;
    QFile file(filePath);
    if (!file.open(QIODevice::WriteOnly) || file.write(data) != data.size()) {
        return {};
    }
    file.close();
    return filePath;
}

QByteArray varyingBytes(qsizetype size)
{
    QByteArray data;
    data.reserve(size);
    for (qsizetype i = 0; i < size; ++i) {
        data.append(static_cast<char>((i * 31 + (i >> 13)) & 0xFF));
    }
    return data;
}

} // namespace

void VerifierTests::singlePassComputesEveryRequestedAlgorithm()
{
    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());

    const QByteArray data = "iso integrity test data";
    const QString filePath = writeSampleFile(tempDir, data, QStringLiteral("sample.iso"));
    QVERIFY(!filePath.isEmpty());

    const auto hashes = calculateFileHashes(
        filePath, {QStringLiteral("SHA256"), QStringLiteral("SHA512"), QStringLiteral("SHA1"), QStringLiteral("MD5")});

    QCOMPARE(hashes.size(), 4);
    QCOMPARE(
        hashes.value(QStringLiteral("SHA256")),
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex()));
    QCOMPARE(
        hashes.value(QStringLiteral("SHA512")),
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha512).toHex()));
    QCOMPARE(
        hashes.value(QStringLiteral("SHA1")),
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha1).toHex()));
    QCOMPARE(
        hashes.value(QStringLiteral("MD5")),
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Md5).toHex()));
}

void VerifierTests::singlePassAgreesWithSequentialHashingAcrossChunks()
{
    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());

    // Spans several internal 8 MB read-ahead buffers plus a partial tail, so a
    // digest that was fed chunks out of order or skipped one would diverge.
    const QByteArray data = varyingBytes((17 * 1024 * 1024) + 12345);
    const QString filePath = writeSampleFile(tempDir, data, QStringLiteral("large.iso"));
    QVERIFY(!filePath.isEmpty());

    const auto combined =
        calculateFileHashes(filePath, {QStringLiteral("SHA256"), QStringLiteral("SHA512"), QStringLiteral("MD5")});

    QCOMPARE(combined.value(QStringLiteral("SHA256")), calculateFileHash(filePath, QStringLiteral("SHA256")));
    QCOMPARE(combined.value(QStringLiteral("SHA512")), calculateFileHash(filePath, QStringLiteral("SHA512")));
    QCOMPARE(combined.value(QStringLiteral("MD5")), calculateFileHash(filePath, QStringLiteral("MD5")));
}

void VerifierTests::duplicateAlgorithmsAreCollapsed()
{
    QTemporaryDir tempDir;
    const QByteArray data = "iso integrity test data";
    const QString filePath = writeSampleFile(tempDir, data, QStringLiteral("sample.iso"));
    QVERIFY(!filePath.isEmpty());

    const auto hashes =
        calculateFileHashes(filePath, {QStringLiteral("SHA256"), QStringLiteral("SHA256"), QStringLiteral("SHA1")});

    QCOMPARE(hashes.size(), 2);
    QCOMPARE(
        hashes.value(QStringLiteral("SHA256")),
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex()));
}

void VerifierTests::unsupportedAlgorithmInListIsRejected()
{
    QTemporaryDir tempDir;
    const QString filePath = writeSampleFile(tempDir, QByteArray("data"), QStringLiteral("sample.iso"));
    QVERIFY(!filePath.isEmpty());

    bool threw = false;
    try {
        calculateFileHashes(filePath, {QStringLiteral("SHA256"), QStringLiteral("CRC32")});
    } catch (const std::exception& error) {
        threw = true;
        QVERIFY(QString::fromUtf8(error.what()).contains(QStringLiteral("CRC32")));
    }
    QVERIFY(threw);
}

void VerifierTests::emptyAlgorithmListIsRejected()
{
    QTemporaryDir tempDir;
    const QString filePath = writeSampleFile(tempDir, QByteArray("data"), QStringLiteral("sample.iso"));
    QVERIFY(!filePath.isEmpty());

    bool threw = false;
    try {
        calculateFileHashes(filePath, {});
    } catch (const std::exception&) {
        threw = true;
    }
    QVERIFY(threw);
}

void VerifierTests::alsoComputeReturnsExtraHashesWithoutAffectingTheVerdict()
{
    QTemporaryDir tempDir;
    const QByteArray data = "iso integrity test data";
    const QString filePath = writeSampleFile(tempDir, data, QStringLiteral("sample.iso"));
    QVERIFY(!filePath.isEmpty());

    const QString expected = QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex());
    const auto result = verifyChecksum(
        filePath,
        expected,
        QStringLiteral("SHA256"),
        {},
        {},
        {QStringLiteral("SHA512"), QStringLiteral("MD5"), QStringLiteral("NOT_A_HASH")});

    QCOMPARE(result.status, VerificationStatus::Match);
    QCOMPARE(result.computedHash, expected);
    // The unsupported name is ignored rather than failing the whole run.
    QCOMPARE(result.computedHashes.size(), 3);
    QCOMPARE(
        result.computedHashes.value(QStringLiteral("SHA512")),
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha512).toHex()));
    QVERIFY(!result.computedHashes.contains(QStringLiteral("NOT_A_HASH")));
}

void VerifierTests::singlePassReportsProgressOncePerChunk()
{
    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());

    const QByteArray data = varyingBytes((17 * 1024 * 1024) + 999);
    const QString filePath = writeSampleFile(tempDir, data, QStringLiteral("large.iso"));
    QVERIFY(!filePath.isEmpty());

    // Progress must track bytes read, not bytes fed to digests — otherwise three
    // algorithms would report three times the file size.
    QList<qint64> reported;
    calculateFileHashes(
        filePath,
        {QStringLiteral("SHA256"), QStringLiteral("SHA512"), QStringLiteral("MD5")},
        [&reported](qint64 bytesRead) { reported.append(bytesRead); });

    QVERIFY(!reported.isEmpty());
    QCOMPARE(reported.last(), static_cast<qint64>(data.size()));
    for (qsizetype i = 1; i < reported.size(); ++i) {
        QVERIFY(reported.at(i) > reported.at(i - 1));
    }
}

void VerifierTests::blake2bMatchesReferenceAcrossChunks()
{
    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());

    const QByteArray data = varyingBytes((17 * 1024 * 1024) + 4321);
    const QString filePath = writeSampleFile(tempDir, data, QStringLiteral("large.iso"));
    QVERIFY(!filePath.isEmpty());

    const QString expected =
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Blake2b_512).toHex());
    QCOMPARE(calculateFileHash(filePath, QStringLiteral("BLAKE2b")), expected);
    // The native backend (OpenSSL) and Qt's agree.
    QCOMPARE(
        bench::hashWithBackend(filePath, {QStringLiteral("BLAKE2b")}, false).value(QStringLiteral("BLAKE2b")),
        expected);
}

void VerifierTests::acceptedAlternativeCanMatch()
{
    QTemporaryDir tempDir;
    const QByteArray data = "iso integrity test data";
    const QString filePath = writeSampleFile(tempDir, data, QStringLiteral("sample.iso"));
    QVERIFY(!filePath.isEmpty());

    const QString blake2b =
        QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Blake2b_512).toHex());
    const auto result = verifyChecksum(
        filePath, blake2b, QStringLiteral("SHA512"), {}, {}, {}, IoPolicy::Buffered, {QStringLiteral("BLAKE2b")});

    QCOMPARE(result.status, VerificationStatus::Match);
    QCOMPARE(result.algorithm, QStringLiteral("BLAKE2b"));
    QCOMPARE(result.computedHash, blake2b);
    QVERIFY(result.computedHashes.contains(QStringLiteral("SHA512")));

    // Without the alternative, the same checksum is a mismatch: the bug this
    // guards against.
    QCOMPARE(verifyChecksum(filePath, blake2b, QStringLiteral("SHA512")).status, VerificationStatus::Mismatch);
}

void VerifierTests::mismatchAgainstAlternativesNamesThemAll()
{
    QTemporaryDir tempDir;
    const QString filePath = writeSampleFile(tempDir, QByteArray("data"), QStringLiteral("sample.iso"));
    QVERIFY(!filePath.isEmpty());

    const auto result = verifyChecksum(
        filePath,
        QString(128, QLatin1Char('0')),
        QStringLiteral("SHA512"),
        {},
        {},
        {},
        IoPolicy::Buffered,
        {QStringLiteral("BLAKE2b")});
    QCOMPARE(result.status, VerificationStatus::Mismatch);
    QCOMPARE(result.algorithm, QStringLiteral("SHA512"));
    QVERIFY(result.message.contains(QStringLiteral("SHA512 and BLAKE2b")));
}

void VerifierTests::alternativeOfAnotherLengthIsIgnored()
{
    QTemporaryDir tempDir;
    const QByteArray data = "data";
    const QString filePath = writeSampleFile(tempDir, data, QStringLiteral("sample.iso"));
    QVERIFY(!filePath.isEmpty());

    const QString sha256 = QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex());
    const auto result = verifyChecksum(
        filePath, sha256, QStringLiteral("SHA256"), {}, {}, {}, IoPolicy::Buffered, {QStringLiteral("MD5")});
    QCOMPARE(result.status, VerificationStatus::Match);
    QVERIFY(!result.computedHashes.contains(QStringLiteral("MD5")));
}

void VerifierTests::compareChecksumMatchesVerifyChecksum()
{
    const QHash<QString, QString> computed{
        {QStringLiteral("SHA512"), QString(128, QLatin1Char('1'))},
        {QStringLiteral("BLAKE2b"), QString(128, QLatin1Char('2'))}};
    const QStringList accepted{QStringLiteral("SHA512"), QStringLiteral("BLAKE2b")};

    const auto match = compareChecksum(QString(128, QLatin1Char('2')).toUpper(), accepted, computed);
    QCOMPARE(match.status, VerificationStatus::Match);
    QCOMPARE(match.algorithm, QStringLiteral("BLAKE2b"));

    const auto mismatch = compareChecksum(QString(128, QLatin1Char('3')), accepted, computed);
    QCOMPARE(mismatch.status, VerificationStatus::Mismatch);
    QCOMPARE(mismatch.algorithm, QStringLiteral("SHA512"));
    QCOMPARE(mismatch.computedHash, QString(128, QLatin1Char('1')));

    QCOMPARE(compareChecksum(QString(), accepted, computed).status, VerificationStatus::Generated);
}

void VerifierTests::renamedDownloadIsReconciledWithItsListing()
{
    QTemporaryDir tempDir;
    const QByteArray data = "iso integrity test data";
    const QString filePath = writeSampleFile(tempDir, data, QStringLiteral("distro (1).iso"));
    QVERIFY(!filePath.isEmpty());

    const QString sha256 = QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex());
    const QList<ParsedChecksum> listing = parseChecksumEntries(
        QStringLiteral("%1  other.iso\n%2  distro.iso\n").arg(QString(64, QLatin1Char('a')), sha256));
    const ParsedChecksum selected = selectChecksumEntry(listing, filePath);
    QCOMPARE(selected.entryMatch, EntryMatch::OtherFile);

    auto result = verifyChecksum(filePath, selected.checksum, selected.algorithm);
    QCOMPARE(result.status, VerificationStatus::Mismatch);

    ParsedChecksum renamedEntry;
    const QString note = reconcileWithListing(result, selected, listing, QStringLiteral("SHA256SUMS"), &renamedEntry);
    QVERIFY(note.isEmpty());
    QCOMPARE(result.status, VerificationStatus::Match);
    QVERIFY(result.matches.value_or(false));
    QVERIFY(result.message.contains(QStringLiteral("distro.iso")));
    QCOMPARE(renamedEntry.lineNumber, 2);
}

void VerifierTests::namedEntryMismatchNotesTheEntryThatMatches()
{
    QTemporaryDir tempDir;
    const QByteArray data = "iso integrity test data";
    const QString filePath = writeSampleFile(tempDir, data, QStringLiteral("desktop.iso"));
    QVERIFY(!filePath.isEmpty());

    const QString sha256 = QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex());
    const QList<ParsedChecksum> listing = parseChecksumEntries(
        QStringLiteral("%1  desktop.iso\n%2  server.iso\n").arg(QString(64, QLatin1Char('a')), sha256));
    const ParsedChecksum selected = selectChecksumEntry(listing, filePath);
    QCOMPARE(selected.entryMatch, EntryMatch::MatchesIso);

    auto result = verifyChecksum(filePath, selected.checksum, selected.algorithm);
    const QString note = reconcileWithListing(result, selected, listing, QStringLiteral("SHA256SUMS"));
    // Its own entry did not match, so the verdict stands; the note says what it is.
    QCOMPARE(result.status, VerificationStatus::Mismatch);
    QVERIFY(note.contains(QStringLiteral("server.iso")));
}

void VerifierTests::fileChangedDuringReadIsReported()
{
    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());

    // Several read buffers' worth, so the change lands mid-read.
    const QByteArray data = varyingBytes(20 * 1024 * 1024);
    const QString filePath = writeSampleFile(tempDir, data, QStringLiteral("downloading.iso"));
    QVERIFY(!filePath.isEmpty());

    // Rewritten in place with its size unchanged, as a download manager that
    // preallocates the whole file does while it fills it in. The timestamp is
    // moved explicitly so the test does not depend on the clock ticking.
    bool changed = false;
    const auto result = verifyChecksum(filePath, QString(64, QLatin1Char('0')), QStringLiteral("SHA256"), [&](qint64) {
        if (changed) {
            return;
        }
        changed = true;
        QFile file(filePath);
        if (file.open(QIODevice::ReadWrite)) {
            file.write("X");
            file.setFileTime(QFileInfo(filePath).lastModified().addSecs(10), QFileDevice::FileModificationTime);
        }
    });

    QVERIFY(changed);
    QCOMPARE(result.status, VerificationStatus::Error);
    QVERIFY2(result.message.contains(QStringLiteral("changed while")), qPrintable(result.message));
}

// tests/test_signatures.cpp
int runSignatureTests(int argc, char* argv[]);
// tests/test_image_signatures.cpp
int runImageSignatureTests(int argc, char* argv[]);

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);

    int status = 0;
    ChecksumTests checksumTests;
    status |= QTest::qExec(&checksumTests, argc, argv);

    VerifierTests verifierTests;
    status |= QTest::qExec(&verifierTests, argc, argv);

    status |= runSignatureTests(argc, argv);
    status |= runImageSignatureTests(argc, argv);

    return status;
}

#include "test_core.moc"
