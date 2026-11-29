// SPDX-License-Identifier: GPL-3.0-or-later
#include "tests_credentialmanagement.h"

#include "common/mimetypes.h"
#include "item/credentialclassifier.h"
#include "item/credentialdetector.h"
#include "item/flycutsynccrypto.h"
#include "item/flycutsyncformat.h"
#include "item/relatedchoices.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>
#include <QUuid>

namespace {

QByteArray resource(const QString &name)
{
    QFile file(QStringLiteral(":/") + name);
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
}

QByteArray testData(const QString &name)
{
    QFile file(QDir(QStringLiteral(COPYQ_TESTS_DATA_DIR)).filePath(name));
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
}

QStringList lines(const QByteArray &data)
{
    QStringList result;
    for (const QByteArray &line : data.split('\n')) {
        if ( !line.isEmpty() && !line.startsWith('#') )
            result.append(QString::fromUtf8(line));
    }
    return result;
}

/// The detector without its word list: the random-string check is off.
const CredentialDetector &detectorWithoutWords()
{
    static const CredentialDetector detector(resource(QStringLiteral("credential-rules.json")));
    return detector;
}

QString hex(QCryptographicHash::Algorithm algorithm, const QByteArray &data)
{
    return QString::fromLatin1(QCryptographicHash::hash(data, algorithm).toHex());
}

using Clipping = RelatedChoices::Clipping;

Clipping clip(int list, const QString &id, const QString &text, qint64 ts)
{
    return Clipping{RelatedChoices::ClipRef{list, id}, text, ts};
}

} // namespace

CredentialManagementTests::CredentialManagementTests(const TestInterfacePtr &, QObject *parent)
    : QObject(parent)
{
    setProperty("CopyQ_test_id", QStringLiteral("credentialmanagement"));
}

void CredentialManagementTests::detectorRules()
{
    const auto &detector = CredentialDetector::instance();
    QVERIFY(detector.isValid());
    QCOMPARE(detector.version(), 2);
    // Byte-identical to Flycut's FlycutEngine/credential-rules.json and credential-words.txt.
    QCOMPARE( hex(QCryptographicHash::Sha256, resource(QStringLiteral("credential-rules.json"))),
              QStringLiteral("3dfc5960d391f7e1498eea13b99c76b84d76be809485eea20e36a57d85c9cf92") );
    QCOMPARE( hex(QCryptographicHash::Sha256, resource(QStringLiteral("credential-words.txt"))),
              QStringLiteral("c47a6a2cf386ea82258cae37aac3232790407bba2958760b8b1b2b6cc11ee641") );

    // Split so that secret scanners don't flag this file.
    const QString github = QStringLiteral("ghp_") + QStringLiteral("Xk29fQ0aLmN3pR7sT1uV5wY8zB4cD6eF2gH0");
    QCOMPARE( detector.ruleIn(github), QStringLiteral("github-token") );
    QCOMPARE( detector.titleForRule(QStringLiteral("github-token")), QStringLiteral("GitHub token") );
    QCOMPARE( detector.ruleIn(QStringLiteral("Tr0ub4dor&3xyz")), QStringLiteral("password") );
    QCOMPARE( detector.titleForRule(QStringLiteral("password")), QStringLiteral("password") );
    QCOMPARE( detector.ruleIn(QStringLiteral("q8Hn2VxL0pRt")), QStringLiteral("random-string") );
    QCOMPARE( detector.titleForRule(QStringLiteral("random-string")), QStringLiteral("random string") );
    QCOMPARE( detector.titleForRule(QStringLiteral("no-such-rule")), QStringLiteral("credential") );
    QVERIFY( !detector.isCredential(QStringLiteral("hello world")) );
    QVERIFY( !detector.isCredential(QStringLiteral("Q8hn2vx")) );
    QVERIFY( !detectorWithoutWords().isCredential(QStringLiteral("q8Hn2VxL0pRt")) );
}

// The corpora Flycut's Tests/Engine/run.sh makes: pwgen -sn from fixed seeds, 300 strings per length.
void CredentialManagementTests::randomStringsFromPwgen()
{
    const QString pwgen = QStandardPaths::findExecutable(QStringLiteral("pwgen"));
    if ( pwgen.isEmpty() )
        QSKIP("pwgen is needed for the random-string corpora");
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString seed = dir.filePath(QStringLiteral("seed"));
    QFile seedFile(seed);
    QVERIFY( seedFile.open(QIODevice::WriteOnly) );
    seedFile.write("flycut-engine-tests\n");
    seedFile.close();

    const auto &detector = CredentialDetector::instance();
    int total = 0;
    int missed = 0;
    for (int length = 10; length <= 64; ++length) {
        QProcess process;
        process.start(pwgen, {QStringLiteral("-sn"), QStringLiteral("-H"), QStringLiteral("%1#%2").arg(seed).arg(length),
                              QString::number(length), QStringLiteral("300")});
        QVERIFY( process.waitForFinished(30000) );
        const QByteArray output = process.readAllStandardOutput();
        if (length == 12) {
            // The same strings Flycut's engine tests check.
            QCOMPARE( hex(QCryptographicHash::Sha256, output),
                      QStringLiteral("72dadd77aaf873b322ee2962e4d067528a9a3f695fe7018603a2f005b51d50f8") );
        }
        const QStringList corpus = lines(output);
        QCOMPARE(corpus.size(), 300);
        int missedHere = 0;
        for (const auto &word : corpus) {
            ++total;
            if ( !detector.isCredential(word) )
                ++missedHere;
        }
        QVERIFY2( missedHere == 0, qPrintable(QStringLiteral("length %1: %2 pwgen strings not flagged").arg(length).arg(missedHere)) );
        missed += missedHere;
    }
    QCOMPARE(total, 16500);
    QCOMPARE(missed, 0);
}

void CredentialManagementTests::randomStringNegatives()
{
    QStringList negatives = lines(testData(QStringLiteral("random-negatives.txt")));
    QVERIFY(negatives.size() >= 150);
    // As Tests/Engine/engine-tests.m adds them: UUIDs and md5/sha1/sha256/sha512/git sha hex.
    for (int i = 0; i < 50; ++i) {
        const QByteArray seed = QStringLiteral("flycut-%1").arg(i).toUtf8();
        const QByteArray md5 = QCryptographicHash::hash(seed, QCryptographicHash::Md5);
        const QString uuid = QUuid::fromRfc4122(md5).toString(QUuid::WithoutBraces).toUpper();
        const QString sha1 = hex(QCryptographicHash::Sha1, seed);
        const QString sha256 = hex(QCryptographicHash::Sha256, seed);
        const QString sha512 = hex(QCryptographicHash::Sha512, seed);
        negatives << uuid << uuid.toLower() << QString(uuid).remove('-')
                  << QString::fromLatin1(md5.toHex()) << QString::fromLatin1(md5.toHex()).toUpper()
                  << sha1 << sha1.left(7) << sha1.left(12)
                  << sha256 << sha256.toUpper() << sha512 << sha512.toUpper();
    }
    QCOMPARE(negatives.size(), 188 + 600);

    int flagged = 0;
    for (int i = 0; i < negatives.size(); ++i) {
        if ( CredentialDetector::instance().ruleIn(negatives[i]) == QLatin1String("random-string") ) {
            ++flagged;
            qWarning() << "negative" << i << "taken for a random string";
        }
    }
    QCOMPARE(flagged, 0);
}

void CredentialManagementTests::contentIdVectors()
{
    const QJsonObject vectors = FlycutSyncFormat::parseJson(testData(QStringLiteral("cid-vectors.json"))).object();
    const QJsonArray cases = vectors.value(QStringLiteral("cases")).toArray();
    QVERIFY(cases.size() >= 15);
    const FlycutSyncCrypto crypto(vectors.value(QStringLiteral("token")).toString().toUtf8());
    bool sawByteOrderMark = false;
    for (int i = 0; i < cases.size(); ++i) {
        const QJsonObject c = cases[i].toObject();
        const QString text = c.value(QStringLiteral("text")).toString();
        sawByteOrderMark = sawByteOrderMark || text.startsWith(QChar(0xfeff));
        QVERIFY2( FlycutSyncCrypto::trimmedText(text).toUtf8() == c.value(QStringLiteral("trimmed")).toString().toUtf8(),
                  qPrintable(QStringLiteral("vector %1: trimmed text").arg(i)) );
        QVERIFY2( crypto.contentId(text) == c.value(QStringLiteral("cid")).toString(),
                  qPrintable(QStringLiteral("vector %1: cid").arg(i)) );
    }
    // A leading U+FEFF is kept by the JSON reader and not trimmed.
    QVERIFY(sawByteOrderMark);
}

void CredentialManagementTests::classPrecedence()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString store = dir.filePath(QStringLiteral("classes.jsonl"));
    CredentialClassifier classifier(CredentialDetector::instance(), store);
    const QString random = QStringLiteral("q8Hn2VxL0pRt");
    const QString plain = QStringLiteral("a plain sentence of words");
    const QString randomId = classifier.contentId(random);
    const QString plainId = classifier.contentId(plain);
    QVERIFY( classifier.isCredential(random) );
    QVERIFY( !classifier.isCredential(plain) );
    QCOMPARE( classifier.credentialRule(random), QStringLiteral("random-string") );
    QCOMPARE( classifier.contentId(QStringLiteral("  q8Hn2VxL0pRt\n")), randomId );

    const quint64 generation = classifier.generation();
    QVERIFY( classifier.applyClass(CredentialClassifier::classPlain, randomId, 1000, QStringLiteral("mac-a")) );
    QVERIFY( classifier.generation() != generation );
    QVERIFY( !classifier.isCredential(random) );
    QVERIFY( !classifier.applyClass(CredentialClassifier::classCredential, randomId, 999, QStringLiteral("mac-z")) );
    QVERIFY( !classifier.applyClass(CredentialClassifier::classCredential, randomId, 1000, QStringLiteral("mac-0")) );
    QVERIFY( classifier.applyClass(CredentialClassifier::classCredential, randomId, 1000, QStringLiteral("mac-b")) );
    QVERIFY( classifier.isCredential(random) );
    QVERIFY( classifier.applyClass(CredentialClassifier::classCredential, plainId, 2000, QStringLiteral("mac-a")) );
    QVERIFY( classifier.isCredential(plain) );
    QCOMPARE( classifier.credentialRule(plain), QStringLiteral("user") );
    QCOMPARE( classifier.credentialTitle(plain), QStringLiteral("credential") );
    QVERIFY( !classifier.applyClass(QStringLiteral("other"), plainId, 3000, QStringLiteral("mac-a")) );

    // Hidden and secret items never count.
    QVERIFY( classifier.isCredentialItem(QVariantMap{{mimeText, random.toUtf8()}}) );
    QVERIFY( !classifier.isCredentialItem(QVariantMap{{mimeText, random.toUtf8()}, {mimeSecret, QByteArray("1")}}) );

    // Another machine's sealing makes a text a credential the rules don't flag.
    const QString sealedPlain = QStringLiteral("sealed by another machine");
    QVERIFY( !classifier.isCredential(sealedPlain) );
    classifier.noteSealedText(sealedPlain);
    QCOMPARE( classifier.credentialRule(sealedPlain), QStringLiteral("sealed") );
    QCOMPARE( classifier.credentialTitle(sealedPlain), QStringLiteral("credential") );

    // Remembered: rules that wouldn't flag it (no word list) still do, from the store; classes persist.
    const QString remembered = QStringLiteral("Wd5Pq8Ns3Kv6");
    QVERIFY( !detectorWithoutWords().isCredential(remembered) );
    QVERIFY( classifier.isCredential(remembered) );
    CredentialClassifier later(detectorWithoutWords(), store);
    QVERIFY( later.isCredential(remembered) );
    QCOMPARE( later.classOf(plainId), CredentialClassifier::classCredential );
    QCOMPARE( later.classOf(randomId), CredentialClassifier::classCredential );
    QCOMPARE( later.credentialRule(sealedPlain), QStringLiteral("sealed") );

    // Content ids follow the sync token's key.
    later.setContentKey(QByteArrayLiteral("another-token"));
    QVERIFY( later.contentId(plain) != plainId );
    QCOMPARE( later.contentId(plain), FlycutSyncCrypto(QByteArrayLiteral("another-token")).contentId(plain) );
}

void CredentialManagementTests::maskedText()
{
    QCOMPARE( codePointCount(QString::fromUtf8("🔑 key")), 5 );
    QCOMPARE( maskedCredential(QStringLiteral("GitHub token"), QString::fromUtf8("🔑🔑")),
              QString::fromUtf8("•••••••• GitHub token, 2 characters") );
    QCOMPARE( maskedCredential(QString(), QStringLiteral("abc")), QString::fromUtf8("•••••••• credential, 3 characters") );

    const QVariantMap data{
        {mimeText, QByteArray("q8Hn2VxL0pRt")},
        {mimeHtml, QByteArray("<b>q8Hn2VxL0pRt</b>")},
        {mimeItemNotes, QByteArray("note")},
    };
    const QVariantMap masked = maskedItemData(data, QStringLiteral("random string"));
    QCOMPARE( masked.value(mimeText).toByteArray(), QString::fromUtf8("•••••••• random string, 12 characters").toUtf8() );
    QVERIFY( !masked.contains(mimeHtml) );
    QCOMPARE( masked.value(mimeItemNotes).toByteArray(), QByteArray("note") );
}

void CredentialManagementTests::dialogModelFromLocalTabs()
{
    CredentialClassifier classifier(CredentialDetector::instance(), QString());
    const Clipping target = clip(0, QStringLiteral("T"), QStringLiteral("deploy-key"), 100);
    const QVector<Clipping> local{
        clip(0, QStringLiteral("U"), QStringLiteral("nothing alike"), 600),
        clip(0, QStringLiteral("A2"), QStringLiteral("export deploy-key now"), 500),
        clip(0, QStringLiteral("S"), QStringLiteral("deploy-keyQ8hN2vX0pR"), 450),
        clip(0, QStringLiteral("A1"), QStringLiteral("export deploy-key now"), 400),
        clip(0, QStringLiteral("C2"), QStringLiteral("deploy-key"), 300),
        target,
        clip(1, QStringLiteral("C1"), QStringLiteral(" deploy-key\n"), 200),
        clip(0, QStringLiteral("I"), QString(), 700),
    };

    RelatedChoices remove(RelatedChoices::Action::Remove, target, local, classifier);
    QVERIFY( remove.localOnly() );
    QCOMPARE( remove.equalCount(), 2 );
    QCOMPARE( remove.choices().size(), 3 );
    const auto &equalRow = remove.choices()[0];
    QVERIFY( equalRow.equalCopies );
    QVERIFY( equalRow.label.startsWith(QLatin1String("2 more equal entries between ")) );
    const auto &newest = remove.choices()[1];
    QCOMPARE( newest.clippings.size(), 2 );
    QVERIFY( !newest.masked );
    QVERIFY( newest.label.contains(QLatin1String("(2 copies)")) );
    QVERIFY( remove.choices()[2].masked );
    QVERIFY( remove.choices()[2].label.startsWith(QString::fromUtf8("•••••••• ")) );
    QVERIFY( remove.allSelected() );
    const auto purge = remove.entriesToPurge();
    QCOMPARE( purge.size(), 1 + 2 + 2 + 1 );
    QCOMPARE( purge.first().id, QStringLiteral("T") );
    QVERIFY( remove.contentIdsToClassify().isEmpty() );
    remove.selectAll(false);
    QVERIFY( !remove.allSelected() );
    QCOMPARE( remove.entriesToPurge().size(), 1 );
    remove.setSelected(0, true);
    QCOMPARE( remove.entriesToPurge().size(), 3 );
    remove.selectAll(true);
    QVERIFY( remove.allSelected() );

    RelatedChoices mark(RelatedChoices::Action::MarkCredential, target, local, classifier);
    QCOMPARE( mark.choices().size(), 1 );
    QVERIFY( !mark.choices()[0].masked );
    QCOMPARE( mark.contentIdsToClassify(), QStringList({classifier.contentId(QStringLiteral("deploy-key")),
                                                        classifier.contentId(QStringLiteral("export deploy-key now"))}) );
    QVERIFY( mark.entriesToPurge().isEmpty() );

    RelatedChoices unmark(RelatedChoices::Action::MarkPlain, target, local, classifier);
    QCOMPARE( unmark.choices().size(), 1 );
    QVERIFY( unmark.choices()[0].masked );

    // No containing search under 6 characters; one equal entry reads "on <date>".
    RelatedChoices shortTarget(RelatedChoices::Action::Remove, clip(0, QStringLiteral("X"), QStringLiteral("dep"), 1),
        {clip(0, QStringLiteral("Y"), QStringLiteral("deploy"), 2), clip(0, QStringLiteral("Z"), QStringLiteral("dep"), 3)}, classifier);
    QCOMPARE( shortTarget.choices().size(), 1 );
    QVERIFY( shortTarget.choices()[0].equalCopies );
    QVERIFY( shortTarget.choices()[0].label.contains(QLatin1String(" on ")) );

    // Equal copies that don't know when they were copied: no dates.
    RelatedChoices undated(RelatedChoices::Action::Remove, clip(0, QStringLiteral("X"), QStringLiteral("dep"), 0),
        {clip(0, QStringLiteral("X"), QStringLiteral("dep"), 0), clip(0, QStringLiteral("Z"), QStringLiteral("dep"), 0)}, classifier);
    QCOMPARE( undated.choices().size(), 1 );
    QCOMPARE( undated.choices()[0].label, QStringLiteral("1 more equal entry") );

    // An item without text: nothing related.
    RelatedChoices image(RelatedChoices::Action::Remove, clip(0, QStringLiteral("I"), QString(), 700), local, classifier);
    QVERIFY( image.targetContentId().isEmpty() );
    QVERIFY( image.choices().isEmpty() );
    QCOMPARE( image.entriesToPurge().size(), 1 );
}

void CredentialManagementTests::dialogModelFromServer()
{
    CredentialClassifier classifier(CredentialDetector::instance(), QString());
    const Clipping target = clip(0, QStringLiteral("T"), QStringLiteral("deploy-key"), 100);
    const auto ref = [](int list, const QString &id, qint64 ts) {
        return QJsonObject{{QStringLiteral("list"), list}, {QStringLiteral("id"), id}, {QStringLiteral("ts"), ts}};
    };
    const QJsonObject answer = QJsonDocument::fromJson(QJsonDocument(QJsonObject{
        {QStringLiteral("target"), QJsonObject{{QStringLiteral("cid"), classifier.contentId(target.text)},
                                              {QStringLiteral("length"), 10}, {QStringLiteral("credential"), false}}},
        {QStringLiteral("equal"), QJsonObject{
            {QStringLiteral("count"), 3}, {QStringLiteral("first"), 100}, {QStringLiteral("last"), 300},
            {QStringLiteral("clippings"), QJsonArray{ref(0, QStringLiteral("T"), 100), ref(0, QStringLiteral("C2"), 300),
                                                      ref(1, QStringLiteral("remote-copy"), 250)}}}},
        {QStringLiteral("containing"), QJsonArray{
            QJsonObject{{QStringLiteral("cid"), QStringLiteral("c1")}, {QStringLiteral("text"), QStringLiteral("export deploy-key now")},
                        {QStringLiteral("length"), 21}, {QStringLiteral("credential"), false}, {QStringLiteral("count"), 3},
                        {QStringLiteral("first"), 400}, {QStringLiteral("last"), 700},
                        {QStringLiteral("clippings"), QJsonArray{ref(0, QStringLiteral("r1"), 0), ref(0, QStringLiteral("r2"), 0), ref(1, QStringLiteral("r3"), 0)}}},
            QJsonObject{{QStringLiteral("cid"), QStringLiteral("c2")}, {QStringLiteral("length"), 30}, {QStringLiteral("credential"), true},
                        {QStringLiteral("count"), 1}, {QStringLiteral("first"), 450}, {QStringLiteral("last"), 450},
                        {QStringLiteral("clippings"), QJsonArray{ref(0, QStringLiteral("r4"), 0)}}},
        }},
    }).toJson()).object();

    RelatedChoices remove(RelatedChoices::Action::Remove, target, answer, classifier);
    QVERIFY( !remove.localOnly() );
    QCOMPARE( remove.equalCount(), 2 );
    QCOMPARE( remove.choices().size(), 3 );
    QVERIFY( remove.choices()[2].masked );
    QVERIFY( remove.choices()[2].label.contains(QLatin1String("30 characters")) );
    QCOMPARE( remove.entriesToPurge().size(), 1 + 2 + 3 + 1 );

    RelatedChoices mark(RelatedChoices::Action::MarkCredential, target, answer, classifier);
    QCOMPARE( mark.contentIdsToClassify(), QStringList({classifier.contentId(target.text), QStringLiteral("c1")}) );
    RelatedChoices unmark(RelatedChoices::Action::MarkPlain, target, answer, classifier);
    QCOMPARE( unmark.contentIdsToClassify(), QStringList({classifier.contentId(target.text), QStringLiteral("c2")}) );
}
