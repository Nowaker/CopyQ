// SPDX-License-Identifier: GPL-3.0-or-later
#include "item/credentialclassifier.h"

#include "common/config.h"
#include "common/log.h"
#include "common/mimetypes.h"
#include "common/textdata.h"
#include "item/credentialdetector.h"
#include "item/flycutsynccrypto.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMutexLocker>
#include <QSaveFile>

namespace {

const QString userRule = QStringLiteral("user");
const QString sealedRule = QStringLiteral("sealed");

// Lines beyond this many per entry make loading rewrite the file with one line per entry.
constexpr int compactionFactor = 2;

} // namespace

const QString CredentialClassifier::classCredential = QStringLiteral("credential");
const QString CredentialClassifier::classPlain = QStringLiteral("plain");

CredentialClassifier &CredentialClassifier::instance()
{
    static CredentialClassifier classifier(
        CredentialDetector::instance(), QDir(itemDataPath()).filePath(QStringLiteral("credential-classes.jsonl")));
    return classifier;
}

CredentialClassifier::CredentialClassifier(const CredentialDetector &detector, const QString &storePath)
    : m_detector(detector)
    , m_storePath(storePath)
    , m_key(std::make_unique<FlycutSyncCrypto>(QByteArray()))
{
    load();
}

CredentialClassifier::~CredentialClassifier() = default;

void CredentialClassifier::load()
{
    if ( m_storePath.isEmpty() )
        return;
    QFile file(m_storePath);
    if ( !file.open(QIODevice::ReadOnly) )
        return;
    int lineCount = 0;
    for (const QByteArray &line : file.readAll().split('\n')) {
        const QJsonObject entry = QJsonDocument::fromJson(line).object();
        const QString cid = entry.value(QStringLiteral("cid")).toString();
        if ( cid.isEmpty() )
            continue;
        ++lineCount;
        const QString rule = entry.value(QStringLiteral("rule")).toString();
        if ( !rule.isEmpty() ) {
            m_remembered.insert(cid, rule);
            continue;
        }
        const Class cls{
            entry.value(QStringLiteral("cls")).toString(),
            static_cast<qint64>(entry.value(QStringLiteral("at")).toDouble()),
            entry.value(QStringLiteral("m")).toString(),
        };
        const auto known = m_classes.constFind(cid);
        if ( known == m_classes.constEnd() || known->at < cls.at
             || (known->at == cls.at && cls.machine > known->machine) )
        {
            m_classes.insert(cid, cls);
        }
    }
    file.close();

    if ( lineCount <= compactionFactor * (m_classes.size() + m_remembered.size()) + 100 )
        return;
    QByteArray compacted;
    for (auto it = m_remembered.constBegin(); it != m_remembered.constEnd(); ++it)
        compacted.append(QJsonDocument(QJsonObject{{QStringLiteral("cid"), it.key()}, {QStringLiteral("rule"), it.value()}}).toJson(QJsonDocument::Compact) + '\n');
    for (auto it = m_classes.constBegin(); it != m_classes.constEnd(); ++it) {
        compacted.append(QJsonDocument(QJsonObject{
            {QStringLiteral("cid"), it.key()}, {QStringLiteral("cls"), it->cls},
            {QStringLiteral("at"), it->at}, {QStringLiteral("m"), it->machine}}).toJson(QJsonDocument::Compact) + '\n');
    }
    QSaveFile out(m_storePath);
    if ( !out.open(QIODevice::WriteOnly) || out.write(compacted) != compacted.size() || !out.commit() )
        log( QStringLiteral("Cannot compact %1").arg(m_storePath), LogWarning );
}

void CredentialClassifier::appendToStore(const QJsonObject &line)
{
    if ( m_storePath.isEmpty() )
        return;
    QDir().mkpath( QFileInfo(m_storePath).absolutePath() );
    QFile file(m_storePath);
    if ( !file.open(QIODevice::WriteOnly | QIODevice::Append) ) {
        log( QStringLiteral("Cannot write %1").arg(m_storePath), LogWarning );
        return;
    }
    file.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
    file.write( QJsonDocument(line).toJson(QJsonDocument::Compact) + '\n' );
}

void CredentialClassifier::bumpGeneration()
{
    ++m_generation;
    emit changed();
}

void CredentialClassifier::setContentKey(const QByteArray &token)
{
    {
        QMutexLocker lock(&m_mutex);
        if (token == m_token)
            return;
        m_token = token;
        m_key = std::make_unique<FlycutSyncCrypto>(token);
    }
    bumpGeneration();
}

QString CredentialClassifier::contentId(const QString &text) const
{
    QMutexLocker lock(&m_mutex);
    return m_key->contentId(text);
}

QString CredentialClassifier::classOf(const QString &cid) const
{
    QMutexLocker lock(&m_mutex);
    return m_classes.value(cid).cls;
}

void CredentialClassifier::remember(const QString &cid, const QString &rule)
{
    m_remembered.insert(cid, rule);
    appendToStore(QJsonObject{{QStringLiteral("cid"), cid}, {QStringLiteral("rule"), rule}});
}

QString CredentialClassifier::credentialRule(const QString &text)
{
    if ( text.isEmpty() )
        return {};
    const QString cid = contentId(text);
    QMutexLocker lock(&m_mutex);
    const QString cls = m_classes.value(cid).cls;
    if (cls == classPlain)
        return {};
    QString rule = m_remembered.value(cid);
    if ( rule.isEmpty() ) {
        lock.unlock();
        rule = m_detector.ruleIn(text);
        lock.relock();
        if ( !rule.isEmpty() && !m_remembered.contains(cid) )
            remember(cid, rule);
    }
    if (cls == classCredential)
        return rule.isEmpty() ? userRule : rule;
    return rule;
}

QString CredentialClassifier::titleOfRule(const QString &rule) const
{
    if ( rule.isEmpty() )
        return {};
    if (rule == userRule || rule == sealedRule)
        return QStringLiteral("credential");
    return m_detector.titleForRule(rule);
}

QString CredentialClassifier::credentialTitle(const QString &text)
{
    return titleOfRule( credentialRule(text) );
}

QString CredentialClassifier::itemCredentialTitle(const QVariantMap &data)
{
    if ( data.contains(mimeHidden) || data.contains(mimeSecret) )
        return {};
    return credentialTitle( getTextData(data) );
}

bool CredentialClassifier::applyClass(const QString &cls, const QString &cid, qint64 at, const QString &machine)
{
    if ( (cls != classCredential && cls != classPlain) || cid.isEmpty() )
        return false;
    {
        QMutexLocker lock(&m_mutex);
        const auto known = m_classes.constFind(cid);
        if ( known != m_classes.constEnd()
             && (at < known->at || (at == known->at && machine <= known->machine)) )
        {
            return false;
        }
        m_classes.insert(cid, Class{cls, at, machine});
        appendToStore(QJsonObject{
            {QStringLiteral("cid"), cid}, {QStringLiteral("cls"), cls},
            {QStringLiteral("at"), at}, {QStringLiteral("m"), machine}});
    }
    bumpGeneration();
    return true;
}

void CredentialClassifier::noteSealedText(const QString &text)
{
    if ( text.isEmpty() )
        return;
    const QString cid = contentId(text);
    {
        QMutexLocker lock(&m_mutex);
        if ( m_remembered.contains(cid) )
            return;
    }
    const QString rule = m_detector.ruleIn(text);
    {
        QMutexLocker lock(&m_mutex);
        if ( m_remembered.contains(cid) )
            return;
        remember(cid, rule.isEmpty() ? sealedRule : rule);
    }
    bumpGeneration();
}

qsizetype codePointCount(const QString &text)
{
    qsizetype count = 0;
    for (qsizetype i = 0; i < text.size(); ++i, ++count) {
        if ( text[i].isHighSurrogate() && i + 1 < text.size() && text[i + 1].isLowSurrogate() )
            ++i;
    }
    return count;
}

QString maskedCredential(const QString &title, const QString &text)
{
    return QStringLiteral("•••••••• %1, %2 characters")
        .arg(title.isEmpty() ? QStringLiteral("credential") : title)
        .arg(codePointCount(text));
}

QVariantMap maskedItemData(const QVariantMap &data, const QString &title)
{
    QVariantMap masked;
    for (auto it = data.constBegin(); it != data.constEnd(); ++it) {
        if ( it.key().startsWith(QLatin1String(COPYQ_MIME_PREFIX)) && it.key() != mimeItems )
            masked.insert(it.key(), it.value());
    }
    masked.insert( mimeText, maskedCredential(title, getTextData(data)).toUtf8() );
    return masked;
}
