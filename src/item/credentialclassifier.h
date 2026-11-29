// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <QHash>
#include <QMutex>
#include <QObject>
#include <QString>
#include <QVariantMap>

#include <atomic>
#include <memory>

class CredentialDetector;
class FlycutSyncCrypto;

/**
 * Decides whether a text counts as a credential, the way Flycut does (FlycutCredentialClassifier.m).
 * A text is named by its content id (FlycutSyncCrypto::contentId()), so a decision covers every copy
 * of it, in every tab, on every machine:
 *
 *   1. the user's class for it ("credential" or "plain", from a "class" sync event; newest (at, m) wins),
 *   2. else whether the credential rules ever took it for one here (remembered, so a rules change keeps
 *      it one), or another machine sealed it,
 *   3. else the credential rules (CredentialDetector).
 *
 * Classes and remembered texts are appended to a file (one JSON object per line, replayed on start).
 * Content ids use the sync token's key, so every machine agrees; without sync a fixed local key.
 * Safe to use from any thread; changed() is emitted whenever a decision may have changed.
 */
class CredentialClassifier final : public QObject
{
    Q_OBJECT

public:
    static const QString classCredential;  // "credential"
    static const QString classPlain;       // "plain"

    /// The classifier of this process, with the built-in rules and its file in the item data directory.
    static CredentialClassifier &instance();

    /// Without a store path, classes and remembered texts are kept in memory only.
    CredentialClassifier(const CredentialDetector &detector, const QString &storePath);
    ~CredentialClassifier();

    /// Key for content ids: the sync server token, or empty for the local key.
    void setContentKey(const QByteArray &token);

    QString contentId(const QString &text) const;

    /**
     * The rule a text counts as a credential by: a detector rule id, "user" for a user's class with no
     * rule behind it, "sealed" when only another machine's sealing says so; empty when it isn't one.
     */
    QString credentialRule(const QString &text);
    bool isCredential(const QString &text) { return !credentialRule(text).isEmpty(); }

    /// What the credential is called ("GitHub token", "random string", "credential"); empty if it isn't one.
    QString credentialTitle(const QString &text);

    /// Title of the item's text if it is a credential (hidden and secret items never are), else empty.
    QString itemCredentialTitle(const QVariantMap &data);
    bool isCredentialItem(const QVariantMap &data) { return !itemCredentialTitle(data).isEmpty(); }

    /// The user's class of a text, or empty.
    QString classOf(const QString &cid) const;

    /// Takes a class event; false when an equal or newer (at, machine) is already known.
    bool applyClass(const QString &cls, const QString &cid, qint64 at, const QString &machine);

    /// Another machine sealed this text, so it counts as a credential unless the user says otherwise.
    void noteSealedText(const QString &text);

    /// Changes whenever a decision may have.
    quint64 generation() const { return m_generation; }

signals:
    void changed();

private:
    struct Class {
        QString cls;
        qint64 at = 0;
        QString machine;
    };

    void load();
    void appendToStore(const QJsonObject &line);
    void remember(const QString &cid, const QString &rule);
    QString titleOfRule(const QString &rule) const;
    void bumpGeneration();

    const CredentialDetector &m_detector;
    QString m_storePath;
    mutable QMutex m_mutex;
    QByteArray m_token;
    std::unique_ptr<FlycutSyncCrypto> m_key;
    QHash<QString, Class> m_classes;
    QHash<QString, QString> m_remembered;  // cid -> rule id
    std::atomic<quint64> m_generation{0};
};

/// A masked credential's text: "•••••••• GitHub token, 40 characters". Every masked row goes through it.
QString maskedCredential(const QString &title, const QString &text);

/// Characters as people count them: Unicode code points, not UTF-16 units.
qsizetype codePointCount(const QString &text);

/**
 * Item data that shows the masked text in place of a credential: the private CopyQ formats
 * (notes, tags, tab) are kept, every other format is replaced by the masked text.
 */
QVariantMap maskedItemData(const QVariantMap &data, const QString &title);
