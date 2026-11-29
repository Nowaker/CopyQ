// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QHash>
#include <QRegularExpression>
#include <QSet>
#include <QString>
#include <QVariantMap>
#include <QVector>

class QByteArray;

/**
 * Tells whether a text is a credential (a password, an API token, a private key),
 * using the rules shared with Flycut and flycut-copyq-bridge (credential-rules.json).
 *
 * Rules follow gitleaks: a regex, optional lowercase keywords one of which must appear
 * in the text before the regex is tried, an optional minimum Shannon entropy of the
 * secret (capture group 1, or the whole match) and optional allowSecret regexes that
 * clear a secret matching any of them. A text matching no rule is still a credential
 * if it is a single word that looks random: password- or token-like ("standalone"),
 * or a string of letters and digits that no split into the words of credential-words.txt,
 * abbreviations and numbers explains ("random"; off without the word list).
 */
class CredentialDetector final
{
public:
    /// Detector with the rules built into the application.
    static const CredentialDetector &instance();

    /// Without a word list (empty), the random-string check is off.
    explicit CredentialDetector(const QByteArray &rulesJson, const QByteArray &wordList = QByteArray());

    bool isValid() const { return m_valid; }

    /// Version of the rules; sealed data is re-sealed once per version.
    int version() const { return m_version; }

    /// ID of the first rule the text matches, "password" or "token" for a lone random-looking word,
    /// "random-string" for a random string of letters and digits, or empty.
    QString ruleIn(const QString &text) const;

    /// What a rule's matches are called ("GitHub token", "random string"); "credential" for an unknown id.
    QString titleForRule(const QString &ruleId) const;

    bool isCredential(const QString &text) const { return !ruleIn(text).isEmpty(); }

    /// Whether the item's text is a credential (hidden and secret items are never shown, so they aren't).
    bool isCredentialItem(const QVariantMap &data) const;

private:
    struct Rule {
        QString id;
        QRegularExpression regex;
        QStringList keywords;
        double entropy = 0;
        QVector<QRegularExpression> allowSecret;
    };

    struct Standalone {
        int minLength = 0;
        int maxLength = 0;
        double passwordEntropy = 0;
        int tokenMinLength = 0;
        double tokenEntropy = 0;
        int tokenDigitRuns = 0;
        int tokenLongestRun = 0;
        QVector<QRegularExpression> allow;
    };

    struct Random {
        int minLength = 0;
        int maxLength = 0;
        QStringList suffixes;
        double charCost = 0;
        double digitsCost = 0;
        double wordCost = 0;
        double capsCost = 0;
        double shortCost = 0;
        int capsMaxLength = 0;
        int shortMaxLength = 0;
        int maxPiece = 0;
        double threshold = 0;
    };

    QString loneRandomWordKind(const QString &word) const;
    bool isWord(const QString &lowercase) const;
    double identifierLikelihood(const QString &word) const;
    bool isRandomString(const QString &word) const;

    bool m_valid = false;
    int m_version = 0;
    int m_scanLimit = 65536;
    QVector<Rule> m_rules;
    bool m_hasStandalone = false;
    Standalone m_standalone;
    bool m_hasRandom = false;
    Random m_random;
    QSet<QString> m_words;
    QHash<QString, QString> m_titles;
};
