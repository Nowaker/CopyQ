// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <QJsonObject>
#include <QString>
#include <QVector>

class CredentialClassifier;

/**
 * What the Reclassify and Remove dialogs offer about one clipping, the same in Flycut
 * (FlycutRelatedChoices.m), CopyQ and the web history (sync-server/README.md, Classifying and purging):
 *
 * - Mark as credential / Not a credential covers the clipping and every equal copy at once (they share
 *   the content id), then offers each text containing it whose status the change would actually flip.
 * - Remove covers the clipping only, then offers "N more equal entries between <first> and <last>" as
 *   one choice and each text containing it.
 *
 * Every choice starts selected. Built from the server's related entries (POST /v1/archive/related with
 * the target's text), or from the local tabs when the server can't be asked (localOnly()).
 */
class RelatedChoices final
{
public:
    enum class Action { MarkCredential, MarkPlain, Remove };

    struct ClipRef {
        int list = 0;
        QString id;
        bool operator==(const ClipRef &other) const { return list == other.list && id == other.id; }
    };

    /// A clipping of the local tabs; the target is one too.
    struct Clipping {
        ClipRef ref;
        QString text;   ///< empty for an item without text (an image)
        qint64 ts = 0;  ///< seconds since epoch it was copied
    };

    struct Choice {
        QString label;  ///< masked for credentials
        bool masked = false;
        bool equalCopies = false;  ///< the equal-entries choice, not a containing text
        QString contentId;
        QVector<ClipRef> clippings;
        bool selected = true;
    };

    RelatedChoices(Action action, const Clipping &target, const QJsonObject &serverAnswer, CredentialClassifier &classifier);
    RelatedChoices(Action action, const Clipping &target, const QVector<Clipping> &local, CredentialClassifier &classifier);

    Action action() const { return m_action; }
    bool localOnly() const { return m_localOnly; }
    /// Empty for a clipping without text.
    QString targetContentId() const { return m_targetContentId; }
    int equalCount() const { return m_equalCount; }

    const QVector<Choice> &choices() const { return m_choices; }
    void setSelected(int choice, bool selected) { m_choices[choice].selected = selected; }
    bool allSelected() const;
    void selectAll(bool selected);

    /// Content ids to classify, the target's first (nothing for Remove).
    QStringList contentIdsToClassify() const;
    /// Clippings to purge, the target first (nothing for the other actions).
    QVector<ClipRef> entriesToPurge() const;

    /// The first line of a text, shortened, as the dialog shows a containing text.
    static QString preview(const QString &text);

private:
    struct Group {
        QString cid;
        QString text;
        bool hasText = false;
        qsizetype length = 0;
        bool credential = false;
        int count = 0;
        qint64 last = 0;
        QVector<ClipRef> clippings;
    };

    struct Equal {
        ClipRef ref;
        qint64 ts = 0;
    };

    void build(const QVector<Equal> &equal, const QVector<Group> &groups, CredentialClassifier &classifier);

    Action m_action;
    Clipping m_target;
    bool m_localOnly = false;
    QString m_targetContentId;
    int m_equalCount = 0;
    QVector<Choice> m_choices;
};
