// SPDX-License-Identifier: GPL-3.0-or-later
#include "item/relatedchoices.h"

#include "item/credentialclassifier.h"
#include "item/flycutsynccrypto.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QHash>
#include <QJsonArray>
#include <QLocale>
#include <QRegularExpression>

#include <algorithm>

namespace {

constexpr qsizetype minimumContainedLength = 6;  // code points of the target's trimmed text
constexpr int maximumGroups = 200;
constexpr qsizetype previewLength = 80;

QString tr(const char *text)
{
    return QCoreApplication::translate("RelatedChoices", text);
}

QString dateText(qint64 seconds)
{
    return QLocale().toString(QDateTime::fromSecsSinceEpoch(seconds), QLocale::ShortFormat);
}

} // namespace

QString RelatedChoices::preview(const QString &text)
{
    const qsizetype lineEnd = text.indexOf(QRegularExpression(QStringLiteral("[\\r\\n]")));
    QString line = lineEnd == -1 ? text : text.left(lineEnd) + QStringLiteral(" …");
    if (line.size() > previewLength) {
        qsizetype cut = previewLength;
        if ( line[cut].isLowSurrogate() )
            --cut;
        line = line.left(cut) + QStringLiteral("…");
    }
    return line;
}

RelatedChoices::RelatedChoices(Action action, const Clipping &target, const QJsonObject &serverAnswer, CredentialClassifier &classifier)
    : m_action(action)
    , m_target(target)
{
    if ( target.text.isEmpty() )
        return;
    m_targetContentId = classifier.contentId(target.text);

    QVector<Equal> equal;
    const QJsonObject equalAnswer = serverAnswer.value(QStringLiteral("equal")).toObject();
    for (const auto &value : equalAnswer.value(QStringLiteral("clippings")).toArray()) {
        const QJsonObject clipping = value.toObject();
        equal.append(Equal{
            ClipRef{clipping.value(QStringLiteral("list")).toInt(), clipping.value(QStringLiteral("id")).toString()},
            static_cast<qint64>(clipping.value(QStringLiteral("ts")).toDouble())});
    }

    QVector<Group> groups;
    for (const auto &value : serverAnswer.value(QStringLiteral("containing")).toArray()) {
        const QJsonObject group = value.toObject();
        Group g;
        g.cid = group.value(QStringLiteral("cid")).toString();
        g.hasText = group.value(QStringLiteral("text")).isString();
        g.text = group.value(QStringLiteral("text")).toString();
        g.length = static_cast<qsizetype>(group.value(QStringLiteral("length")).toDouble());
        g.credential = group.value(QStringLiteral("credential")).toBool();
        g.count = group.value(QStringLiteral("count")).toInt();
        g.last = static_cast<qint64>(group.value(QStringLiteral("last")).toDouble());
        for (const auto &clippingValue : group.value(QStringLiteral("clippings")).toArray()) {
            const QJsonObject clipping = clippingValue.toObject();
            g.clippings.append(ClipRef{clipping.value(QStringLiteral("list")).toInt(), clipping.value(QStringLiteral("id")).toString()});
        }
        groups.append(g);
    }
    build(equal, groups, classifier);
}

RelatedChoices::RelatedChoices(Action action, const Clipping &target, const QVector<Clipping> &local, CredentialClassifier &classifier)
    : m_action(action)
    , m_target(target)
    , m_localOnly(true)
{
    if ( target.text.isEmpty() )
        return;
    m_targetContentId = classifier.contentId(target.text);

    const QString trimmed = FlycutSyncCrypto::trimmedText(target.text);
    const bool searchContaining = codePointCount(trimmed) >= minimumContainedLength;
    QVector<Equal> equal;
    QHash<QString, Group> groups;  // trimmed text -> group
    for (const auto &clipping : local) {
        if ( clipping.text.isEmpty() )
            continue;
        const QString other = FlycutSyncCrypto::trimmedText(clipping.text);
        if (other == trimmed) {
            equal.append(Equal{clipping.ref, clipping.ts});
            continue;
        }
        if ( !searchContaining || !other.contains(trimmed) )
            continue;
        auto it = groups.find(other);
        if ( it == groups.end() ) {
            Group g;
            g.cid = classifier.contentId(other);
            g.text = other;
            g.hasText = true;
            g.length = codePointCount(other);
            it = groups.insert(other, g);
        }
        if ( classifier.isCredential(clipping.text) )
            it->credential = true;
        ++it->count;
        it->last = std::max(it->last, clipping.ts);
        it->clippings.append(clipping.ref);
    }

    QVector<Group> sorted(groups.begin(), groups.end());
    std::sort(sorted.begin(), sorted.end(), [](const Group &a, const Group &b){
        return a.last != b.last ? a.last > b.last : a.cid < b.cid;
    });
    if (sorted.size() > maximumGroups)
        sorted.resize(maximumGroups);
    build(equal, sorted, classifier);
}

void RelatedChoices::build(const QVector<Equal> &equal, const QVector<Group> &groups, CredentialClassifier &classifier)
{
    // Items that don't know when they were copied (ts 0) are left out of the dates.
    QVector<ClipRef> equalRefs;
    qint64 first = 0;
    qint64 last = 0;
    for (const auto &clipping : equal) {
        if (clipping.ref == m_target.ref)
            continue;
        equalRefs.append(clipping.ref);
        if (clipping.ts <= 0)
            continue;
        first = first == 0 ? clipping.ts : std::min(first, clipping.ts);
        last = std::max(last, clipping.ts);
    }
    m_equalCount = static_cast<int>(equalRefs.size());

    if (m_action == Action::Remove && m_equalCount > 0) {
        const QString entries = m_equalCount == 1
            ? tr("1 more equal entry")
            : tr("%1 more equal entries").arg(m_equalCount);
        Choice choice;
        choice.label = last == 0 ? entries
            : first == last
            ? tr("%1 on %2").arg(entries, dateText(first))
            : tr("%1 between %2 and %3").arg(entries, dateText(first), dateText(last));
        choice.equalCopies = true;
        choice.contentId = m_targetContentId;
        choice.clippings = equalRefs;
        m_choices.append(choice);
    }

    for (const auto &group : groups) {
        const bool credential = group.credential || (group.hasText && classifier.isCredential(group.text));
        if ( (m_action == Action::MarkCredential && credential) || (m_action == Action::MarkPlain && !credential) )
            continue;  // already what it would become
        Choice choice;
        QString label;
        if (group.hasText && !credential)
            label = QStringLiteral("“%1”").arg(preview(group.text));
        else if (group.hasText)
            label = maskedCredential(classifier.credentialTitle(group.text), group.text);
        else
            label = QStringLiteral("•••••••• credential, %1 characters").arg(group.length);
        choice.label = group.count > 1 ? tr("%1 (%2 copies)").arg(label).arg(group.count) : label;
        choice.masked = credential || !group.hasText;
        choice.contentId = group.cid;
        choice.clippings = group.clippings;
        m_choices.append(choice);
    }
}

bool RelatedChoices::allSelected() const
{
    return std::all_of(m_choices.begin(), m_choices.end(), [](const Choice &choice){ return choice.selected; });
}

void RelatedChoices::selectAll(bool selected)
{
    for (auto &choice : m_choices)
        choice.selected = selected;
}

QStringList RelatedChoices::contentIdsToClassify() const
{
    if (m_action == Action::Remove || m_targetContentId.isEmpty())
        return {};
    QStringList cids{m_targetContentId};
    for (const auto &choice : m_choices) {
        if ( choice.selected && !choice.contentId.isEmpty() && !cids.contains(choice.contentId) )
            cids.append(choice.contentId);
    }
    return cids;
}

QVector<RelatedChoices::ClipRef> RelatedChoices::entriesToPurge() const
{
    if (m_action != Action::Remove)
        return {};
    QVector<ClipRef> entries{m_target.ref};
    for (const auto &choice : m_choices) {
        if ( !choice.selected )
            continue;
        for (const auto &clipping : choice.clippings) {
            if ( !clipping.id.isEmpty() && !entries.contains(clipping) )
                entries.append(clipping);
        }
    }
    return entries;
}
