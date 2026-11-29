// SPDX-License-Identifier: GPL-3.0-or-later
#include "gui/relatedchoicesdialog.h"

#include "item/relatedchoices.h"

#include <QDialogButtonBox>
#include <QLabel>
#include <QListWidget>
#include <QPushButton>
#include <QVBoxLayout>

RelatedChoicesDialog::RelatedChoicesDialog(
        RelatedChoices *choices, const QString &targetLabel, const QString &note, QWidget *parent)
    : QDialog(parent)
    , m_choices(choices)
    , m_list(new QListWidget(this))
    , m_toggle(new QPushButton(this))
{
    setObjectName(QStringLiteral("RelatedChoicesDialog"));
    m_list->setObjectName(QStringLiteral("relatedChoices"));

    QString title;
    QString intro;
    const int equal = choices->equalCount();
    switch ( choices->action() ) {
    case RelatedChoices::Action::MarkCredential:
        title = tr("Mark as Credential");
        intro = equal == 0
            ? tr("%1 will be marked as a credential.").arg(targetLabel)
            : tr("%1 and %n equal entries will be marked as credentials.", nullptr, equal).arg(targetLabel);
        intro += QLatin1Char(' ') + tr("Also mark these texts containing it:");
        break;
    case RelatedChoices::Action::MarkPlain:
        title = tr("Not a Credential");
        intro = equal == 0
            ? tr("%1 will no longer count as a credential.").arg(targetLabel)
            : tr("%1 and %n equal entries will no longer count as credentials.", nullptr, equal).arg(targetLabel);
        intro += QLatin1Char(' ') + tr("Also unmark these texts containing it:");
        break;
    case RelatedChoices::Action::Remove:
        title = tr("Remove Everywhere");
        intro = tr("%1 will be removed on every machine. Also remove:").arg(targetLabel);
        break;
    }
    setWindowTitle(title);

    auto introLabel = new QLabel(intro, this);
    introLabel->setWordWrap(true);
    introLabel->setTextFormat(Qt::PlainText);

    const auto &list = choices->choices();
    for (int i = 0; i < list.size(); ++i) {
        auto item = new QListWidgetItem(list[i].label, m_list);
        item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsUserCheckable);
        item->setCheckState(list[i].selected ? Qt::Checked : Qt::Unchecked);
    }
    connect(m_list, &QListWidget::itemChanged, this, [this](QListWidgetItem *item){
        m_choices->setSelected(m_list->row(item), item->checkState() == Qt::Checked);
        updateToggle();
    });
    connect(m_toggle, &QPushButton::clicked, this, [this]{
        const bool select = !m_choices->allSelected();
        m_choices->selectAll(select);
        const QSignalBlocker blocker(m_list);
        for (int i = 0; i < m_list->count(); ++i)
            m_list->item(i)->setCheckState(select ? Qt::Checked : Qt::Unchecked);
        updateToggle();
    });
    updateToggle();

    auto buttons = new QDialogButtonBox(QDialogButtonBox::Apply | QDialogButtonBox::Cancel, this);
    buttons->addButton(m_toggle, QDialogButtonBox::ActionRole);
    buttons->button(QDialogButtonBox::Apply)->setDefault(true);
    connect(buttons->button(QDialogButtonBox::Apply), &QPushButton::clicked, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);

    auto layout = new QVBoxLayout(this);
    layout->addWidget(introLabel);
    if ( !note.isEmpty() ) {
        auto noteLabel = new QLabel(note, this);
        noteLabel->setObjectName(QStringLiteral("relatedChoicesNote"));
        noteLabel->setWordWrap(true);
        noteLabel->setTextFormat(Qt::PlainText);
        QFont font = noteLabel->font();
        font.setItalic(true);
        noteLabel->setFont(font);
        layout->addWidget(noteLabel);
    }
    layout->addWidget(m_list, 1);
    layout->addWidget(buttons);

    const QFontMetrics metrics(font());
    resize(metrics.averageCharWidth() * 90, metrics.height() * 22);
}

void RelatedChoicesDialog::updateToggle()
{
    m_toggle->setText( m_choices->allSelected() ? tr("Select None") : tr("Select All") );
}
