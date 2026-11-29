// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <QDialog>

class QListWidget;
class QPushButton;
class RelatedChoices;

/**
 * The Reclassify and Remove dialogs (one design for both): what applies at once, then every related
 * entry (equal copies, texts containing the target) as a checkbox, all pre-selected, with a Select
 * All / None toggle and Apply / Cancel. Choices are updated in place; credentials are masked.
 */
class RelatedChoicesDialog final : public QDialog
{
    Q_OBJECT

public:
    /// targetLabel: the target as a row shows it (masked if it is a credential); note: why only local entries show, or empty.
    RelatedChoicesDialog(RelatedChoices *choices, const QString &targetLabel, const QString &note, QWidget *parent = nullptr);

private:
    void updateToggle();

    RelatedChoices *m_choices;
    QListWidget *m_list;
    QPushButton *m_toggle;
};
