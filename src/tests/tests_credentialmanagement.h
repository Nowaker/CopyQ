// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "testinterface.h"

#include <QObject>

/**
 * Credential management shared with Flycut: the detector rules v2 against the same corpora as Flycut's
 * engine tests (Tests/Engine), content ids against sync-server/testdata/cid-vectors.json, class
 * precedence and the related-entries dialog model. No clipping contents are printed on failure.
 */
class CredentialManagementTests final : public QObject {
    Q_OBJECT
public:
    explicit CredentialManagementTests(const TestInterfacePtr &test = {}, QObject *parent = nullptr);
private slots:
    void detectorRules();
    void randomStringsFromPwgen();
    void randomStringNegatives();
    void contentIdVectors();
    void classPrecedence();
    void maskedText();
    void dialogModelFromLocalTabs();
    void dialogModelFromServer();
};
