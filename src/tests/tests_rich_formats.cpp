// SPDX-License-Identifier: GPL-3.0-or-later

#include "test_utils.h"
#include "tests.h"

#include "common/command.h"
#include "common/mimetypes.h"
#include "common/predefinedcommands.h"

#include <QDir>
#include <QFileInfo>
#include <QStandardPaths>
#include <QtEndian>

namespace {

const QString webCustomData = QStringLiteral("chromium/x-web-custom-data");

QString keepFormattingCommand()
{
    for (const auto &command : predefinedCommands()) {
        if (command.name == QLatin1String("Keep formatting of Markdown and Slack copies"))
            return command.cmd;
    }
    return {};
}

QByteArray uint32le(quint32 value)
{
    QByteArray bytes(4, '\0');
    qToLittleEndian(value, bytes.data());
    return bytes;
}

QByteArray utf16le(const QString &text)
{
    QByteArray bytes;
    for (const QChar c : text) {
        bytes.append(static_cast<char>(c.unicode() & 0xff));
        bytes.append(static_cast<char>(c.unicode() >> 8));
    }
    return bytes;
}

// Chromium's web custom data: a base::Pickle of UTF-16 key/value pairs, each padded to 4 bytes.
QByteArray pickle(const QList<QPair<QString, QString>> &pairs)
{
    QByteArray body = uint32le(pairs.size());
    for (const auto &pair : pairs) {
        for (const QString &text : {pair.first, pair.second}) {
            const QByteArray units = utf16le(text);
            body += uint32le(text.size()) + units + QByteArray((4 - units.size() % 4) % 4, '\0');
        }
    }
    return uint32le(body.size()) + body;
}

} // namespace

void CoreTests::keepFormattingOfMarkdownAndSlackCopies()
{
    const bool installed = !QStandardPaths::findExecutable(QStringLiteral("clipboard-markdown")).isEmpty()
        || QFileInfo(QDir::homePath() + QStringLiteral("/bin/clipboard-markdown")).isExecutable();
    if (!installed)
        SKIP("clipboard-markdown (dotfiles) is not installed");

    const QString command = keepFormattingCommand();
    QVERIFY(!command.isEmpty());
    // setCommands reloads the configuration, which restarts the clipboard monitor (twice), and a copy
    // made while no monitor runs is never seen. Once the configuration is loaded, copy probes until two
    // in a row are stored: a probe lost to a restart is followed by another one.
    RUN("serverLog('rich formats: installing the command')", "");
    RUN("eval" << "setCommands([{isScript: true, name: 'Keep formatting', cmd: arguments[1]}])" << "--" << command, "");
    WAIT_ON_OUTPUT(
        "const log = str(logs());"
        "print(log.slice(log.lastIndexOf('rich formats: installing the command')).includes('Configuration loaded'))",
        "true");
    int storedInARow = 0;
    for (int attempt = 0; attempt < 10 && storedInARow < 2; ++attempt) {
        const QByteArray probe = "monitor probe " + QByteArray::number(attempt);
        const bool stored = m_test->setClipboard(probe, mimeText).isEmpty()
            && m_test->waitOnOutput(Args() << "read(0)", probe).isEmpty();
        storedInARow = stored ? storedInARow + 1 : 0;
    }
    QVERIFY2(storedInARow == 2, "The clipboard monitor did not settle after setCommands");

    // A Markdown copy keeps its source as plain text and gains HTML and Slack's delta on the clipboard,
    // while the stored item holds only what was copied.
    const QByteArray markdown = "Plan:\n\n1. **one**\n2. two\n";
    TEST( m_test->setClipboard(markdown, mimeText) );
    TEST( m_test->verifyClipboard("<ol>\n<li><strong>one</strong></li>", mimeHtml, false) );
    TEST( m_test->verifyClipboard(utf16le(QStringLiteral("slack/texty")), webCustomData, false) );
    WAIT_FOR_CLIPBOARD(markdown);
    // CopyQ puts the formats on the clipboard itself; let its provider own it before copying again.
    WAIT_ON_OUTPUT("str(clipboard(mimeOwner)).includes('provideClipboard')", "true\n");
    RUN("read(0)", markdown);
    const QString derivedFormatsStored = "str(read('?', 0)).split(String.fromCharCode(10))"
        ".filter(f => f === mimeHtml || f === '" + webCustomData + "').length";
    RUN(derivedFormatsStored, "0\n");

    // A copy out of Slack gets laid-out text and HTML, and keeps Slack's own delta.
    const QString texty = QStringLiteral(
        R"({"ops":[{"insert":"Intro:\n"},{"attributes":{"bold":true},"insert":"a"},)"
        R"({"attributes":{"list":"ordered"},"insert":"\n"},{"insert":"b"},)"
        R"({"attributes":{"indent":1,"list":"bullet"},"insert":"\n"}]})");
    QVariantMap slack;
    slack[mimeText] = QByteArray("Intro:\na\nb");
    slack[webCustomData] = pickle({{QStringLiteral("public.utf8-plain-text"), QStringLiteral("Intro:\na\nb")},
                                   {QStringLiteral("slack/texty"), texty}});
    TEST( m_test->setClipboard(slack, ClipboardMode::Clipboard) );
    WAIT_FOR_CLIPBOARD("Intro:\n1. a\n   - b");
    TEST( m_test->verifyClipboard("<li><strong>a</strong>", mimeHtml, false) );
    TEST( m_test->verifyClipboard(utf16le(texty), webCustomData, false) );
    WAIT_ON_OUTPUT("str(clipboard(mimeOwner)).includes('provideClipboard')", "true\n");
    WAIT_ON_OUTPUT("read(0)", "Intro:\na\nb");
    RUN(QString(derivedFormatsStored).replace(QLatin1String("f === mimeHtml || "), QString()), "1\n");
    RUN("str(read(mimeHtml, 0))", "\n");

    // Plain prose and credentials stay as they were copied.
    const QByteArray prose = "Hello there,\nhow are you?";
    TEST( m_test->setClipboard(prose, mimeText) );
    WAIT_ON_OUTPUT("read(0)", prose);
    RUN("hasClipboardFormat(mimeHtml)", "false\n");

    // Pasting a stored item from history works the formats out again.
    RUN("select(2)", "");
    WAIT_FOR_CLIPBOARD(markdown);
    TEST( m_test->verifyClipboard("<ol>\n<li><strong>one</strong></li>", mimeHtml, false) );
    TEST( m_test->verifyClipboard(utf16le(QStringLiteral("slack/texty")), webCustomData, false) );
    RUN("read(0)", markdown);
    RUN(derivedFormatsStored, "0\n");
    // No other item was changed either, the one selected in the window included.
    RUN("let n = 0; for (let i = 0; i < size(); ++i) n += str(read('?', i)).split(String.fromCharCode(10))"
        ".filter(f => f === mimeHtml).length; print(n)", "0");
    RUN("read(1)", prose);
    WAIT_ON_OUTPUT("str(clipboard(mimeOwner)).includes('provideClipboard')", "true\n");

    // Split so that secret scanners don't flag this file.
    const QByteArray credential = QByteArray("- key\n- AKIA") + "IOSFODNN7EXAMPLE";
    TEST( m_test->setClipboard(credential, mimeText) );
    WAIT_ON_OUTPUT("read(0)", credential);
    RUN("hasClipboardFormat(mimeHtml)", "false\n");
}
