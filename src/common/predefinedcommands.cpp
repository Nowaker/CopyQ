// SPDX-License-Identifier: GPL-3.0-or-later

#include "predefinedcommands.h"

#include "common/command.h"
#include "common/globalshortcutcommands.h"
#include "common/mimetypes.h"
#include "common/shortcuts.h"
#include "common/textdata.h"
#include "gui/icons.h"
#include "gui/fromiconid.h"
#include "platform/platformnativeinterface.h"

#include <QCoreApplication>

namespace {

Command *newCommand(QVector<Command> *commands)
{
    commands->append(Command());
    return &commands->last();
}

class AddCommandDialog final
{
    Q_DECLARE_TR_FUNCTIONS(AddCommandDialog)
};

} // namespace

QVector<Command> predefinedCommands()
{
    const QRegularExpression reURL("^(https?|ftps?|file)://");
    const QRegularExpression reNotURL("^(?!(http|ftp)s?://)");

    QVector<Command> commands = globalShortcutCommands();
    Command *c;

    commands.prepend(Command());
    c = &commands.first();
    c->name = AddCommandDialog::tr("New command");
    c->icon = fromIconId(IconFile);
    c->input = c->output = QString();
    c->wait = c->automatic = c->remove = false;
    c->sep = QLatin1String("\\n");

    c = newCommand(&commands);
    c->name = AddCommandDialog::tr("Ignore items with no or single character");
    c->icon = fromIconId(IconCircleExclamation);
    c->cmd  = R"(function hasEmptyOrSingleCharText() {
    if (dataFormats().includes(mimeText)) {
        const text = str(data(mimeText));
        if (/^\s*.?\s*$/.test(text)) {
            serverLog('Ignoring text with single or no character');
            return true;
        }
    }
    return false;
}

function overrideFunction(fn) {
    const oldFn = global[fn];
    global[fn] = function() {
        if (!hasEmptyOrSingleCharText()) {
            oldFn();
        }
    }
}

overrideFunction('onClipboardChanged');
overrideFunction('provideClipboard');
overrideFunction('provideSelection');
    )";
    c->isScript = true;

    // The conversion is `clipboard-markdown enrich` (dotfiles, on opencode-tools' _lib/rich-clipboard),
    // the same one Flycut ports to Objective-C, so a copy is enriched the same way on Linux and the Mac.
    // Its marker in the web custom data keeps either side from enriching a copy twice. Items store only
    // what the copying app offered; the added formats go on the clipboard alone, and provideClipboard,
    // which runs whenever CopyQ itself sets the clipboard, works them out again from the stored ones.
    c = newCommand(&commands);
    c->name = AddCommandDialog::tr("Keep formatting of Markdown and Slack copies");
    c->icon = fromIconId(IconMarkdown);
    c->cmd  = R"(// Adds HTML and Slack's rich-text format to a Markdown copy (its plain text stays the Markdown),
// and laid-out text and HTML to a copy out of Slack, so pasting keeps lists, bold and links.
// They are put on the clipboard but never stored: pasting a stored item adds them again.
// Needs `clipboard-markdown` on PATH or in ~/bin.
const richWebCustomData = 'chromium/x-web-custom-data';
const richMarkdown = 'text/markdown';
// Set on the clipboard data that already carries the added formats, so its provider does not run the
// converter again; that would delay taking the clipboard past the user's next copy.
const richFormatsAdded = 'application/x-copyq-rich-formats-added';

function richFormatsRun(request) {
    for (const command of ['clipboard-markdown', str(env('HOME')) + '/bin/clipboard-markdown']) {
        let result;
        try {
            result = execute(command, 'enrich', null, request);
        } catch (e) {
            continue;
        }
        if (!result)
            continue;
        if (result.exit_code !== 0) {
            serverLog('clipboard-markdown enrich exited with ' + result.exit_code);
            return null;
        }
        return JSON.parse(str(result.stdout));
    }
    serverLog('clipboard-markdown not found');
    return null;
}

// Starting the converter for every copy would be slow, so only copies that may need it ask.
function richFormatsEnrichment() {
    const formats = dataFormats();
    if (str(data(mimeHidden)) === '1' || str(data(richFormatsAdded)) === '1')
        return null;
    if (formats.some(format => /^image\/|^video\/|^audio\/|^text\/uri-list$/.test(format)))
        return null;
    const text = formats.includes(mimeText) ? str(data(mimeText)) : '';
    const html = formats.includes(mimeHtml) ? str(data(mimeHtml)) : '';
    const hasCustomData = formats.includes(richWebCustomData);
    const hasMarkdown = formats.includes(richMarkdown);
    const mayBeMarkdown = text.trim().includes('\n') && /[*_~`#>|]|\]\(|^\s*([-+*]|\d+[.)])\s/m.test(text);
    if (!hasCustomData && !hasMarkdown && !html.includes('data-stringify-type') && !mayBeMarkdown)
        return null;
    if (text && typeof credentialRule === 'function' && credentialRule(text))
        return null;
    const request = {};
    if (text)
        request.text = text;
    if (html)
        request.html = html;
    if (hasMarkdown)
        request.markdown = str(data(richMarkdown));
    if (hasCustomData)
        request.webCustomData = toBase64(data(richWebCustomData));
    const enrichment = richFormatsRun(JSON.stringify(request));
    return enrichment && enrichment.kind ? enrichment : null;
}

const richFormatsOnClipboardChanged = global.onClipboardChanged;
global.onClipboardChanged = function() {
    let enrichment = null;
    try {
        enrichment = isClipboard() ? richFormatsEnrichment() : null;
    } catch (e) {
        serverLog('Keeping formatting failed: ' + e);
    }
    const copied = enrichment ? str(data(mimeText)) : '';
    richFormatsOnClipboardChanged();
    // The added formats go on the clipboard, unless something else was copied meanwhile.
    if (!enrichment || !hasData() || str(clipboard()) !== copied)
        return;
    const item = {};
    for (const format of dataFormats()) {
        if (!format.startsWith('application/x-copyq-'))
            item[format] = data(format);
    }
    item[mimeText] = enrichment.text;
    item[mimeHtml] = enrichment.html;
    item[richWebCustomData] = fromBase64(enrichment.webCustomData);
    item[richFormatsAdded] = '1';
    try {
        copy(item);
    } catch (e) {
        serverLog('Keeping formatting failed to set the clipboard: ' + e);
    }
};

const richFormatsProvideClipboard = global.provideClipboard;
global.provideClipboard = function() {
    try {
        const enrichment = richFormatsEnrichment();
        if (enrichment) {
            setData(mimeText, enrichment.text);
            setData(mimeHtml, enrichment.html);
            setData(richWebCustomData, fromBase64(enrichment.webCustomData));
        }
    } catch (e) {
        serverLog('Keeping formatting failed: ' + e);
    }
    richFormatsProvideClipboard();
};

const richFormatsToSave = global.clipboardFormatsToSave;
global.clipboardFormatsToSave = function() {
    const formats = richFormatsToSave();
    for (const format of [richWebCustomData, richMarkdown]) {
        if (!formats.includes(format))
            formats.push(format);
    }
    return formats;
};
    )";
    c->isScript = true;

    c = newCommand(&commands);
    c->name = AddCommandDialog::tr("Open in &Browser");
    c->re   = reURL;
    c->icon = fromIconId(IconGlobe);
    c->cmd  = QStringLiteral("copyq open %1");
    c->hideWindow = true;
    c->inMenu = true;

    c = newCommand(&commands);
    c->name = AddCommandDialog::tr("Paste as Plain Text");
    c->input = mimeText;
    c->icon = fromIconId(IconPaste);
    c->cmd  = QStringLiteral("copyq:") + pasteAsPlainTextScript("input()");
    c->hideWindow = true;
    c->inMenu = true;

    c = newCommand(&commands);
    c->name = AddCommandDialog::tr("Autoplay videos");
    c->re   = QRegularExpression("^http://.*\\.(mp4|avi|mkv|wmv|flv|ogv)$");
    c->icon = fromIconId(IconCirclePlay);
    c->cmd  = QStringLiteral("copyq open %1");
    c->automatic = true;
    c->hideWindow = true;
    c->inMenu = true;

    c = newCommand(&commands);
    c->name = AddCommandDialog::tr("Copy URL (web address) to other tab");
    c->re   = reURL;
    c->icon = fromIconId(IconCopy);
    c->tab  = QStringLiteral("&web");
    c->automatic = true;

    c = newCommand(&commands);
    c->name = AddCommandDialog::tr("Create thumbnail (needs ImageMagick)");
    c->icon = fromIconId(IconImage);
    c->cmd  = QStringLiteral("convert - -resize 92x92 png:-");
    c->input = QStringLiteral("image/png");
    c->output = QStringLiteral("image/png");
    c->inMenu = true;

    c = newCommand(&commands);
    c->name = AddCommandDialog::tr("Create QR Code from URL (needs qrencode)");
    c->re   = reURL;
    c->icon = fromIconId(IconQrcode);
    c->cmd  = QStringLiteral("qrencode -o - -t PNG -s 6");
    c->input = mimeText;
    c->output = QStringLiteral("image/png");
    c->inMenu = true;

    const auto todoTab = AddCommandDialog::tr("Tasks", "Tab name for some predefined commands");
    const auto todoTabQuoted = quoteString(todoTab);
    c = newCommand(&commands);
    c->name = AddCommandDialog::tr("Add to %1 tab", "%1 is quoted Tasks tab name")
            .arg(todoTabQuoted);
    c->icon = fromIconId(IconShare);
    c->tab  = todoTab;
    c->input = mimeText;
    c->inMenu = true;

    c = newCommand(&commands);
    c->name = AddCommandDialog::tr("Move to %1 tab", "%1 is quoted Tasks tab name")
            .arg(todoTabQuoted);
    c->icon = fromIconId(IconShare);
    c->tab  = todoTab;
    c->remove = true;
    c->inMenu = true;

    c = newCommand(&commands);
    c->name = AddCommandDialog::tr("Ignore copied files");
    c->re   = reNotURL;
    c->icon = fromIconId(IconCircleExclamation);
    c->input = mimeUriList;
    c->remove = true;
    c->automatic = true;

    if ( platformNativeInterface()->canGetWindowTitle() ) {
        c = newCommand(&commands);
        c->name = AddCommandDialog::tr("Ignore *\"Password\"* window");
        c->wndre = QRegularExpression(AddCommandDialog::tr("Password"));
        c->icon = fromIconId(IconAsterisk);
        c->remove = true;
        c->automatic = true;
        c->cmd = QStringLiteral("copyq ignore");
    }

    c = newCommand(&commands);
    c->name = AddCommandDialog::tr("Move to Trash");
    c->icon = fromIconId(IconTrash);
    c->inMenu = true;
    c->tab  = AddCommandDialog::tr("(trash)");
    c->remove = true;

    c = newCommand(&commands);
    c->name = AddCommandDialog::tr("Clear Current Tab");
    c->icon = fromIconId(IconBroom);
    c->inMenu = true;
    c->cmd = QStringLiteral("copyq: ItemSelection(selectedTab()).selectRemovable().removeAll()");
    c->matchCmd = QStringLiteral("copyq: tab(selectedTab()); if (size() == 0) fail()");

    return commands;
}
