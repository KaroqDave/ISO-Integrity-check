#include "gui/file_dialogs.h"

#include <QDir>
#include <QStringList>
#include <QWidget>

#ifdef Q_OS_WIN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <commdlg.h>

#include <string>
#include <vector>
#else
#include <QFileDialog>
#endif

namespace iso {

QString windowsFileFilter(const QString& filter)
{
    QString result;
    for (const QString& entry : filter.split(QStringLiteral(";;"), Qt::SkipEmptyParts)) {
        const QString name = entry.trimmed();
        QStringList patterns;
        const qsizetype open = name.lastIndexOf(QLatin1Char('('));
        const qsizetype close = name.lastIndexOf(QLatin1Char(')'));
        if (open >= 0 && close > open) {
            patterns = name.mid(open + 1, close - open - 1).split(QLatin1Char(' '), Qt::SkipEmptyParts);
        }
        for (QString& pattern : patterns) {
            if (pattern == QStringLiteral("*")) {
                pattern = QStringLiteral("*.*");
            }
        }
        if (patterns.isEmpty()) {
            patterns.append(QStringLiteral("*.*"));
        }
        result += name + QChar(0) + patterns.join(QLatin1Char(';')) + QChar(0);
    }
    return result + QChar(0);
}

#ifdef Q_OS_WIN

QString chooseFileToOpen(QWidget* parent, const QString& caption, const QString& directory, const QString& filter)
{
    // toStdWString() keeps the NULs: it copies size() characters.
    const std::wstring filters = windowsFileFilter(filter).toStdWString();
    const std::wstring title = caption.toStdWString();
    const std::wstring initialDirectory = QDir::toNativeSeparators(directory).toStdWString();
    // Room for a long path, which the dialog can return.
    std::vector<wchar_t> file(32768, L'\0');

    OPENFILENAMEW request{};
    request.lStructSize = sizeof(request);
    request.hwndOwner = parent ? reinterpret_cast<HWND>(parent->window()->winId()) : nullptr;
    request.lpstrFilter = filters.c_str();
    request.nFilterIndex = 1;
    request.lpstrFile = file.data();
    request.nMaxFile = static_cast<DWORD>(file.size());
    request.lpstrInitialDir = initialDirectory.empty() ? nullptr : initialDirectory.c_str();
    request.lpstrTitle = title.c_str();
    // OFN_DONTADDTORECENT keeps a shortcut to the file out of the user's
    // Recent items, and OFN_NOCHANGEDIR leaves the working directory alone.
    request.Flags = OFN_EXPLORER | OFN_ENABLESIZING | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY |
                    OFN_NOCHANGEDIR | OFN_DONTADDTORECENT;
    if (!GetOpenFileNameW(&request)) {
        return {};
    }
    return QDir::fromNativeSeparators(QString::fromWCharArray(file.data()));
}

#else

QString chooseFileToOpen(QWidget* parent, const QString& caption, const QString& directory, const QString& filter)
{
    // Qt keeps what its dialog remembers in QtProject.conf, which
    // keepQtSettingsInDataDirectory() has moved into the app's folder.
    return QFileDialog::getOpenFileName(parent, caption, directory, filter);
}

#endif

} // namespace iso
