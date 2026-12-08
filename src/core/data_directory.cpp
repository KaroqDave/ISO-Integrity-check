#include "core/data_directory.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QSettings>

namespace iso {
namespace {

QString& overriddenDirectory()
{
    static QString directory;
    return directory;
}

// Whether `path` is `folder` or inside it.
bool isWithin(const QString& path, const QString& folder)
{
    const QString canonicalPath = QFileInfo(path).canonicalFilePath();
    const QString canonicalFolder = QFileInfo(folder).canonicalFilePath();
    if (canonicalPath.isEmpty() || canonicalFolder.isEmpty()) {
        return false;
    }
    return canonicalPath == canonicalFolder || canonicalPath.startsWith(canonicalFolder + QLatin1Char('/'));
}

QString programDirectory()
{
    const QString programFolder = QCoreApplication::applicationDirPath();
    // The AppImage runtime mounts the image at $APPDIR and names the image
    // file in $APPIMAGE. Both are passed on to anything the app starts, so
    // they count only for a program inside that mount.
    const QString appImage = qEnvironmentVariable("APPIMAGE");
    const QString appDir = qEnvironmentVariable("APPDIR");
    if (!appImage.isEmpty() && !appDir.isEmpty() && isWithin(programFolder, appDir)) {
        return QFileInfo(appImage).absolutePath();
    }
    return programFolder;
}

} // namespace

QString dataDirectory()
{
    if (!overriddenDirectory().isEmpty()) {
        return overriddenDirectory();
    }
    return QDir(programDirectory()).filePath(QString::fromLatin1(DataFolderName));
}

void setDataDirectory(const QString& directory)
{
    overriddenDirectory() = directory;
}

void keepQtSettingsInDataDirectory()
{
    const QString directory = dataDirectory();
    QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, directory);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, directory);
}

} // namespace iso
