#include "gui/app_settings.h"

#include "core/data_directory.h"

#include <QDir>
#include <QFileInfo>
#include <QSettings>
#include <QStandardPaths>

namespace iso {
namespace {

// An INI file in the app's data folder, next to the program, rather than the
// registry or the user's profile (data_directory.h).
QSettings openSettings()
{
    return QSettings(QDir(dataDirectory()).filePath(QStringLiteral("settings.ini")), QSettings::IniFormat);
}

} // namespace

AppSettings loadAppSettings()
{
    QSettings settings = openSettings();
    AppSettings result;
    if (settings.contains(QStringLiteral("theme"))) {
        result.theme = themeFromSettings(settings.value(QStringLiteral("theme")).toInt());
    }
    if (settings.contains(QStringLiteral("geometry"))) {
        result.geometry = settings.value(QStringLiteral("geometry")).toByteArray();
    }
    result.lastIsoDir = settings.value(QStringLiteral("lastIsoDir")).toString();
    result.lastChecksumDir = settings.value(QStringLiteral("lastChecksumDir")).toString();
    result.unbufferedReads = settings.value(QStringLiteral("unbufferedReads"), false).toBool();
    result.findChecksumFiles = settings.value(QStringLiteral("findChecksumFiles"), true).toBool();
    return result;
}

void saveAppSettings(const AppSettings& settings)
{
    QSettings store = openSettings();
    store.setValue(QStringLiteral("theme"), themeToSettings(settings.theme));
    store.setValue(QStringLiteral("geometry"), settings.geometry);
    store.setValue(QStringLiteral("lastIsoDir"), settings.lastIsoDir);
    store.setValue(QStringLiteral("lastChecksumDir"), settings.lastChecksumDir);
    store.setValue(QStringLiteral("unbufferedReads"), settings.unbufferedReads);
    store.setValue(QStringLiteral("findChecksumFiles"), settings.findChecksumFiles);
}

QString browseStartDirectory(const QString& savedDir)
{
    if (!savedDir.isEmpty() && QDir(savedDir).exists()) {
        return savedDir;
    }
    return QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation);
}

void rememberBrowseDirectory(QSettings& settings, const QString& key, const QString& filePath)
{
    const QString dir = QFileInfo(filePath).absolutePath();
    if (!dir.isEmpty()) {
        settings.setValue(key, dir);
    }
}

} // namespace iso
