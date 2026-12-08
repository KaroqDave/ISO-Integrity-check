#include "gui/app_settings.h"

#include <QDir>
#include <QFileInfo>
#include <QSettings>
#include <QStandardPaths>

namespace iso {
namespace {

constexpr auto SettingsOrganization = "KaroqDave";
constexpr auto SettingsApplication = "ISO Integrity Check";

// Through QSettings::defaultFormat() rather than the organization/application
// constructor, which always means the native store (the registry, on Windows).
// The default is the native store too, so nothing changes for the app, but a
// test can point settings at a temporary INI file instead of the user's own.
QSettings openSettings()
{
    return QSettings(
        QSettings::defaultFormat(),
        QSettings::UserScope,
        QString::fromLatin1(SettingsOrganization),
        QString::fromLatin1(SettingsApplication));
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
