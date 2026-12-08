#include "core/data_directory.h"
#include "gui/app_settings.h"
#include "gui/main_window.h"
#include "gui/theme.h"

#include <QApplication>
#include <QIcon>

#ifndef ISO_APP_VERSION
#define ISO_APP_VERSION "0.0.0-dev"
#endif

namespace {

struct LaunchOptions {
    QStringList paths;
    bool autoVerify = false;
};

LaunchOptions parseLaunchOptions(const QStringList& arguments)
{
    LaunchOptions options;
    for (const QString& arg : arguments) {
        if (arg == QStringLiteral("--verify")) {
            options.autoVerify = true;
        } else if (!arg.startsWith(QLatin1Char('-'))) {
            options.paths.append(arg);
        }
    }
    return options;
}

} // namespace

int main(int argc, char* argv[])
{
    QApplication app(argc, argv);
    QApplication::setOrganizationName(QStringLiteral("KaroqDave"));
    QApplication::setApplicationName(QStringLiteral("ISO Integrity Check"));
    QApplication::setApplicationVersion(QStringLiteral(ISO_APP_VERSION));
    // Before anything reads settings: nothing is to be written outside the
    // app's folder, Qt's own settings included.
    iso::keepQtSettingsInDataDirectory();

    QApplication::setWindowIcon(QIcon(QStringLiteral(":/icons/app.ico")));

    const iso::AppSettings settings = iso::loadAppSettings();
    iso::applyTheme(app, settings.theme);

    MainWindow window(settings.theme);
    // The first argument is the program itself.
    const LaunchOptions launchOptions = parseLaunchOptions(app.arguments().mid(1));
    if (!launchOptions.paths.isEmpty()) {
        window.handleLaunchArgs(launchOptions.paths, launchOptions.autoVerify);
    }
    window.show();

    return app.exec();
}
