#pragma once

#include <QString>

// Everything the app and the command-line tool save is kept in one folder next
// to the program, and nothing is written anywhere else on the computer: no
// registry keys, nothing in the user's profile. Deleting the program's folder
// removes every trace of it.
namespace iso {

// The folder's name, next to the program.
inline constexpr char DataFolderName[] = "ISO Integrity Check data";

// "<the program's folder>/ISO Integrity Check data". For an AppImage, the
// folder holding the .AppImage file: the program itself runs from a read-only
// image mounted elsewhere while it runs. Needs a QCoreApplication.
QString dataDirectory();

// Keeps data in `directory` instead, for tests. Empty goes back to the default.
void setDataDirectory(const QString& directory);

// Points the settings Qt keeps for itself at dataDirectory() too: its file
// dialog records the folders it visited, in ~/.config/QtProject.conf by
// default on Linux. On Windows Qt keeps them in the registry, which cannot be
// redirected, so the app does not use Qt's file dialog there (file_dialogs.h).
// Call once the QCoreApplication exists, before anything reads settings.
void keepQtSettingsInDataDirectory();

} // namespace iso
