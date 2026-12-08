#pragma once

#include <QString>

class QWidget;

namespace iso {

// Asks for a file to open, as QFileDialog::getOpenFileName does, but leaves
// nothing behind outside the app's folder. Qt's file dialog keeps the folders
// it visited in Qt's settings; on Windows those are in the registry, which no
// setting moves, so there the system's own dialog is used directly, and told
// not to add the file to the user's recent items. `filter` takes Qt's form,
// "Keys (*.asc *.gpg);;All files (*)". Empty when the user cancels.
QString chooseFileToOpen(QWidget* parent, const QString& caption, const QString& directory, const QString& filter);

// Qt's form of a filter in the Windows dialog's: for each entry its name, a
// NUL, its patterns joined by ";" and a NUL, and one more NUL at the end.
// "All files (*)" becomes "All files (*)\0*.*\0\0".
QString windowsFileFilter(const QString& filter);

} // namespace iso
