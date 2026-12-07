#include <QApplication>
#include <QSystemTrayIcon>
#include <QIcon>
#include <QFile>

#include "IpcClient.hpp"
#include "OnboardingDialog.hpp"
#include "TrayCoordinator.hpp"

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    app.setOrganizationName(OnboardingDialog::kSettingsOrganization);
    app.setApplicationName("neutron-drive-gui");
    app.setApplicationDisplayName("Neutron Drive");
    app.setApplicationVersion(NEUTRON_DRIVE_VERSION);

    QString iconPath = "./assets/icons/icon-64.png";
    if (QFile::exists(iconPath)) {
        app.setWindowIcon(QIcon(iconPath));
    }

    auto *client = new IpcClient(QString(), &app);
    const QString noAutostart = qEnvironmentVariable("PROTON_DRIVE_NO_AUTOSTART_DAEMON").trimmed();
    if (noAutostart != "1" && noAutostart.compare("true", Qt::CaseInsensitive) != 0) {
        client->ensureDaemonRunning();
    }
    auto *tray = new TrayCoordinator(client, &app);
    tray->start(QSystemTrayIcon::isSystemTrayAvailable());

    return app.exec();
}
