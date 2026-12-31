#pragma once

#include <functional>
#include <optional>
#include <QObject>
#include <QSettings>
#include <QStringList>
#include <QSystemTrayIcon>
#include <QMenu>
#include <QTimer>

#include "IpcClient.hpp"
#include "MainWindow.hpp"
#include "PreferencesDialog.hpp"
#include "OnboardingDialog.hpp"

class TrayCoordinator : public QObject {
    Q_OBJECT
public:
    explicit TrayCoordinator(
        IpcClient *client,
        QObject *parent = nullptr,
        QSettings *settings = nullptr
    );
    ~TrayCoordinator() override;

    struct FolderOpenCommand {
        QString program;
        QStringList arguments;
    };

    void start(bool trayAvailable);
    void initTray();
    void setFolderOpener(std::function<void(const QString &)> opener);
    static std::optional<FolderOpenCommand> buildNewWindowFileManagerCommand(
        const QString &defaultDesktopFile,
        const QString &dolphinExecutable,
        const QString &folderPath
    );

    MainWindow *mainWindow();
    PreferencesDialog *preferencesDialog();
    OnboardingDialog *onboardingDialog() const { return m_onboardingDialog; }
    bool shouldShowOnboarding() const;
    bool runOnboardingIfNeeded(bool blocking = true);

    bool isStatusInflight() const { return m_statusInflight; }
    QString lastStatus() const { return m_lastStatus; }
    int notificationCount() const { return m_notificationCount; }
    QString lastNotificationTitle() const { return m_lastNotificationTitle; }
    QString lastNotificationMessage() const { return m_lastNotificationMessage; }

signals:
    void notificationShown(const QString &title, const QString &message);

public slots:
    void pollStatus();

private slots:
    void onOpenFolder();
    void onTogglePause();
    void onRefresh();
    void onShowActivity();
    void onShowPreferences();
    void onTrayActivated(QSystemTrayIcon::ActivationReason reason);

private:
    QIcon createStatusIcon(const QString &status);
    void showTrayNotification(
        const QString &title,
        const QString &message,
        QSystemTrayIcon::MessageIcon icon = QSystemTrayIcon::Warning
    );

    IpcClient *m_client;
    QSystemTrayIcon *m_trayIcon;
    QMenu *m_menu;
    QTimer *m_timer;
    QTimer m_openFolderTimer;
    std::function<void(const QString &)> m_folderOpener;

    QAction *m_quotaAction;
    QAction *m_actOpenApp;
    QAction *m_actOpenFolder;
    QAction *m_actPauseResume;
    QAction *m_actRefresh;
    QAction *m_actPreferences;
    QAction *m_actQuit;

    MainWindow *m_mainWindow;
    PreferencesDialog *m_prefDialog;
    OnboardingDialog *m_onboardingDialog;
    QSettings *m_settings;
    QString m_mountPoint;
    bool m_isPaused;
    QString m_lastStatus;
    bool m_statusInflight;
    bool m_hasSeenAuthSuccess;
    bool m_authExpiredNotified;
    int m_lastErrorCount;
    QString m_lastNotifiedError;
    int m_notificationCount;
    QString m_lastNotificationTitle;
    QString m_lastNotificationMessage;
};
