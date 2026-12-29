#pragma once

#include <QButtonGroup>
#include <QLabel>
#include <QMainWindow>
#include <QPushButton>
#include <QStackedWidget>
#include <QTableView>
#include <QTimer>

#include "ActivityTableModel.hpp"
#include "IpcClient.hpp"
#include "PreferencesDialog.hpp"
#include "QuotaWidget.hpp"
#include "SpinnerWidget.hpp"

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    enum Page {
        ActivityPage = 0,
        SettingsPage = 1,
        AboutPage = 2
    };

    explicit MainWindow(
        IpcClient *client,
        PreferencesDialog *preferences = nullptr,
        QWidget *parent = nullptr
    );

    void showPage(Page page);
    Page currentPage() const;
    void refreshActivity();
    void updateStatusSummary(
        bool authenticated,
        const QString &authMessage,
        const QString &syncStatus,
        bool isPaused,
        bool offlineMode,
        const QString &mountPoint,
        quint64 usedBytes,
        quint64 totalBytes,
        double percentUsed
    );
    void showTrayUnavailableNotice();

    PreferencesDialog *preferencesDialog() const { return m_preferences; }
    ActivityTableModel *activityModel() const { return m_activityModel; }
    QPushButton *pauseResumeButton() const { return m_btnPauseResume; }
    QLabel *syncStatusLabel() const { return m_lblSyncStatus; }
    QLabel *emptyStateLabel() const { return m_lblEmptyState; }
    QTableView *activityTable() const { return m_activityTable; }

signals:
    void openFolderRequested();
    void pauseToggleRequested();

protected:
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;

private slots:
    void onNavButtonClicked(int id);
    void onPauseResumeClicked();

private:
    void initUi();
    void applyDarkTheme();
    QWidget *buildSidebar();
    QWidget *buildActivityPage();
    QWidget *buildAboutPage();
    void updateSyncStateUi(const QString &syncStatus, bool isPaused, bool offlineMode);
    void updateEmptyState();

    IpcClient *m_client;
    PreferencesDialog *m_preferences;
    QString m_mountPoint;
    bool m_isPaused;
    bool m_activityInflight;

    QButtonGroup *m_navGroup;
    QPushButton *m_navActivity;
    QPushButton *m_navComputer;
    QPushButton *m_navSettings;
    QPushButton *m_navAbout;

    QLabel *m_lblAvatar;
    QLabel *m_lblAccountName;
    QLabel *m_lblAccountDetail;
    QuotaWidget *m_quotaWidget;
    QPushButton *m_btnOpenFolder;

    QStackedWidget *m_stack;

    // Activity page
    QPushButton *m_btnPauseResume;
    SpinnerWidget *m_spinner;
    QLabel *m_lblSyncStatus;
    QTableView *m_activityTable;
    QLabel *m_lblEmptyState;
    ActivityTableModel *m_activityModel;

    // About page
    QLabel *m_lblAboutMount;
    QLabel *m_lblAboutStatus;

    QTimer *m_pollTimer;
};
