#include "MainWindow.hpp"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QHideEvent>
#include <QIcon>
#include <QJsonArray>
#include <QJsonObject>
#include <QPainter>
#include <QPixmap>
#include <QPointer>
#include <QShowEvent>
#include <QStandardPaths>
#include <QVBoxLayout>
#include <algorithm>

#ifndef NEUTRON_DRIVE_VERSION
#define NEUTRON_DRIVE_VERSION "dev"
#endif

namespace {

QPixmap loadBrandIcon(int size) {
    if (QIcon::hasThemeIcon("neutron-drive")) {
        QIcon themeIcon = QIcon::fromTheme("neutron-drive");
        if (!themeIcon.isNull()) {
            QPixmap px = themeIcon.pixmap(size, size);
            if (!px.isNull()) {
                return px;
            }
        }
    }

    const QString relPath = QString("icons/hicolor/%1x%1/apps/neutron-drive.png").arg(size);
    const QString found = QStandardPaths::locate(QStandardPaths::GenericDataLocation, relPath);
    if (!found.isEmpty() && QFile::exists(found)) {
        QPixmap px(found);
        if (!px.isNull()) {
            return px.scaled(size, size, Qt::KeepAspectRatio, Qt::SmoothTransformation);
        }
    }

    const QString appDir = QCoreApplication::applicationDirPath();
    const QStringList candidates = {
        appDir + QString("/../assets/icons/icon-%1.png").arg(size),
        appDir + "/../assets/icons/icon-64.png",
        "./assets/icons/icon-64.png",
    };
    for (const QString &path : candidates) {
        if (QFile::exists(path)) {
            QPixmap px(path);
            if (!px.isNull()) {
                return px.scaled(size, size, Qt::KeepAspectRatio, Qt::SmoothTransformation);
            }
        }
    }

    QPixmap fallback(size, size);
    fallback.fill(Qt::transparent);
    QPainter p(&fallback);
    p.setRenderHint(QPainter::Antialiasing);
    p.setBrush(QColor("#6d4aff"));
    p.setPen(Qt::NoPen);
    const int m = std::max(2, size / 16);
    const int r = std::max(4, size / 5);
    p.drawRoundedRect(m, m, size - 2 * m, size - 2 * m, r, r);
    p.setBrush(Qt::NoBrush);
    p.setPen(QPen(QColor("#ede9fe"), std::max(1.5, size / 14.0)));
    const int pad = std::max(5, size / 4);
    p.drawEllipse(pad, pad, size - 2 * pad, size - 2 * pad);
    p.setBrush(Qt::white);
    p.setPen(Qt::NoPen);
    const int dotR = std::max(2, size / 8);
    p.drawEllipse(QPoint(size / 2, size / 2), dotR, dotR);
    return fallback;
}

} // namespace

MainWindow::MainWindow(
    IpcClient *client,
    PreferencesDialog *preferences,
    QWidget *parent
)
    : QMainWindow(parent)
    , m_client(client)
    , m_preferences(preferences)
    , m_mountPoint(QDir::homePath() + "/NeutronDrive")
    , m_isPaused(false)
    , m_activityInflight(false)
    , m_navGroup(new QButtonGroup(this))
    , m_navActivity(nullptr)
    , m_navComputer(nullptr)
    , m_navSettings(nullptr)
    , m_navAbout(nullptr)
    , m_lblAvatar(nullptr)
    , m_lblAccountName(nullptr)
    , m_lblAccountDetail(nullptr)
    , m_quotaWidget(nullptr)
    , m_btnOpenFolder(nullptr)
    , m_stack(nullptr)
    , m_btnPauseResume(nullptr)
    , m_spinner(nullptr)
    , m_lblSyncStatus(nullptr)
    , m_activityTable(nullptr)
    , m_lblEmptyState(nullptr)
    , m_activityModel(new ActivityTableModel(this))
    , m_lblAboutMount(nullptr)
    , m_lblAboutStatus(nullptr)
    , m_pollTimer(new QTimer(this))
{
    if (!m_preferences) {
        m_preferences = new PreferencesDialog(m_client, this);
    }

    initUi();
    applyDarkTheme();

    m_pollTimer->setInterval(1500);
    connect(m_pollTimer, &QTimer::timeout, this, &MainWindow::refreshActivity);

    if (m_preferences) {
        connect(
            m_preferences,
            &PreferencesDialog::statusUpdated,
            this,
            [this](
                bool authenticated,
                const QString &authMessage,
                bool,
                const QString &mountPoint,
                int,
                const QString &
            ) {
                if (!mountPoint.isEmpty()) {
                    m_mountPoint = mountPoint;
                    if (m_lblAboutMount) {
                        m_lblAboutMount->setText(tr("Mount point: %1").arg(mountPoint));
                    }
                }
                if (m_lblAvatar) {
                    m_lblAvatar->setText(authenticated ? "ND" : "?");
                }
                if (m_lblAccountName) {
                    m_lblAccountName->setText(authenticated ? tr("Neutron Account") : tr("Not signed in"));
                }
                if (m_lblAccountDetail) {
                    m_lblAccountDetail->setText(
                        authMessage.isEmpty()
                            ? (authenticated ? tr("Connected") : tr("Sign in via Settings"))
                            : authMessage
                    );
                }
            }
        );
    }

    showPage(ActivityPage);
}

void MainWindow::initUi() {
    setWindowTitle("Neutron Drive");
    setWindowIcon(QIcon(loadBrandIcon(64)));
    resize(900, 560);
    setMinimumSize(760, 460);

    auto *central = new QWidget(this);
    central->setObjectName("centralRoot");
    auto *rootLayout = new QHBoxLayout(central);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    rootLayout->setSpacing(0);

    rootLayout->addWidget(buildSidebar());

    m_stack = new QStackedWidget(central);
    m_stack->setObjectName("contentStack");

    // Page 0: Activity
    m_stack->addWidget(buildActivityPage());

    // Page 1: Settings (embeds existing PreferencesDialog cleanly)
    auto *settingsContainer = new QWidget(m_stack);
    settingsContainer->setObjectName("settingsPage");
    auto *settingsLayout = new QVBoxLayout(settingsContainer);
    settingsLayout->setContentsMargins(28, 24, 28, 24);
    settingsLayout->setSpacing(12);

    auto *settingsHeader = new QLabel(tr("Settings"), settingsContainer);
    settingsHeader->setObjectName("pageTitle");
    settingsLayout->addWidget(settingsHeader);

    m_preferences->setParent(settingsContainer);
    m_preferences->setWindowFlags(Qt::Widget);
    settingsLayout->addWidget(m_preferences, 1);
    m_stack->addWidget(settingsContainer);

    // Page 2: About
    m_stack->addWidget(buildAboutPage());

    rootLayout->addWidget(m_stack, 1);
    setCentralWidget(central);
}

QWidget *MainWindow::buildSidebar() {
    auto *sidebar = new QWidget(this);
    sidebar->setObjectName("sidebar");
    sidebar->setFixedWidth(228);

    auto *layout = new QVBoxLayout(sidebar);
    layout->setContentsMargins(14, 18, 14, 16);
    layout->setSpacing(6);

    // Brand row
    auto *brandRow = new QHBoxLayout();
    brandRow->setContentsMargins(6, 0, 6, 14);
    brandRow->setSpacing(10);

    auto *logoLabel = new QLabel(sidebar);
    logoLabel->setPixmap(loadBrandIcon(28));
    logoLabel->setFixedSize(28, 28);
    brandRow->addWidget(logoLabel);

    auto *brandText = new QLabel("Neutron Drive", sidebar);
    brandText->setObjectName("brandTitle");
    brandRow->addWidget(brandText);
    brandRow->addStretch();
    layout->addLayout(brandRow);

    // Navigation buttons
    m_navGroup->setExclusive(true);

    m_navActivity = new QPushButton(tr("Activity"), sidebar);
    m_navActivity->setObjectName("navButton");
    m_navActivity->setCheckable(true);
    m_navActivity->setChecked(true);
    m_navGroup->addButton(m_navActivity, ActivityPage);
    layout->addWidget(m_navActivity);

    // Computer placeholder row with "Coming soon" pill
    auto *computerRow = new QWidget(sidebar);
    computerRow->setObjectName("navDisabledRow");
    auto *compLayout = new QHBoxLayout(computerRow);
    compLayout->setContentsMargins(12, 6, 8, 6);
    compLayout->setSpacing(6);

    m_navComputer = new QPushButton(tr("Computer"), computerRow);
    m_navComputer->setObjectName("navDisabledButton");
    m_navComputer->setEnabled(false);
    compLayout->addWidget(m_navComputer);

    auto *soonBadge = new QLabel(tr("Coming soon"), computerRow);
    soonBadge->setObjectName("soonBadge");
    compLayout->addWidget(soonBadge);
    compLayout->addStretch();
    layout->addWidget(computerRow);

    m_navSettings = new QPushButton(tr("Settings"), sidebar);
    m_navSettings->setObjectName("navButton");
    m_navSettings->setCheckable(true);
    m_navGroup->addButton(m_navSettings, SettingsPage);
    layout->addWidget(m_navSettings);

    m_navAbout = new QPushButton(tr("About"), sidebar);
    m_navAbout->setObjectName("navButton");
    m_navAbout->setCheckable(true);
    m_navGroup->addButton(m_navAbout, AboutPage);
    layout->addWidget(m_navAbout);

    connect(m_navGroup, &QButtonGroup::idClicked, this, &MainWindow::onNavButtonClicked);

    layout->addStretch(1);

    // Bottom account summary
    auto *accountRow = new QHBoxLayout();
    accountRow->setContentsMargins(4, 0, 4, 6);
    accountRow->setSpacing(10);

    m_lblAvatar = new QLabel("ND", sidebar);
    m_lblAvatar->setObjectName("avatarCircle");
    m_lblAvatar->setAlignment(Qt::AlignCenter);
    m_lblAvatar->setFixedSize(34, 34);
    accountRow->addWidget(m_lblAvatar);

    auto *accountMeta = new QVBoxLayout();
    accountMeta->setSpacing(1);
    accountMeta->setContentsMargins(0, 0, 0, 0);

    m_lblAccountName = new QLabel(tr("Neutron Account"), sidebar);
    m_lblAccountName->setObjectName("accountName");
    accountMeta->addWidget(m_lblAccountName);

    m_lblAccountDetail = new QLabel(tr("Checking session..."), sidebar);
    m_lblAccountDetail->setObjectName("accountDetail");
    accountMeta->addWidget(m_lblAccountDetail);

    accountRow->addLayout(accountMeta, 1);
    layout->addLayout(accountRow);

    m_quotaWidget = new QuotaWidget(sidebar);
    m_quotaWidget->setObjectName("sidebarQuota");
    if (auto *qLayout = m_quotaWidget->layout()) {
        qLayout->setContentsMargins(4, 4, 4, 8);
    }
    layout->addWidget(m_quotaWidget);

    m_btnOpenFolder = new QPushButton(tr("Open folder"), sidebar);
    m_btnOpenFolder->setObjectName("sidebarActionButton");
    connect(m_btnOpenFolder, &QPushButton::clicked, this, [this]() {
        emit openFolderRequested();
    });
    layout->addWidget(m_btnOpenFolder);

    return sidebar;
}

QWidget *MainWindow::buildActivityPage() {
    auto *page = new QWidget(m_stack);
    page->setObjectName("activityPage");

    auto *layout = new QVBoxLayout(page);
    layout->setContentsMargins(28, 24, 28, 20);
    layout->setSpacing(12);

    // Header row
    auto *headerRow = new QHBoxLayout();
    auto *title = new QLabel(tr("Activity"), page);
    title->setObjectName("pageTitle");
    headerRow->addWidget(title);
    headerRow->addStretch();

    m_btnPauseResume = new QPushButton(tr("Pause sync"), page);
    m_btnPauseResume->setObjectName("secondaryButton");
    connect(m_btnPauseResume, &QPushButton::clicked, this, &MainWindow::onPauseResumeClicked);
    headerRow->addWidget(m_btnPauseResume);
    layout->addLayout(headerRow);

    // Status row with spinner
    auto *statusRow = new QHBoxLayout();
    statusRow->setSpacing(8);

    m_spinner = new SpinnerWidget(18, page);
    m_spinner->setColor(QColor("#8b5cf6"));
    statusRow->addWidget(m_spinner);

    m_lblSyncStatus = new QLabel(tr("Up to date"), page);
    m_lblSyncStatus->setObjectName("syncStatusLabel");
    statusRow->addWidget(m_lblSyncStatus);
    statusRow->addStretch();
    layout->addLayout(statusRow);

    // Activity table
    m_activityTable = new QTableView(page);
    m_activityTable->setObjectName("activityTable");
    m_activityTable->setModel(m_activityModel);
    m_activityTable->setShowGrid(false);
    m_activityTable->setAlternatingRowColors(false);
    m_activityTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_activityTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_activityTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_activityTable->setFocusPolicy(Qt::NoFocus);
    m_activityTable->setTextElideMode(Qt::ElideRight);
    m_activityTable->verticalHeader()->setVisible(false);
    m_activityTable->verticalHeader()->setDefaultSectionSize(44);
    m_activityTable->horizontalHeader()->setHighlightSections(false);
    m_activityTable->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    m_activityTable->horizontalHeader()->setStretchLastSection(false);
    m_activityTable->horizontalHeader()->setSectionResizeMode(ActivityTableModel::StatusColumn, QHeaderView::ResizeToContents);
    m_activityTable->horizontalHeader()->setSectionResizeMode(ActivityTableModel::FileNameColumn, QHeaderView::Stretch);
    m_activityTable->horizontalHeader()->setSectionResizeMode(ActivityTableModel::ParentFolderColumn, QHeaderView::Interactive);
    m_activityTable->horizontalHeader()->setSectionResizeMode(ActivityTableModel::SizeColumn, QHeaderView::ResizeToContents);
    m_activityTable->horizontalHeader()->setSectionResizeMode(ActivityTableModel::OperationColumn, QHeaderView::ResizeToContents);
    m_activityTable->setColumnWidth(ActivityTableModel::ParentFolderColumn, 150);
    layout->addWidget(m_activityTable, 1);

    m_lblEmptyState = new QLabel(tr("All files are up to date."), page);
    m_lblEmptyState->setObjectName("emptyStateLabel");
    m_lblEmptyState->setAlignment(Qt::AlignCenter);
    layout->addWidget(m_lblEmptyState);

    updateEmptyState();
    return page;
}

QWidget *MainWindow::buildAboutPage() {
    auto *page = new QWidget(m_stack);
    page->setObjectName("aboutPage");

    auto *layout = new QVBoxLayout(page);
    layout->setContentsMargins(28, 24, 28, 24);
    layout->setSpacing(12);

    auto *title = new QLabel(tr("About"), page);
    title->setObjectName("pageTitle");
    layout->addWidget(title);

    auto *brandRow = new QHBoxLayout();
    brandRow->setSpacing(14);
    auto *logo = new QLabel(page);
    logo->setPixmap(loadBrandIcon(48));
    logo->setFixedSize(48, 48);
    brandRow->addWidget(logo);

    auto *infoCol = new QVBoxLayout();
    infoCol->setSpacing(2);
    auto *nameLbl = new QLabel("Neutron Drive", page);
    nameLbl->setObjectName("aboutAppName");
    infoCol->addWidget(nameLbl);

    auto *verLbl = new QLabel(tr("Version %1").arg(NEUTRON_DRIVE_VERSION), page);
    verLbl->setObjectName("mutedLabel");
    infoCol->addWidget(verLbl);
    brandRow->addLayout(infoCol);
    brandRow->addStretch();
    layout->addLayout(brandRow);

    auto *desc = new QLabel(
        tr("Native Linux client and FUSE filesystem backend for end-to-end encrypted cloud storage."),
        page
    );
    desc->setObjectName("mutedLabel");
    desc->setWordWrap(true);
    layout->addWidget(desc);

    auto *divider = new QFrame(page);
    divider->setFrameShape(QFrame::HLine);
    divider->setObjectName("dividerLine");
    layout->addWidget(divider);

    m_lblAboutStatus = new QLabel(tr("Daemon status: checking..."), page);
    m_lblAboutStatus->setObjectName("mutedLabel");
    layout->addWidget(m_lblAboutStatus);

    m_lblAboutMount = new QLabel(tr("Mount point: %1").arg(m_mountPoint), page);
    m_lblAboutMount->setObjectName("mutedLabel");
    layout->addWidget(m_lblAboutMount);

    layout->addStretch(1);
    return page;
}

void MainWindow::applyDarkTheme() {
    setStyleSheet(R"(
        QMainWindow, #centralRoot, #contentStack, #activityPage, #settingsPage, #aboutPage {
            background-color: #141416;
            color: #f4f4f5;
        }
        #sidebar {
            background-color: #1e1e20;
            border-right: 1px solid #2b2b30;
        }
        #brandTitle {
            color: #ffffff;
            font-size: 16px;
            font-weight: 700;
        }
        #pageTitle {
            color: #ffffff;
            font-size: 26px;
            font-weight: 700;
            margin-bottom: 4px;
        }
        #navButton {
            text-align: left;
            padding: 9px 14px;
            border-radius: 8px;
            border: none;
            background-color: transparent;
            color: #c4c4cc;
            font-size: 13px;
            font-weight: 500;
        }
        #navButton:hover {
            background-color: #27272b;
            color: #ffffff;
        }
        #navButton:checked {
            background-color: #323236;
            color: #ffffff;
            font-weight: 600;
        }
        #navDisabledButton {
            text-align: left;
            border: none;
            background-color: transparent;
            color: #71717a;
            font-size: 13px;
            padding: 2px 0;
        }
        #soonBadge {
            background-color: #2c2c32;
            color: #a1a1aa;
            font-size: 10px;
            font-weight: 600;
            padding: 2px 7px;
            border-radius: 5px;
        }
        #avatarCircle {
            background-color: #6d4aff;
            color: #ffffff;
            border-radius: 17px;
            font-size: 12px;
            font-weight: 700;
        }
        #accountName {
            color: #f4f4f5;
            font-size: 12px;
            font-weight: 600;
        }
        #accountDetail {
            color: #a1a1aa;
            font-size: 11px;
        }
        #sidebarQuota QLabel {
            color: #a1a1aa;
            font-size: 11px;
        }
        #sidebarQuota QProgressBar {
            background-color: #303036;
            border: none;
            border-radius: 3px;
        }
        #sidebarQuota QProgressBar::chunk {
            background-color: #6d4aff;
            border-radius: 3px;
        }
        #sidebarActionButton, #secondaryButton {
            background-color: #2b2b30;
            color: #f4f4f5;
            border: 1px solid #3a3a42;
            border-radius: 8px;
            padding: 7px 14px;
            font-size: 12px;
            font-weight: 600;
        }
        #sidebarActionButton:hover, #secondaryButton:hover {
            background-color: #383840;
        }
        #syncStatusLabel {
            color: #d4d4d8;
            font-size: 13px;
        }
        #activityTable {
            background-color: #141416;
            border: none;
            color: #f4f4f5;
            font-size: 13px;
            selection-background-color: #23232a;
            selection-color: #ffffff;
        }
        #activityTable::item {
            border-bottom: 1px solid #26262b;
            padding: 6px 8px;
        }
        #activityTable QHeaderView::section {
            background-color: #141416;
            color: #a1a1aa;
            border: none;
            border-bottom: 1px solid #2e2e34;
            padding: 8px 8px;
            font-size: 12px;
            font-weight: 500;
        }
        #emptyStateLabel {
            color: #71717a;
            font-size: 13px;
            padding: 20px;
        }
        #aboutAppName {
            color: #ffffff;
            font-size: 18px;
            font-weight: 700;
        }
        #mutedLabel {
            color: #a1a1aa;
            font-size: 13px;
        }
        #dividerLine {
            background-color: #26262b;
            max-height: 1px;
            border: none;
        }
    )");
}

void MainWindow::showPage(Page page) {
    if (!m_stack) {
        return;
    }
    const int idx = static_cast<int>(page);
    m_stack->setCurrentIndex(idx);

    if (auto *btn = m_navGroup->button(idx)) {
        btn->setChecked(true);
    }

    if (page == ActivityPage) {
        refreshActivity();
        if (isVisible()) {
            m_pollTimer->start();
        }
    } else {
        m_pollTimer->stop();
        if (page == SettingsPage && m_preferences) {
            m_preferences->refreshData();
        }
    }
}

MainWindow::Page MainWindow::currentPage() const {
    return static_cast<Page>(m_stack ? m_stack->currentIndex() : 0);
}

void MainWindow::onNavButtonClicked(int id) {
    showPage(static_cast<Page>(id));
}

void MainWindow::onPauseResumeClicked() {
    emit pauseToggleRequested();
}

void MainWindow::showTrayUnavailableNotice() {
    if (m_preferences) {
        m_preferences->showTrayUnavailableNotice();
    }
}

void MainWindow::refreshActivity() {
    if (!m_client || m_activityInflight) {
        return;
    }
    m_activityInflight = true;

    QPointer<MainWindow> self(this);
    m_client->sendCommandAsync("list-activity", [this, self](const QJsonObject &res) {
        if (!self) {
            return;
        }
        m_activityInflight = false;

        if (res.value("status").toString() != "ok") {
            updateSyncStateUi("offline", false, true);
            return;
        }

        const QString syncStatus = res.value("sync_status").toString("idle");
        const bool isPaused = res.value("is_paused").toBool(false);
        const bool offlineMode = res.value("offline_mode").toBool(false);
        updateSyncStateUi(syncStatus, isPaused, offlineMode);

        m_activityModel->setItemsFromJson(res.value("items").toArray());
        updateEmptyState();
    });
}

void MainWindow::updateStatusSummary(
    bool authenticated,
    const QString &authMessage,
    const QString &syncStatus,
    bool isPaused,
    bool offlineMode,
    const QString &mountPoint,
    quint64 usedBytes,
    quint64 totalBytes,
    double percentUsed
) {
    if (!mountPoint.isEmpty()) {
        m_mountPoint = mountPoint;
        if (m_lblAboutMount) {
            m_lblAboutMount->setText(tr("Mount point: %1").arg(mountPoint));
        }
    }

    if (m_lblAvatar) {
        m_lblAvatar->setText(authenticated ? "ND" : "?");
    }
    if (m_lblAccountName) {
        m_lblAccountName->setText(authenticated ? tr("Neutron Account") : tr("Not signed in"));
    }
    if (m_lblAccountDetail) {
        m_lblAccountDetail->setText(
            authMessage.isEmpty()
                ? (authenticated ? tr("Connected") : tr("Sign in via Settings"))
                : authMessage
        );
    }
    if (m_quotaWidget) {
        m_quotaWidget->updateQuota(usedBytes, totalBytes, percentUsed);
    }
    if (m_lblAboutStatus) {
        m_lblAboutStatus->setText(
            tr("Daemon status: %1").arg(offlineMode ? tr("Offline") : (isPaused ? tr("Paused") : syncStatus))
        );
    }

    updateSyncStateUi(syncStatus, isPaused, offlineMode);
}

void MainWindow::updateSyncStateUi(const QString &syncStatus, bool isPaused, bool offlineMode) {
    m_isPaused = isPaused;
    if (m_btnPauseResume) {
        m_btnPauseResume->setText(m_isPaused ? tr("Resume sync") : tr("Pause sync"));
    }

    bool spinning = false;
    QString text = tr("Up to date");
    if (offlineMode) {
        text = tr("Offline");
    } else if (isPaused) {
        text = tr("Paused");
    } else if (syncStatus == "syncing") {
        text = tr("Syncing");
        spinning = true;
    } else if (syncStatus == "error") {
        text = tr("Sync error");
    }

    if (m_spinner) {
        m_spinner->setSpinning(spinning);
    }
    if (m_lblSyncStatus) {
        m_lblSyncStatus->setText(text);
    }
}

void MainWindow::updateEmptyState() {
    const bool empty = m_activityModel->rowCount() == 0;
    if (m_lblEmptyState) {
        m_lblEmptyState->setVisible(empty);
    }
    if (m_activityTable) {
        m_activityTable->setVisible(!empty);
    }
}

void MainWindow::showEvent(QShowEvent *event) {
    QMainWindow::showEvent(event);
    if (currentPage() == ActivityPage) {
        refreshActivity();
        m_pollTimer->start();
    }
}

void MainWindow::hideEvent(QHideEvent *event) {
    m_pollTimer->stop();
    QMainWindow::hideEvent(event);
}
