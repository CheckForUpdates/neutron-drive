#pragma once

#include <QAbstractTableModel>
#include <QJsonArray>
#include <QString>
#include <QVector>

struct ActivityRow {
    QString path;
    QString status;
    QString fileName;
    QString parentFolder;
    qint64 sizeBytes = -1; // < 0 means unavailable / folder
    QString operation;
};

class ActivityTableModel : public QAbstractTableModel {
    Q_OBJECT
public:
    enum Column {
        StatusColumn = 0,
        FileNameColumn = 1,
        ParentFolderColumn = 2,
        SizeColumn = 3,
        OperationColumn = 4,
        ColumnCount = 5
    };

    explicit ActivityTableModel(QObject *parent = nullptr);

    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    int columnCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role = Qt::DisplayRole) const override;

    void setItems(const QVector<ActivityRow> &items);
    void setItemsFromJson(const QJsonArray &items);
    const QVector<ActivityRow> &items() const { return m_items; }

    static QString formatSize(qint64 bytes);

private:
    QVector<ActivityRow> m_items;
};
