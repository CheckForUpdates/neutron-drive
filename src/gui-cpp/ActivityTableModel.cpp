#include "ActivityTableModel.hpp"

#include <QColor>
#include <QFont>
#include <QJsonObject>

ActivityTableModel::ActivityTableModel(QObject *parent)
    : QAbstractTableModel(parent)
{
}

int ActivityTableModel::rowCount(const QModelIndex &parent) const {
    if (parent.isValid()) {
        return 0;
    }
    return m_items.size();
}

int ActivityTableModel::columnCount(const QModelIndex &parent) const {
    if (parent.isValid()) {
        return 0;
    }
    return ColumnCount;
}

QVariant ActivityTableModel::data(const QModelIndex &index, int role) const {
    if (!index.isValid() || index.row() < 0 || index.row() >= m_items.size()) {
        return {};
    }

    const ActivityRow &row = m_items.at(index.row());

    if (role == Qt::DisplayRole) {
        switch (index.column()) {
            case StatusColumn:
                return row.status;
            case FileNameColumn:
                return row.fileName;
            case ParentFolderColumn:
                return row.parentFolder;
            case SizeColumn:
                return row.sizeBytes >= 0 ? formatSize(row.sizeBytes) : QString::fromUtf8("—");
            case OperationColumn:
                return row.operation;
            default:
                return {};
        }
    }

    if (role == Qt::FontRole && index.column() == FileNameColumn) {
        QFont f;
        f.setBold(true);
        return f;
    }

    if (role == Qt::ForegroundRole) {
        switch (index.column()) {
            case FileNameColumn:
                return QColor("#f4f4f5");
            case StatusColumn:
                if (row.status.compare("Failed", Qt::CaseInsensitive) == 0) {
                    return QColor("#f87171");
                }
                if (row.status.compare("Started", Qt::CaseInsensitive) == 0) {
                    return QColor("#c4b5fd");
                }
                return QColor("#a1a1aa");
            default:
                return QColor("#a1a1aa");
        }
    }

    if (role == Qt::ToolTipRole) {
        if (!row.path.isEmpty()) {
            return row.path;
        }
        return row.fileName;
    }

    if (role == Qt::TextAlignmentRole) {
        return static_cast<int>(Qt::AlignVCenter | Qt::AlignLeft);
    }

    return {};
}

QVariant ActivityTableModel::headerData(int section, Qt::Orientation orientation, int role) const {
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) {
        return {};
    }

    switch (section) {
        case StatusColumn:
            return tr("Status");
        case FileNameColumn:
            return tr("File name");
        case ParentFolderColumn:
            return tr("Parent folder");
        case SizeColumn:
            return tr("Size");
        case OperationColumn:
            return tr("Operation");
        default:
            return {};
    }
}

void ActivityTableModel::setItems(const QVector<ActivityRow> &items) {
    beginResetModel();
    m_items = items;
    endResetModel();
}

void ActivityTableModel::setItemsFromJson(const QJsonArray &items) {
    QVector<ActivityRow> rows;
    rows.reserve(items.size());

    for (const QJsonValue &val : items) {
        if (!val.isObject()) {
            continue;
        }
        const QJsonObject obj = val.toObject();
        ActivityRow row;
        row.path = obj.value("path").toString();
        row.status = obj.value("status").toString("Queued");
        row.fileName = obj.value("file_name").toString();
        row.parentFolder = obj.value("parent_folder").toString("My Files");
        if (obj.contains("size_bytes") && !obj.value("size_bytes").isNull()) {
            row.sizeBytes = static_cast<qint64>(obj.value("size_bytes").toDouble(-1));
        } else {
            row.sizeBytes = -1;
        }
        row.operation = obj.value("operation").toString("Upload");
        rows.push_back(row);
    }

    setItems(rows);
}

QString ActivityTableModel::formatSize(qint64 bytes) {
    if (bytes < 0) {
        return QString::fromUtf8("—");
    }
    if (bytes < 1024) {
        return QString("%1 B").arg(bytes);
    }
    const double kb = static_cast<double>(bytes) / 1024.0;
    if (kb < 1024.0) {
        return QString("%1 KB").arg(kb, 0, 'f', kb >= 100.0 ? 0 : 1);
    }
    const double mb = kb / 1024.0;
    if (mb < 1024.0) {
        const QString formatted = QString::number(mb, 'f', mb >= 10.0 ? 1 : 2);
        return (formatted.endsWith(".0") ? formatted.chopped(2) : formatted) + " MB";
    }
    const double gb = mb / 1024.0;
    const QString formatted = QString::number(gb, 'f', 1);
    return (formatted.endsWith(".0") ? formatted.chopped(2) : formatted) + " GB";
}
