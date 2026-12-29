#pragma once

#include <QColor>
#include <QTimer>
#include <QWidget>

class SpinnerWidget : public QWidget {
    Q_OBJECT
public:
    explicit SpinnerWidget(int size = 18, QWidget *parent = nullptr);

    void setColor(const QColor &color);
    void setSpinning(bool spinning);
    bool isSpinning() const { return m_spinning; }

protected:
    void paintEvent(QPaintEvent *event) override;

private:
    QTimer m_timer;
    QColor m_color;
    int m_angle;
    bool m_spinning;
};
