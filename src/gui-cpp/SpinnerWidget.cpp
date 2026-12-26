#include "SpinnerWidget.hpp"

#include <QPainter>
#include <QPen>

SpinnerWidget::SpinnerWidget(int size, QWidget *parent)
    : QWidget(parent)
    , m_color("#8b5cf6")
    , m_angle(0)
    , m_spinning(false)
{
    setFixedSize(size, size);
    m_timer.setInterval(30);
    connect(&m_timer, &QTimer::timeout, this, [this]() {
        m_angle = (m_angle + 12) % 360;
        update();
    });
}

void SpinnerWidget::setColor(const QColor &color) {
    m_color = color;
    update();
}

void SpinnerWidget::setSpinning(bool spinning) {
    if (m_spinning == spinning) {
        return;
    }
    m_spinning = spinning;
    if (m_spinning) {
        m_timer.start();
    } else {
        m_timer.stop();
        m_angle = 0;
    }
    update();
}

void SpinnerWidget::paintEvent(QPaintEvent *) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    const qreal penWidth = 2.0;
    const QRectF rect = QRectF(this->rect()).adjusted(penWidth, penWidth, -penWidth, -penWidth);

    // Track ring
    QColor track = m_color;
    track.setAlpha(55);
    p.setPen(QPen(track, penWidth, Qt::SolidLine, Qt::RoundCap));
    p.drawArc(rect, 0, 360 * 16);

    if (m_spinning) {
        p.setPen(QPen(m_color, penWidth, Qt::SolidLine, Qt::RoundCap));
        p.drawArc(rect, -m_angle * 16, 110 * 16);
    }
}
