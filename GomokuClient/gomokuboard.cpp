#include "gomokuboard.h"
#include <QPainter>
#include <QMouseEvent>

GomokuBoard::GomokuBoard(QWidget *parent) : QWidget(parent), myColor(true), canMove(false), cellSize(30), margin(20) {
    memset(board, -1, sizeof(board));
    setMinimumSize(500, 500);
}

void GomokuBoard::setMyColor(bool black) { myColor = black; }
void GomokuBoard::setCanMove(bool can) { canMove = can; }

void GomokuBoard::resetBoard() {
    memset(board, -1, sizeof(board));
    update();
}

void GomokuBoard::setStone(int x, int y, bool black) {
    if (x >= 0 && x < 15 && y >= 0 && y < 15) {
        board[x][y] = black ? 1 : 0;
        update();
    }
}

void GomokuBoard::paintEvent(QPaintEvent *event) {
    Q_UNUSED(event)
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    p.fillRect(rect(), QColor(220, 179, 92));

    int w = qMin(width(), height()) - 2 * margin;
    cellSize = w / 14;
    int offsetX = (width() - cellSize * 14) / 2;
    int offsetY = (height() - cellSize * 14) / 2;

    p.setPen(QPen(Qt::black, 1));
    for (int i = 0; i < 15; i++) {
        p.drawLine(offsetX, offsetY + i * cellSize, offsetX + 14 * cellSize, offsetY + i * cellSize);
        p.drawLine(offsetX + i * cellSize, offsetY, offsetX + i * cellSize, offsetY + 14 * cellSize);
    }

    // 星位
    int stars[5][2] = {{3,3},{3,11},{7,7},{11,3},{11,11}};
    for (auto& s : stars) {
        p.fillRect(offsetX + s[0]*cellSize - 3, offsetY + s[1]*cellSize - 3, 6, 6, Qt::black);
    }

    // 棋子
    for (int i = 0; i < 15; i++) {
        for (int j = 0; j < 15; j++) {
            if (board[i][j] >= 0) {
                QPoint center(offsetX + i * cellSize, offsetY + j * cellSize);
                p.setPen(Qt::NoPen);
                p.setBrush(board[i][j] == 1 ? Qt::black : Qt::white);
                p.drawEllipse(center, cellSize/2 - 2, cellSize/2 - 2);
            }
        }
    }
}

void GomokuBoard::mousePressEvent(QMouseEvent *event) {
    if (!canMove) return;
    int w = qMin(width(), height()) - 2 * margin;
    int cs = w / 14;
    int offsetX = (width() - cs * 14) / 2;
    int offsetY = (height() - cs * 14) / 2;
    int gx = qRound((event->pos().x() - offsetX) / (double)cs);
    int gy = qRound((event->pos().y() - offsetY) / (double)cs);
    if (gx >= 0 && gx < 15 && gy >= 0 && gy < 15 && board[gx][gy] == -1) {
        emit moveMade(gx, gy);
    }
}

void GomokuBoard::resizeEvent(QResizeEvent *event) {
    QWidget::resizeEvent(event);
    update();
}
