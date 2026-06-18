#ifndef GOMOKUBOARD_H
#define GOMOKUBOARD_H

#include <QWidget>
#include <QVector>

class GomokuBoard : public QWidget {
    Q_OBJECT
public:
    explicit GomokuBoard(QWidget *parent = nullptr);
    void setMyColor(bool black);
    void setCanMove(bool can);
    void resetBoard();
    void setStone(int x, int y, bool black);

signals:
    void moveMade(int x, int y);

protected:
    void paintEvent(QPaintEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void resizeEvent(QResizeEvent *event) override;

private:
    int board[15][15];
    bool myColor; // true=黑
    bool canMove;
    int cellSize;
    int margin;
    QPoint gridToPixel(int x, int y) const;
    QPoint pixelToGrid(int px, int py) const;
};

#endif // GOMOKUBOARD_H
