#include "gamesession.h"

GameSession::GameSession(int id, QObject *parent)
    : QObject(parent), sessionId(id), moveCount(0), gameOver(false)
{
    memset(board, 0, sizeof(board));
}

bool GameSession::addPlayer(Player* p) {
    if (players.size() >= 2) return false;
    if (players.isEmpty()) {
        p->isBlack = true;
    } else {
        p->isBlack = false;
    }
    players.append(p);
    return true;
}

void GameSession::removePlayer(Player* p) {
    players.removeOne(p);
}

bool GameSession::makeMove(int x, int y, bool isBlack) {
    if (gameOver || x < 0 || x >= 15 || y < 0 || y >= 15) return false;
    if (board[x][y] != 0) return false;
    // 验证轮到谁
    if (moveCount % 2 == 0 && !isBlack) return false;
    if (moveCount % 2 == 1 && isBlack) return false;

    board[x][y] = isBlack ? 1 : 2;
    moveCount++;

    emit logMessage(QString("对局 #%1: %2 落子 (%3,%4)")
        .arg(sessionId).arg(isBlack?"黑方":"白方").arg(x).arg(y), "blue");

    if (checkWin(x, y, isBlack)) {
        gameOver = true;
        winner = isBlack ? "黑方" : "白方";
        emit logMessage(QString("对局 #%1 结束，%2获胜！").arg(sessionId).arg(winner), "green");
    }
    return true;
}

void GameSession::broadcastChat(const QString& sender, const QString& msg) {
    for (auto* p : players) {
        // 通过socket发送
        Q_UNUSED(p)
    }
}

void GameSession::broadcastMove(int x, int y, bool isBlack) {
    Q_UNUSED(x) Q_UNUSED(y) Q_UNUSED(isBlack)
}

bool GameSession::isFull() const { return players.size() >= 2; }
bool GameSession::isEmpty() const { return players.isEmpty(); }

QString GameSession::getBoardState() const {
    QString s;
    for (int i = 0; i < 15; i++) {
        for (int j = 0; j < 15; j++) {
            s += QString::number(board[i][j]);
        }
    }
    return s;
}

bool GameSession::checkWin(int x, int y, bool isBlack) const {
    int color = isBlack ? 1 : 2;
    int dirs[4][2] = {{1,0},{0,1},{1,1},{1,-1}};
    for (auto& d : dirs) {
        int count = 1;
        for (int step = 1; step < 5; step++) {
            int nx = x + d[0]*step, ny = y + d[1]*step;
            if (nx<0||nx>=15||ny<0||ny>=15||board[nx][ny]!=color) break;
            count++;
        }
        for (int step = 1; step < 5; step++) {
            int nx = x - d[0]*step, ny = y - d[1]*step;
            if (nx<0||nx>=15||ny<0||ny>=15||board[nx][ny]!=color) break;
            count++;
        }
        if (count >= 5) return true;
    }
    return false;
}

QList<Player*> GameSession::getPlayers() const { return players; }
