#ifndef GAMESESSION_H
#define GAMESESSION_H

#include <QObject>
#include <QTcpSocket>
#include <QList>
#include <QMap>

struct Player {
    QTcpSocket* socket;
    QString name;
    bool isBlack;
    bool authenticated;
    QByteArray sessionKey;
    QByteArray publicKey;
    int sessionId;
};

class GameSession : public QObject {
    Q_OBJECT
public:
    explicit GameSession(int id, QObject *parent = nullptr);
    bool addPlayer(Player* p);
    void removePlayer(Player* p);
    bool makeMove(int x, int y, bool isBlack);
    void broadcastChat(const QString& sender, const QString& msg);
    void broadcastMove(int x, int y, bool isBlack);
    bool isFull() const;
    bool isEmpty() const;
    QString getBoardState() const;
    bool checkWin(int x, int y, bool isBlack) const;
    int getId() const { return sessionId; }
    bool isGameOver() const { return gameOver; }
    QString getWinner() const { return winner; }
    QList<Player*> getPlayers() const;

signals:
    void gameEnded(int sessionId, const QString& winner);
    void logMessage(const QString& msg, const QString& color);

private:
    int sessionId;
    QList<Player*> players;
    int board[15][15];
    int moveCount;
    bool gameOver;
    QString winner;
};

#endif // GAMESESSION_H
