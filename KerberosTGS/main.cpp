#include <QApplication>
#include "tgsmainwindow.h"

int main(int argc, char *argv[]) {
    QApplication a(argc, argv);
    TgsMainWindow w;
    w.show();
    return a.exec();
}
