#include <QApplication>
#include "asmainwindow.h"

int main(int argc, char *argv[]) {
    QApplication a(argc, argv);
    AsMainWindow w;
    w.show();
    return a.exec();
}
