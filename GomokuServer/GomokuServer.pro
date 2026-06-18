QT       += core gui network

greaterThan(QT_MAJOR_VERSION, 4): QT += widgets

CONFIG += c++17

SOURCES += \
    ../common/protocol.cpp \
    ../common/crypto.cpp \
    ../common/networkmessage.cpp \
    main.cpp \
    servermainwindow.cpp \
    gamesession.cpp

HEADERS += \
    ../common/protocol.h \
    ../common/crypto.h \
    ../common/networkmessage.h \
    servermainwindow.h \
    gamesession.h

INCLUDEPATH += ../common
