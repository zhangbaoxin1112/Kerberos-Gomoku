QT       += core gui network sql

greaterThan(QT_MAJOR_VERSION, 4): QT += widgets

CONFIG += c++17

SOURCES += \
    ../common/protocol.cpp \
    ../common/crypto.cpp \
    ../common/networkmessage.cpp \
    main.cpp \
    asmainwindow.cpp

HEADERS += \
    ../common/protocol.h \
    ../common/crypto.h \
    ../common/networkmessage.h \
    asmainwindow.h

INCLUDEPATH += ../common
