# SymphonySQLiteProxy.pri
MODEL_SOURECS=$$files($$PWD/*.cpp)
MODEL_INCLUDE=$$files($$PWD/*.h)

HEADERS +=$$MODEL_INCLUDE

SOURCES +=$$MODEL_SOURECS
