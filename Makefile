TARGET := iphone:clang:latest:26.0
INSTALL_TARGET_PROCESSES = SpringBoard

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = FnMacTweak

FnMacTweak_FILES = ./src/Tweak.xm ./src/FnOverlayWindow.m ./src/views/popupViewController.m ./src/views/welcomeViewController.m ./src/globals.m ./src/ServerJoinDiagnostics.m ./lib/fishhook.c
FnMacTweak_FRAMEWORKS = UIKit WebKit
FnMacTweak_CFLAGS = -fobjc-arc -O3 -Wno-error=c99-designator
SERVER_JOIN_DIAGNOSTICS ?= 0
SERVER_JOIN_FUNCTION_PROBES ?= 0

ifeq ($(SERVER_JOIN_DIAGNOSTICS),1)
FnMacTweak_CFLAGS += -DFNM_SERVER_JOIN_DIAGNOSTICS=1
endif

ifeq ($(SERVER_JOIN_FUNCTION_PROBES),1)
FnMacTweak_CFLAGS += -DFNM_SERVER_JOIN_FUNCTION_PROBES=1
endif

DEBUG = 0

include $(THEOS_MAKE_PATH)/tweak.mk

after-package::
	cp $(THEOS_OBJ_DIR)/FnMacTweak.dylib packages/FnMacTweak.dylib
