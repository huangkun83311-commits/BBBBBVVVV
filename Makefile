TARGET = iphone:clang:latest:15.0
ARCHS = arm64
INSTALL_TARGET_PROCESSES = BetaScreenTYMDESUJCX8TAgent BetaScreenTYMDESUJCX8T

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = bs_unlock
bs_unlock_FILES = Tweak.xm BSCore.xm BSUtil.xm BSNet.xm BSOff.xm BSSync.xm BSWatch.xm fishhook.c BSInlineHook.c
bs_unlock_CFLAGS = -fobjc-arc -w
bs_unlock_FRAMEWORKS = Foundation
bs_unlock_LDFLAGS = -install_name @rpath/bs_unlock.dylib

include $(THEOS_MAKE_PATH)/tweak.mk

