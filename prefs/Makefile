UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S),Darwin)
  IS_IOS := $(shell uname -m | grep -q '^iP' && echo 1 || echo 0)
  ifeq ($(IS_IOS),1)
    IOS_CLANG ?= clang
    IOS_LDID  ?= ldid
    IOS_SDK   ?= /var/jb/usr/share/SDKs/iPhoneOS.sdk
  else
    IOS_CLANG ?= $(shell xcrun --sdk iphoneos --find clang 2>/dev/null || echo clang)
    IOS_LDID  ?= $(shell command -v ldid 2>/dev/null || echo /opt/theos/toolchain/darwin/iphone/bin/ldid)
    IOS_SDK   ?= $(shell xcrun --sdk iphoneos --show-sdk-path 2>/dev/null || echo /opt/theos/sdks/iPhoneOS16.5.sdk)
  endif
else
  IOS_CLANG ?= /opt/theos/toolchain/linux/iphone/bin/clang
  IOS_LDID  ?= /opt/theos/toolchain/linux/iphone/bin/ldid
  IOS_SDK   ?= /opt/theos/sdks/iPhoneOS16.5.sdk
endif

SRCS := \
	src/AntumbraPrefs.m \
	../corenext/src/policy/crash_guard.c

BUNDLE_DIR := build/AntumbraPrefs.bundle

.PHONY: all clean

all: $(BUNDLE_DIR)/AntumbraPrefs

$(BUNDLE_DIR):
	mkdir -p $(BUNDLE_DIR)

$(BUNDLE_DIR)/AntumbraPrefs: $(SRCS) | $(BUNDLE_DIR)
	$(IOS_CLANG) \
		-arch arm64 -arch arm64e \
		-miphoneos-version-min=15.0 \
		-isysroot "$(IOS_SDK)" \
		-O2 -Wall -Wextra -Werror -fobjc-arc \
		-Isrc -I../corenext/include \
		-bundle -framework Foundation -framework UIKit -framework QuartzCore -framework CoreGraphics -lobjc \
		-o $@ \
		$(SRCS)
	$(IOS_LDID) -S $@
	cp Resources/Info.plist $(BUNDLE_DIR)/Info.plist
	cp Resources/icon*.png $(BUNDLE_DIR)/
	ls -lh $@

clean:
	rm -rf build
