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
	$(wildcard src/*.c) \
	$(wildcard src/common/*.c) \
	$(wildcard src/common/*.S) \
	deps/libjailbreak/jbclient_mach.c \
	deps/libjailbreak/jbclient_xpc.c \
	deps/libjailbreak/inline_svc.c \
	deps/libjailbreak/inline_svc.S \
	deps/libjailbreak/hookd.c \
	deps/litehook/litehook.c \
	../corenext/src/policy/crash_guard.c

INCLUDES := -Isrc -Ideps/include -Ideps/litehook -Ideps/include/libjailbreak

.PHONY: all clean

all: build/antumbra-systemhook.dylib

build:
	mkdir -p build

build/antumbra-systemhook.dylib: $(SRCS) | build
	$(IOS_CLANG) \
		$(INCLUDES) \
		-isysroot "$(IOS_SDK)" \
		-arch arm64 -arch arm64e \
		-miphoneos-version-min=15.0 \
		-install_name @loader_path/systemhook.dylib \
		-Wno-deprecated-declarations \
		-DBUILD_STANDALONE=0 \
		-Os -moutline \
		-dynamiclib \
		-o $@ \
		$(SRCS)
	$(IOS_LDID) -Isystemhook.dylib -Cadhoc -S $@
	ls -lh $@

clean:
	rm -rf build
