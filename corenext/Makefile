UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S),Darwin)
  IS_IOS := $(shell uname -m | grep -q '^iP' && echo 1 || echo 0)
  ifeq ($(IS_IOS),1)
    IOS_CLANG ?= clang
    IOS_LDID  ?= ldid
    IOS_SDK   ?= /var/jb/usr/share/SDKs/iPhoneOS.sdk
    HOST_CC   ?= clang
  else
    IOS_CLANG ?= $(shell xcrun --sdk iphoneos --find clang 2>/dev/null || echo clang)
    IOS_LDID  ?= $(shell command -v ldid 2>/dev/null || echo /opt/theos/toolchain/darwin/iphone/bin/ldid)
    IOS_SDK   ?= $(shell xcrun --sdk iphoneos --show-sdk-path 2>/dev/null || echo /opt/theos/sdks/iPhoneOS16.5.sdk)
    HOST_CC   ?= cc
  endif
else
  IOS_CLANG ?= /opt/theos/toolchain/linux/iphone/bin/clang
  IOS_LDID  ?= /opt/theos/toolchain/linux/iphone/bin/ldid
  IOS_SDK   ?= /opt/theos/sdks/iPhoneOS16.5.sdk
  HOST_CC   ?= cc
endif

HOST_FLAGS := -std=c99 -O2 -Wall -Wextra -Werror -Iinclude -Isrc
IOS_FLAGS  := -arch arm64 -arch arm64e -miphoneos-version-min=15.0 -isysroot $(IOS_SDK) \
              -O2 -Wall -Wextra -Werror -fobjc-arc -Iinclude -Isrc

C_CORE_SRCS := \
	src/policy/crash_guard.c \
	src/policy/path_norm.c \
	src/policy/sysctl_tracker.c \
	src/policy/vm_guard.c \
	src/hook/slot_redirector.c \
	src/hook/pointer_stealth.c \
	src/adapters/integrity_adapter.c \
	src/adapters/guard_sink_adapter.c \
	src/svc/svc_encode.c

OBJC_SRCS := \
	src/svc/svc_trampoline.S \
	src/svc/svc_engine.m \
	src/runtime/core_hooks.m \
	src/runtime/core_objc.m \
	src/runtime/core_init.m

.PHONY: all clean test dylib

all: test dylib

build:
	mkdir -p build

test: build
	$(HOST_CC) $(HOST_FLAGS) -o build/test_core tests/test_core.c $(C_CORE_SRCS)
	./build/test_core

dylib: build
	$(IOS_CLANG) $(IOS_FLAGS) -dynamiclib \
		-framework Foundation \
		-o build/CoreNext.dylib $(C_CORE_SRCS) $(OBJC_SRCS)
	$(IOS_LDID) -S build/CoreNext.dylib
	ls -lh build/CoreNext.dylib

clean:
	rm -rf build
