VERSION := 5.1.13

.PHONY: all test corenext shim prefs blacklist lated deb clean

all: test corenext shim prefs blacklist lated

test:
	$(MAKE) -C corenext test

corenext:
	$(MAKE) -C corenext dylib

shim:
	$(MAKE) -C systemhook-shim

prefs:
	$(MAKE) -C prefs

blacklist:
	bash ./scripts/build.sh blacklist

lated:
	bash ./scripts/build.sh lated

deb: corenext shim prefs blacklist lated
	bash ./packaging/build_deb.sh $(VERSION)

clean:
	$(MAKE) -C corenext clean
	$(MAKE) -C systemhook-shim clean
	$(MAKE) -C prefs clean
	rm -rf packaging/build build dist
