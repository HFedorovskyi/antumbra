VERSION := 5.1.2

.PHONY: all test corenext shim prefs deb clean

all: test corenext shim prefs

test:
	$(MAKE) -C corenext test

corenext:
	$(MAKE) -C corenext dylib

shim:
	$(MAKE) -C systemhook-shim

prefs:
	$(MAKE) -C prefs

deb: corenext shim prefs
	bash ./packaging/build_deb.sh $(VERSION)

clean:
	$(MAKE) -C corenext clean
	$(MAKE) -C systemhook-shim clean
	$(MAKE) -C prefs clean
	rm -rf build dist
