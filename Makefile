VERSION := 5.0.0

.PHONY: all test corenext shim deb clean

all: test corenext shim

test:
	$(MAKE) -C corenext test

corenext:
	$(MAKE) -C corenext dylib

shim:
	$(MAKE) -C systemhook-shim

deb: corenext shim
	./packaging/build_deb.sh $(VERSION)

clean:
	$(MAKE) -C corenext clean
	$(MAKE) -C systemhook-shim clean
	rm -rf build dist
