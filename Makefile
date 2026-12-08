CC      ?= cc
CFLAGS  ?= -std=c11 -Wall -Wextra -Wpedantic -Werror -g
SRC      = busharness/native/device.c

.PHONY: lib ctest sanitize clean
lib:            ## shared library (the Python wrapper also builds this on demand)
	$(CC) $(CFLAGS) -O2 -fPIC -shared -o libbusdevice.so $(SRC)

ctest:          ## C unit tests under AddressSanitizer + UBSan
	$(CC) $(CFLAGS) -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -o native-tests/test_device native-tests/test_device.c $(SRC)
	./native-tests/test_device

sanitize:       ## shared lib with ASan+UBSan for `LD_PRELOAD=$$(cc -print-file-name=libasan.so) BUSHARNESS_NATIVE_LIB=$$PWD/libbusdevice-asan.so busharness crosscheck`
	$(CC) $(CFLAGS) -O1 -fPIC -shared -fsanitize=address,undefined -fno-sanitize-recover=all -o libbusdevice-asan.so $(SRC)

clean:
	rm -f libbusdevice*.so native-tests/test_device
