CC = gcc
MODE ?= 2
CFLAGS ?= -O3 -std=gnu99
CPPFLAGS += -DDILITHIUM_MODE=$(MODE) -I.
BUILD ?= build-v2
SOURCES = slps.c slps_packing.c fips202.c ntt.c packing.c poly.c polyvec.c reduce.c rounding.c symmetric-shake.c
HEADERS = $(wildcard *.h)

.PHONY: all test
all: $(BUILD)/slps-demo-m$(MODE) $(BUILD)/slps-bench-m$(MODE)

$(BUILD):
	mkdir -p "$@"

$(BUILD)/slps-demo-m$(MODE): main.c $(SOURCES) $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) main.c $(SOURCES) -o "$@"

$(BUILD)/slps-bench-m$(MODE): bench.c $(SOURCES) $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) bench.c $(SOURCES) -o "$@"

test:
	bash run_tests.sh "$(abspath $(BUILD))/tests"
