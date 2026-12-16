CC ?= gcc
BASELINE_DIR ?= build-baseline
HARDENED_DIR ?= build-hardened
BASELINE_BIN := $(BASELINE_DIR)/quote
HARDENED_BIN := $(HARDENED_DIR)/quote

.PHONY: all baseline hardened test clean

all: baseline hardened

baseline:
	bash build-baseline.sh "$(BASELINE_DIR)"

hardened:
	bash build-hardened.sh "$(HARDENED_DIR)"

test: baseline hardened
	bash tests/test-quote.sh "$(BASELINE_BIN)" "$(HARDENED_BIN)"

clean:
	rm -rf "$(BASELINE_DIR)" "$(HARDENED_DIR)"
