MODULE_big = sql_firewall
OBJS = sql_firewall.o decide.o store.o normalize.o functions.o fingerprint.o plancarry.o worker.o deny.o traits.o template.o facts.o module.o

EXTENSION = sql_firewall
DATA = sql_firewall--1.0.sql sql_firewall--1.0--1.1.sql

PG_CONFIG ?= pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)

# The rules module is a library of its own, installed by rename because
# connections may open it at any time.
# Installing waits for the build: with -j, two makes in that directory would
# write the same object file, and one could link it while it is still empty.
.PHONY: rules-all rules-swap rules-clean
all: rules-all
install: rules-swap
clean: rules-clean
rules-all: ; $(MAKE) -C rules all
rules-swap: rules-all installdirs ; $(MAKE) -C rules swap
rules-clean: ; $(MAKE) -C rules clean

# PostgreSQL 15 to 19 are supported.  C11, without PostgreSQL's C90-era
# warning about declarations in the middle of a block.
override CFLAGS += -std=gnu11 -Wno-declaration-after-statement

# Build and test in containers against each supported version.
PG_VERSIONS ?= 15 16 17 18 19
.PHONY: test-containers
test-containers:
	for v in $(PG_VERSIONS); do test/in-container.sh $$v || exit 1; done
