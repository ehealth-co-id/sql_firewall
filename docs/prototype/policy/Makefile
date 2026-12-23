MODULES = fwpolicy
PG_CONFIG ?= pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)
override CFLAGS += -std=gnu11 -Wno-declaration-after-statement
