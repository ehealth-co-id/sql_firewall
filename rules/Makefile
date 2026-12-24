# The rules module, which can be replaced without restarting the server.
#
#   make -C rules && sudo make -C rules swap
#
# New connections use the new file.  To undo, put the old one back the same way.
MODULE_big = sql_firewall_rules
OBJS = sql_firewall_rules.o

BUILD ?= $(shell git describe --always --dirty 2>/dev/null || echo unknown)
PG_CPPFLAGS = -I.. -DFW_RULES_BUILD='"$(BUILD)"'

# the core has functions of the same names, and they must not be called instead
SHLIB_LINK = -Wl,-Bsymbolic

PG_CONFIG ?= pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)

override CFLAGS += -std=gnu11 -Wno-declaration-after-statement

# risk.c is compiled in
sql_firewall_rules.o: sql_firewall_rules.c risk.c ../sql_firewall.h ../sql_firewall_rules.h

# By rename, so that no connection finds half a file.
.PHONY: swap
swap: all installdirs
	$(INSTALL_SHLIB) $(shlib) '$(DESTDIR)$(pkglibdir)/$(shlib).new'
	mv -f '$(DESTDIR)$(pkglibdir)/$(shlib).new' '$(DESTDIR)$(pkglibdir)/$(shlib)'
