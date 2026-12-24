/*
 * A rules module for test/swap-run.sh: of its checks only "has_limit" fires.
 * -DFW_TEST_CHECK renames that; -DFW_TEST_ABI and -DFW_TEST_MANY make it one
 * that must not be used.
 */
#include "postgres.h"

#include "fmgr.h"

#include "sql_firewall_rules.h"

PG_MODULE_MAGIC;

#ifndef FW_TEST_ABI
#define FW_TEST_ABI FW_RULES_ABI
#endif
#ifndef FW_TEST_CHECK
#define FW_TEST_CHECK "has_limit"
#endif

/* the core has a function of this name, which must not be called instead */
uint32
fw_find_traits(const Query *query, List **functions)
{
	return query->limitCount ? 1 << 5 : 0;
}

static uint32
assess(const Query *query)
{
	return fw_find_traits(query, NULL);
}

const FwRules *
sql_firewall_rules(void)
{
	static const char *const checks[] = {
		"no_where", "constant_or", "constant_and", "union", "listed_function",
		FW_TEST_CHECK,
#ifdef FW_TEST_MANY
		"a", "b", "c", "d", "e", "f", "g", "h", "i",
#endif
		NULL
	};
	static const FwRules rules = {
		.abi = FW_TEST_ABI,.build = "test",.checks = checks,.assess = assess
	};

	return &rules;
}
