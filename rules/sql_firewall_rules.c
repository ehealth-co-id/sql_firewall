/*-------------------------------------------------------------------------
 *
 * sql_firewall_rules.c
 *		The rules module: risk checks.  See sql_firewall_rules.h for what they must keep to.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "fmgr.h"

#include "sql_firewall_rules.h"

#include "risk.c"

PG_MODULE_MAGIC;

/* ---------------- the module ---------------- */

const FwRules *
sql_firewall_rules(void)
{
	static const FwRules rules = {
		.abi = FW_RULES_ABI,
		.build = FW_RULES_BUILD,
		.checks = checks,
		.assess = assess,
	};

	return &rules;
}
