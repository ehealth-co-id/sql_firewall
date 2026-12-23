/*-------------------------------------------------------------------------
 *
 * decide.c
 *		Whether a statement may run.
 *
 * Nothing here has side effects or needs a server, so test/decide_test.c can
 * try every combination.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "sql_firewall.h"

/*
 * check is what the rules say, and templated whether a parent or a template
 * covers a statement without a rule.  checks are those that fired on it, and
 * guard those that block in guard mode.
 */
FwAct
fw_decide(FwMode mode, FwCheck check, bool templated, uint32 checks,
		  uint32 guard)
{
	if (check == FW_ALLOWED)
		return FW_ACT_RUN;

	switch (mode)
	{
		case FW_MODE_DISABLED:
		case FW_MODE_LEARNING:
			return FW_ACT_RUN;
		case FW_MODE_PERMISSIVE:
			return check != FW_NO_RULE || checks != 0 ?
				FW_ACT_REPORT : FW_ACT_RUN;
		case FW_MODE_GUARD:
			if (check != FW_NO_RULE || (checks & guard) != 0)
				return FW_ACT_BLOCK;
			return checks != 0 ? FW_ACT_REPORT : FW_ACT_RUN;
		case FW_MODE_ENFORCING:
			return check == FW_NO_RULE && templated ?
				FW_ACT_RUN : FW_ACT_BLOCK;
	}
	return FW_ACT_BLOCK;
}
