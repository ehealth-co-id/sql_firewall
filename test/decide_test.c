/*
 * Every combination of what fw_decide() looks at, against the modes as the
 * README describes them.  Needs no server; run by test/in-container.sh.
 */
#include "postgres.h"

#include "sql_firewall.h"

#define QUIET	FW_RISK_COMMENT			/* fired, but doesn't block in guard */
#define LOUD	FW_RISK_UNKNOWN_TABLE

/* R runs, r runs and is reported, B is blocked; by what fired: none, QUIET, LOUD, both */
static const struct
{
	FwMode		mode;
	FwCheck		check;
	const char *plain;
	const char *templated;
}			expected[] = {
	{FW_MODE_DISABLED, FW_ALLOWED, "RRRR", "RRRR"},
	{FW_MODE_DISABLED, FW_NO_RULE, "RRRR", "RRRR"},
	{FW_MODE_DISABLED, FW_NOT_LOADED, "RRRR", "RRRR"},
	{FW_MODE_DISABLED, FW_IS_REFUSED, "RRRR", "RRRR"},
	{FW_MODE_LEARNING, FW_ALLOWED, "RRRR", "RRRR"},
	{FW_MODE_LEARNING, FW_NO_RULE, "RRRR", "RRRR"},
	{FW_MODE_LEARNING, FW_NOT_LOADED, "RRRR", "RRRR"},
	{FW_MODE_LEARNING, FW_IS_REFUSED, "RRRR", "RRRR"},
	{FW_MODE_PERMISSIVE, FW_ALLOWED, "RRRR", "RRRR"},
	{FW_MODE_PERMISSIVE, FW_NO_RULE, "Rrrr", "Rrrr"},
	{FW_MODE_PERMISSIVE, FW_NOT_LOADED, "rrrr", "rrrr"},
	{FW_MODE_PERMISSIVE, FW_IS_REFUSED, "rrrr", "rrrr"},
	{FW_MODE_GUARD, FW_ALLOWED, "RRRR", "RRRR"},
	{FW_MODE_GUARD, FW_NO_RULE, "RrBB", "RrBB"},
	{FW_MODE_GUARD, FW_NOT_LOADED, "BBBB", "BBBB"},
	{FW_MODE_GUARD, FW_IS_REFUSED, "BBBB", "BBBB"},
	{FW_MODE_ENFORCING, FW_ALLOWED, "RRRR", "RRRR"},
	{FW_MODE_ENFORCING, FW_NO_RULE, "BBBB", "RRRR"},
	{FW_MODE_ENFORCING, FW_NOT_LOADED, "BBBB", "BBBB"},
	{FW_MODE_ENFORCING, FW_IS_REFUSED, "BBBB", "BBBB"},
};

int
main(void)
{
	static const uint32 fired[] = {0, QUIET, LOUD, QUIET | LOUD};
	int			failures = 0;

	for (int i = 0; i < lengthof(expected); i++)
		for (int t = 0; t < 2; t++)
			for (int f = 0; f < 4; f++)
			{
				FwAct		act = fw_decide(expected[i].mode, expected[i].check,
											t == 1, fired[f], LOUD);
				char		got = act == FW_ACT_RUN ? 'R' :
					act == FW_ACT_REPORT ? 'r' : 'B';
				char		want = (t ? expected[i].templated :
									expected[i].plain)[f];

				if (got != want)
				{
					(printf) ("FAIL decide: mode %d, check %d, templated %d, fired %d: expected %c, got %c\n",
							  expected[i].mode, expected[i].check, t, f, want,
							  got);
					failures++;
				}
			}
	if (failures == 0)
		(puts) ("ok   decide: every combination");
	return failures != 0;
}
