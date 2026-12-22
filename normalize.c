/*-------------------------------------------------------------------------
 *
 * normalize.c
 *		Replace literal constants with '?' in the query text kept for display.
 *
 * Also the canonical token stream that identifies utility statements.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <ctype.h>

#include "lib/stringinfo.h"
#include "parser/scanner.h"
#include "parser/scansup.h"

#include "sql_firewall.h"

/*
 * Is the token starting here a literal?  The scanner's token numbers aren't in
 * the installed headers, but a literal can be told by how it starts: no
 * identifier or operator begins like one, and $1 is a parameter.
 */
static bool
is_literal(const char *s)
{
	if (isdigit((unsigned char) s[0]) || s[0] == '\'')
		return true;
	if (s[0] == '.')
		return isdigit((unsigned char) s[1]);
	if (s[0] == '$')			/* dollar-quoted string */
		return s[1] != '\0' && !isdigit((unsigned char) s[1]);
	if ((s[0] == 'u' || s[0] == 'U') && s[1] == '&')
		return s[2] == '\'';
	return s[0] != '\0' && strchr("bBeExX", s[0]) != NULL && s[1] == '\'';
}

char *
fw_normalize(const char *query)
{
	StringInfoData out;
	core_yyscan_t scanner;
	core_yy_extra_type extra;
	core_YYSTYPE value;
	YYLTYPE		location;
	int			copied = 0;

	initStringInfo(&out);
	scanner = scanner_init(query, &extra, &ScanKeywords, ScanKeywordTokens);
#if PG_VERSION_NUM < 190000
	/* the statement was already parsed once; don't repeat warnings */
	extra.escape_string_warning = false;
#endif

	while (core_yylex(&value, &location, scanner) != 0)
	{
		if (is_literal(extra.scanbuf + location))
		{
			appendBinaryStringInfo(&out, query + copied, location - copied);
			appendStringInfoChar(&out, '?');
			/* flex has terminated the current token in scanbuf */
			copied = location + strlen(extra.scanbuf + location);
		}
	}
	scanner_finish(scanner);

	appendStringInfoString(&out, query + copied);
	return out.data;
}

static void
put_token(StringInfo out, char kind, const char *text)
{
	int			len = strlen(text);

	appendStringInfoChar(out, kind);
	appendBinaryStringInfo(out, (const char *) &len, sizeof(len));
	appendBinaryStringInfo(out, text, len);
}

/*
 * Append the statement's tokens, literals included.  Whitespace and comments
 * are dropped and unquoted words are folded to lower case.
 */
void
fw_put_tokens(StringInfo out, const char *query)
{
	core_yyscan_t scanner;
	core_yy_extra_type extra;
	core_YYSTYPE value;
	YYLTYPE		location;

	scanner = scanner_init(query, &extra, &ScanKeywords, ScanKeywordTokens);
#if PG_VERSION_NUM < 190000
	extra.escape_string_warning = false;
#endif

	while (core_yylex(&value, &location, scanner) != 0)
	{
		const char *s = extra.scanbuf + location;

		if (isdigit((unsigned char) s[0]) ||
			(s[0] == '.' && isdigit((unsigned char) s[1])))
			put_token(out, 'n', s);
		else if (is_literal(s))
		{
			/* the decoded string, plus the prefix of a bit string */
			char		kind = pg_tolower((unsigned char) s[0]);

			put_token(out, kind == 'b' || kind == 'x' ? kind : 's', value.str);
		}
		else if (s[0] == '"' || s[0] == '$' ||
				 ((s[0] == 'u' || s[0] == 'U') && s[1] == '&' && s[2] == '"'))
			put_token(out, 'q', s);
		else
			put_token(out, 'w', downcase_identifier(s, strlen(s), false, false));
	}
	scanner_finish(scanner);
}
