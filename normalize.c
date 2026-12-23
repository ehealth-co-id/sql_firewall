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

/* Is there a comment among the whitespace between two tokens? */
static bool
gap_has_comment(const char *from, const char *to)
{
	for (const char *p = from; p + 1 < to; p++)
		if ((p[0] == '-' && p[1] == '-') || (p[0] == '/' && p[1] == '*'))
			return true;
	return false;
}

/*
 * Is there a comment in the statement at location, of len bytes or with len 0
 * the rest of source, or after it and before the next one?
 */
bool
fw_has_comment(const char *source, int location, int len)
{
	const char *start = source + Max(location, 0);
	core_yyscan_t scanner;
	core_yy_extra_type extra;
	core_YYSTYPE value;
	YYLTYPE		at;
	int			end = 0;		/* of the previous token */
	bool		found = false;
	bool		stopped = false;

	/* mostly there is nothing that could start one, and no need to scan */
	if (!strstr(start, "--") && !strstr(start, "/*"))
		return false;

	scanner = scanner_init(start, &extra, &ScanKeywords, ScanKeywordTokens);
#if PG_VERSION_NUM < 190000
	extra.escape_string_warning = false;
#endif

	while (!found && !stopped && core_yylex(&value, &at, scanner) != 0)
	{
		found = gap_has_comment(start + end, start + at);
		stopped = len > 0 && at >= len && strcmp(extra.scanbuf + at, ";") != 0;
		end = at + strlen(extra.scanbuf + at);
	}
	scanner_finish(scanner);

	if (!found && !stopped)
		found = gap_has_comment(start + end, start + strlen(start));
	return found;
}

/* What stands between two tokens, or before the first or after the last. */
static void
append_gap(StringInfo out, const char *from, const char *to, bool inner)
{
	if (gap_has_comment(from, to))
		appendBinaryStringInfo(out, from, to - from);
	else if (inner && to > from)
		appendStringInfoChar(out, ' ');
}

/*
 * The statement on one line, with '?' for its literals.  Line breaks and
 * indentation between tokens become one space; a gap with a comment is left as
 * it is, so that what follows a "--" comment stays on a line of its own.
 */
char *
fw_normalize(const char *query)
{
	StringInfoData out;
	core_yyscan_t scanner;
	core_yy_extra_type extra;
	core_YYSTYPE value;
	YYLTYPE		location;
	int			end = 0;		/* of the previous token */

	initStringInfo(&out);
	scanner = scanner_init(query, &extra, &ScanKeywords, ScanKeywordTokens);
#if PG_VERSION_NUM < 190000
	/* the statement was already parsed once; don't repeat warnings */
	extra.escape_string_warning = false;
#endif

	while (core_yylex(&value, &location, scanner) != 0)
	{
		/* flex has terminated the current token in scanbuf */
		int			len = strlen(extra.scanbuf + location);

		append_gap(&out, query + end, query + location, out.len > 0);
		if (is_literal(extra.scanbuf + location))
			appendStringInfoChar(&out, '?');
		else
			appendBinaryStringInfo(&out, query + location, len);
		end = location + len;
	}
	scanner_finish(scanner);

	append_gap(&out, query + end, query + strlen(query), false);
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

/* A quoted identifier or a parameter: kept as written. */
static bool
is_verbatim(const char *s)
{
	return s[0] == '"' || s[0] == '$' ||
		((s[0] == 'u' || s[0] == 'U') && s[1] == '&' && s[2] == '"');
}

/*
 * Is the name a temporary schema or table as PostgreSQL generates them, such as
 * pg_temp_3 or pg_temp_16416_2?  REFRESH MATERIALIZED VIEW CONCURRENTLY uses
 * these, and they differ between sessions and views.
 */
bool
fw_is_generated_temp_name(const char *name)
{
	const char *p;

	if (strncmp(name, "pg_temp_", 8) != 0)
		return false;
	p = name + 8;
	for (int part = 0; part < 2; part++)
	{
		if (!isdigit((unsigned char) *p))
			return false;
		while (isdigit((unsigned char) *p))
			p++;
		if (*p != '_')
			break;
		p++;
	}
	return *p == '\0';
}

/*
 * A word token, with generated names in a temporary schema made alike.  Only
 * PostgreSQL can create a schema whose name starts with pg_, so *in_temp says
 * that the previous word was one.
 */
static void
put_word(StringInfo out, const char *word, bool qualifies, bool *in_temp)
{
	bool		generated = fw_is_generated_temp_name(word);

	if (generated && (qualifies || *in_temp))
		put_token(out, 'w', "pg_temp_N");
	else
		put_token(out, 'w', word);
	*in_temp = generated && qualifies;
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
	bool		in_temp = false;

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
		else if (is_verbatim(s))
			put_token(out, 'q', s);
		else if (strcmp(s, ".") == 0)
			put_token(out, 'w', s);		/* keeps in_temp */
		else
			put_word(out, downcase_identifier(s, strlen(s), false, false),
					 query[location + strlen(s)] == '.', &in_temp);
	}
	scanner_finish(scanner);
}
