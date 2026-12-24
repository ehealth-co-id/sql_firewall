/*-------------------------------------------------------------------------
 *
 * fingerprint.c
 *		SHA-256 of a canonical encoding of a Query tree.
 *
 * Each node is a tag of our own followed by its fields in a fixed order.
 * Objects are written by qualified name, ordinary literals by type only.
 * A node type this file does not know makes the whole statement unsupported.
 *
 * fingerprint_fields.txt lists how every field of every node is treated.
 * See docs/fingerprint-design.md.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "access/htup_details.h"
#include "catalog/namespace.h"
#include "catalog/pg_collation.h"
#include "catalog/pg_opclass.h"
#include "catalog/pg_operator.h"
#include "catalog/pg_proc.h"
#include "catalog/pg_type.h"
#include "common/hashfn.h"
#include "commands/defrem.h"
#include "common/cryptohash.h"
#include "common/sha2.h"
#include "fmgr.h"
#include "lib/stringinfo.h"
#include "miscadmin.h"
#include "nodes/makefuncs.h"
#include "nodes/nodeFuncs.h"
#include "nodes/parsenodes.h"
#include "nodes/primnodes.h"
#include "nodes/value.h"
#include "parser/parsetree.h"
#include "utils/inval.h"
#include "utils/hsearch.h"
#include "utils/guc.h"
#include "rewrite/rewriteManip.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/syscache.h"
#include "utils/varlena.h"

#include "sql_firewall.h"
#include "sql_firewall_rules.h"
#include "fwtree.h"

/*
 * Our node tags.  PostgreSQL's NodeTag and enum numbers move between versions,
 * so only append to this list, and change FW_ENCODING_VERSION when the
 * encoding changes.
 */
typedef enum FwTag
{
	FW_NULL, FW_LIST, FW_INTLIST, FW_STRING,
	FW_QUERY, FW_RTE, FW_TABLESAMPLE, FW_TABLEFUNC, FW_SORTGROUP,
	FW_GROUPINGSET, FW_WINDOWCLAUSE, FW_ROWMARK, FW_WITHCHECK, FW_CTE,
	FW_CTESEARCH, FW_CTECYCLE, FW_TARGETENTRY, FW_RANGETBLREF, FW_JOINEXPR,
	FW_FROMEXPR, FW_ONCONFLICT, FW_MERGEACTION, FW_SETOPERATION,
	FW_RANGETBLFUNCTION, FW_VAR, FW_CONST, FW_PARAM, FW_AGGREF,
	FW_GROUPINGFUNC, FW_WINDOWFUNC, FW_RUNCONDITION, FW_MERGESUPPORT,
	FW_SUBSCRIPTING, FW_FUNCEXPR, FW_NAMEDARG, FW_OPEXPR, FW_DISTINCTEXPR,
	FW_NULLIFEXPR, FW_SCALARARRAYOP, FW_BOOLEXPR, FW_SUBLINK,
	FW_FIELDSELECT, FW_FIELDSTORE, FW_RELABEL, FW_COERCEVIAIO,
	FW_ARRAYCOERCE, FW_CONVERTROWTYPE, FW_COLLATE, FW_CASE, FW_CASEWHEN,
	FW_CASETEST, FW_ARRAY, FW_ROW, FW_ROWCOMPARE, FW_COALESCE, FW_MINMAX,
	FW_SQLVALUE, FW_XML, FW_JSONFORMAT, FW_JSONRETURNING, FW_JSONVALUE,
	FW_JSONCONSTRUCTOR, FW_JSONISPREDICATE, FW_JSONBEHAVIOR, FW_JSONEXPR,
	FW_JSONTABLEPATH, FW_JSONTABLEPATHSCAN, FW_JSONTABLESIBLINGJOIN,
	FW_NULLTEST, FW_BOOLEANTEST, FW_COERCETODOMAIN, FW_COERCETODOMAINVALUE,
	FW_SETTODEFAULT, FW_CURRENTOF, FW_NEXTVALUE, FW_INFERENCEELEM,
	FW_RETURNING,
	/* variants */
	FW_CONST_FREE, FW_CONST_PINNED, FW_CONST_OBJECT, FW_COLLAPSED,

	/*
	 * A node that uses a field not all supported versions have.  Such a field
	 * is written only then, so that other nodes encode alike everywhere; the
	 * leading tag says which layout follows.
	 */
	FW_QUERY_MERGE, FW_VAR_RETURNING, FW_WINDOWFUNC_EXT, FW_ONCONFLICT_LOCK, FW_XML_INDENT, FW_TABLEFUNC_EXT, FW_WINDOWCLAUSE_RUN,
	FW_JSONCONSTRUCTOR_FORMAT,
	FW_BASE,					/* a statement without its outermost WHERE */
	FW_COLLAPSED_CAST			/* a collapsed array that is converted whole */
} FwTag;

typedef struct Walker
{
	StringInfo	out;
	StringInfo	tree;			/* the same with its boundaries, or NULL */
	List	   *queries;		/* enclosing Query nodes, innermost first */
	List	   *sensitive_names;
	bool		pin_all;		/* encode every literal with its value */
	bool		sensitive;		/* a sensitive call was seen */
	uint32		risks;			/* of the query in a utility statement */
	bool		unsupported;
} Walker;

static void put_node(Walker *c, const void *node);
static void put_any_node(Walker *c, const void *node);
static List *sensitive_names(void);
static MemoryContext scratch_begin(MemoryContext *old);
static void scratch_end(MemoryContext scratch, MemoryContext old);
static StringInfo output_buffer(void);
static void put_type(Walker *c, Oid typid);
static void put_namespace(Walker *c, Oid nsp);

/* ---------------- primitives ---------------- */

/*
 * Inline, as an encoding is mostly tags and numbers.  An encoding is bytes with
 * a length, so unlike appendBinaryStringInfo() this ends it with no '\0'.
 */
static inline void
put_bytes(Walker *c, const void *data, int len)
{
	StringInfo	out = c->out;

	if (unlikely(len >= out->maxlen - out->len))
		enlargeStringInfo(out, len);
	memcpy(out->data + out->len, data, len);
	out->len += len;
}

/* ---- the tree: see fwtree.h ---- */

/*
 * This file is compiled twice: as it is, and by record.c to make trees.  So the
 * walk that every planned statement takes has no trace of recording in it.
 */
#ifdef FWTREE_RECORD
#define RECORDING(c)	((c)->tree != NULL)
#else
#define RECORDING(c)	false
#endif

static inline void
tree_op(Walker *c, int op)
{
	if (RECORDING(c))
		appendStringInfoCharMacro(c->tree, (char) op);
}

static inline void
tree_varint(Walker *c, uint32 value)
{
	for (; value >= 0x80; value >>= 7)
		appendStringInfoCharMacro(c->tree, (char) (value | 0x80));
	appendStringInfoCharMacro(c->tree, (char) value);
}

static inline void
tree_note(Walker *c, int note)
{
	tree_op(c, TR_NOTE);
	tree_op(c, note);
}

static inline void
tree_int(Walker *c, int32 value)
{
	if (value >= 0 && value < TR_SMALL)
		tree_op(c, TR_SMALL | value);
	else
	{
		tree_op(c, TR_INT);
		tree_varint(c, ((uint32) value << 1) ^ (uint32) (value >> 31));
	}
}

/* ---- both ---- */

static inline void
put_tag(Walker *c, FwTag tag)
{
	char		byte = (char) tag;

	put_bytes(c, &byte, 1);
	if (RECORDING(c))
		tree_op(c, TR_TAG | tag);
}

static inline void
put_int(Walker *c, int32 value)
{
	put_bytes(c, &value, sizeof(value));
	if (RECORDING(c))
		tree_int(c, value);
}

static void
put_string(Walker *c, const char *s, int op)
{
	int32		len = s ? strlen(s) : -1;

	put_bytes(c, &len, sizeof(len));
	if (len > 0)
		put_bytes(c, s, len);
	if (!RECORDING(c))
		return;
	tree_op(c, s ? op : TR_NONE);
	if (s)
	{
		tree_varint(c, len);
		appendBinaryStringInfo(c->tree, s, len);
	}
}

static void
put_str(Walker *c, const char *s)
{
	put_string(c, s, TR_STR);
}

static void
put_column(Walker *c, const char *name)
{
	put_string(c, name, TR_COLUMN);
}

/* A node encoded on its own, for sorting and comparing. */
typedef struct EncodedData
{
	StringInfoData bytes;		/* must be first: what is compared */
	StringInfo	tree;
} EncodedData;

static StringInfo
encode_apart(Walker *c, const void *node)
{
	StringInfo	saved = c->out;
	StringInfo	saved_tree = c->tree;
	EncodedData *result = palloc(sizeof(EncodedData));

	initStringInfo(&result->bytes);
	c->out = &result->bytes;
	if (RECORDING(c))
		c->tree = makeStringInfo();
	result->tree = c->tree;
	put_node(c, node);
	c->out = saved;
	c->tree = saved_tree;
	return &result->bytes;
}

static void
put_encoded(Walker *c, StringInfo encoded)
{
	StringInfo	tree = ((EncodedData *) encoded)->tree;
	int32		len = encoded->len;

	put_bytes(c, &len, sizeof(len));
	put_bytes(c, encoded->data, len);
	if (RECORDING(c))
	{
		tree_op(c, TR_PART);
		appendBinaryStringInfo(c->tree, tree->data, tree->len);
		tree_op(c, TR_END);
	}
}

static int
compare_encoded(const void *a, const void *b)
{
	StringInfo	x = *(StringInfo const *) a;
	StringInfo	y = *(StringInfo const *) b;
	int			cmp = memcmp(x->data, y->data, Min(x->len, y->len));

	return cmp != 0 ? cmp : x->len - y->len;
}

/* ---------------- what has been encoded before ---------------- */

/*
 * Encoding a schema, type, function, operator or collation reads the catalogs,
 * and the same ones come up every time a statement is planned.  Their bytes are kept
 * until any of those catalogs changes.
 */
typedef enum FwName
{
	/* stored in trees: see fwtree.h */
	FW_NAME_NAMESPACE = 0, FW_NAME_TYPE = 1, FW_NAME_FUNCTION = 2,
	FW_NAME_OPERATOR = 3, FW_NAME_RELATION = 4, FW_NAME_COLLATION = 5
} FwName;

/* a tree has a byte for each of these */
StaticAssertDecl(FW_COLLAPSED_CAST < TR_TAG, "too many tags for a tree");
StaticAssertDecl(FW_NAME_COLLATION < TR_NAMES, "too many names for a tree");

typedef struct NameKey
{
	uint32		kind;
	Oid			oid;
} NameKey;

typedef struct NameEntry
{
	NameKey		key;			/* must be first */
	bool		sensitive;		/* a sensitive call is among them */
	uint64		relations;		/* relation_changes, for a relation */
	int			len;
	char	   *data;
} NameEntry;

#define FW_MAX_NAMES	4096

static HTAB *names_cache = NULL;
static MemoryContext names_context = NULL;
static uint64 names_changes = 1;	/* counts what may have changed them */
static uint64 names_cached_at = 0;
/* pg_class changes far more often, so only relations are dropped then */
static uint64 relation_changes = 1;
static bool sensitive_stale = true; /* sensitive_names() has to parse again */

/* sql_firewall.sensitive_functions is about to change. */
void
fw_forget_names(void)
{
	names_changes++;
	sensitive_stale = true;
#ifndef FWTREE_RECORD
	/* the copy in record.c has a list of its own */
	record_forget_names();
#endif
}

static void
#if PG_VERSION_NUM >= 190000
names_changed(Datum arg, SysCacheIdentifier cacheid, uint32 hashvalue)
#else
names_changed(Datum arg, int cacheid, uint32 hashvalue)
#endif
{
	if (cacheid == RELOID)
		relation_changes++;
	else
		names_changes++;
}

static void
reset_names(void)
{
	HASHCTL		info = {.keysize = sizeof(NameKey), .entrysize = sizeof(NameEntry)};

	if (!names_context)
	{
		names_context = AllocSetContextCreate(TopMemoryContext,
											  "sql_firewall names",
											  ALLOCSET_SMALL_SIZES);
		CacheRegisterSyscacheCallback(NAMESPACEOID, names_changed, (Datum) 0);
		CacheRegisterSyscacheCallback(TYPEOID, names_changed, (Datum) 0);
		CacheRegisterSyscacheCallback(PROCOID, names_changed, (Datum) 0);
		CacheRegisterSyscacheCallback(OPEROID, names_changed, (Datum) 0);
		CacheRegisterSyscacheCallback(COLLOID, names_changed, (Datum) 0);
		CacheRegisterSyscacheCallback(RELOID, names_changed, (Datum) 0);
	}
	else
		MemoryContextReset(names_context);
	info.hcxt = names_context;
	names_cache = hash_create("sql_firewall names", 128, &info,
							  HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	names_cached_at = names_changes;
}

/* What encode() writes for this object, from the cache if it is there. */
static void
put_cached(Walker *c, FwName kind, Oid oid,
		   void (*encode) (Walker *c, Oid oid))
{
	NameKey		key = {kind, oid};
	NameEntry  *entry;
	uint64		changes;
	uint64		relations;
	bool		sensitive;
	bool		found;
	int			start;

	/* no object, which is written alike for every kind */
	if (!OidIsValid(oid))
	{
		put_str(c, NULL);
		return;
	}

	/* the cache holds no trees, which are made only now and then */
	if (RECORDING(c))
	{
		tree_op(c, TR_NAME + kind);
		encode(c, oid);
		tree_op(c, TR_END);
		return;
	}

	if (!names_cache || names_cached_at != names_changes)
		reset_names();
	entry = hash_search(names_cache, &key, HASH_FIND, NULL);
	if (entry && (kind != FW_NAME_RELATION ||
				  entry->relations == relation_changes))
	{
		put_bytes(c, entry->data, entry->len);
		c->sensitive |= entry->sensitive;
		return;
	}

	if (hash_get_num_entries(names_cache) >= FW_MAX_NAMES)
		reset_names();

	/* no entry is held over encode(), which may empty the cache */
	changes = names_changes;
	relations = relation_changes;
	start = c->out->len;
	sensitive = c->sensitive;
	c->sensitive = false;
	encode(c, oid);
	if (!c->unsupported && changes == names_changes &&
		names_cached_at == changes &&
		(kind != FW_NAME_RELATION || relations == relation_changes))
	{
		int			len = c->out->len - start;
		char	   *data = MemoryContextAlloc(names_context, Max(len, 1));

		memcpy(data, c->out->data + start, len);
		entry = hash_search(names_cache, &key, HASH_ENTER, &found);
		if (found)
			pfree(entry->data);
		entry->relations = relations;
		entry->sensitive = c->sensitive;
		entry->len = len;
		entry->data = data;
	}
	c->sensitive |= sensitive;
}

/* ---------------- objects, by qualified name ---------------- */

static void
encode_namespace(Walker *c, Oid nsp)
{
	if (!OidIsValid(nsp))
		put_str(c, NULL);
	else if (isAnyTempNamespace(nsp))
		put_str(c, "pg_temp");
	else
		put_str(c, get_namespace_name(nsp));
}

/* The name of an object in a schema, with generated temporary names alike. */
static void
put_local_name(Walker *c, const char *name, Oid nsp)
{
	if (fw_is_generated_temp_name(name) && isAnyTempNamespace(nsp))
		put_str(c, "pg_temp_N");
	else
		put_str(c, name);
}

static void
encode_relation(Walker *c, Oid relid)
{
	char	   *name = OidIsValid(relid) ? get_rel_name(relid) : NULL;

	if (name)
	{
		Oid			nsp = get_rel_namespace(relid);

		put_local_name(c, name, nsp);
		put_namespace(c, nsp);
		put_int(c, get_rel_relkind(relid));
	}
	else
	{
		put_str(c, NULL);
		if (OidIsValid(relid))
			c->unsupported = true;
	}
}

static void
put_namespace(Walker *c, Oid nsp)
{
	put_cached(c, FW_NAME_NAMESPACE, nsp, encode_namespace);
}

static void
put_relation(Walker *c, Oid relid)
{
	put_cached(c, FW_NAME_RELATION, relid, encode_relation);
}

static void
encode_type(Walker *c, Oid typid)
{
	HeapTuple	tuple;
	Form_pg_type form;

	if (!OidIsValid(typid))
	{
		put_str(c, NULL);
		return;
	}
	tuple = SearchSysCache1(TYPEOID, ObjectIdGetDatum(typid));
	if (!HeapTupleIsValid(tuple))
	{
		c->unsupported = true;
		return;
	}
	form = (Form_pg_type) GETSTRUCT(tuple);
	put_local_name(c, NameStr(form->typname), form->typnamespace);
	put_namespace(c, form->typnamespace);
	ReleaseSysCache(tuple);
}

static void
put_type(Walker *c, Oid typid)
{
	put_cached(c, FW_NAME_TYPE, typid, encode_type);
}

static bool
is_reg_type(Oid typid)
{
	switch (typid)
	{
		case REGPROCOID:
		case REGPROCEDUREOID:
		case REGOPEROID:
		case REGOPERATOROID:
		case REGCLASSOID:
		case REGTYPEOID:
		case REGCONFIGOID:
		case REGDICTIONARYOID:
		case REGNAMESPACEOID:
		case REGROLEOID:
		case REGCOLLATIONOID:
#ifdef REGDATABASEOID
		case REGDATABASEOID:
#endif
			return true;
		default:
			return false;
	}
}

static bool
is_string_type(Oid typid)
{
	return typid == TEXTOID || typid == VARCHAROID || typid == BPCHAROID ||
		typid == NAMEOID || typid == CSTRINGOID || typid == UNKNOWNOID;
}

/*
 * Write a function's identity and note if calling it is sensitive: it is in
 * sql_firewall.sensitive_functions, or it turns text into a reg* value.
 */
static void
encode_function(Walker *c, Oid funcid)
{
	HeapTuple	tuple;
	Form_pg_proc form;
	ListCell   *lc;

	if (!OidIsValid(funcid))
	{
		put_str(c, NULL);
		return;
	}
	tuple = SearchSysCache1(PROCOID, ObjectIdGetDatum(funcid));
	if (!HeapTupleIsValid(tuple))
	{
		c->unsupported = true;
		return;
	}
	form = (Form_pg_proc) GETSTRUCT(tuple);

	put_str(c, NameStr(form->proname));
	put_namespace(c, form->pronamespace);
	put_int(c, form->pronargs);
	for (int i = 0; i < form->pronargs; i++)
	{
		Oid			argtype = form->proargtypes.values[i];

		put_type(c, argtype);
		if (is_reg_type(form->prorettype) && is_string_type(argtype))
			c->sensitive = true;
	}
	foreach(lc, c->sensitive_names)
	{
		if (strcmp(NameStr(form->proname), (char *) lfirst(lc)) == 0)
			c->sensitive = true;
	}
	if (form->provolatile != PROVOLATILE_IMMUTABLE)
		tree_note(c, form->provolatile == PROVOLATILE_VOLATILE ?
				  NOTE_VOLATILE : NOTE_STABLE);
	ReleaseSysCache(tuple);
}

static void
put_function(Walker *c, Oid funcid)
{
	put_cached(c, FW_NAME_FUNCTION, funcid, encode_function);
}

static void
encode_operator(Walker *c, Oid opno)
{
	HeapTuple	tuple;
	Form_pg_operator form;
	Oid			code;

	if (!OidIsValid(opno))
	{
		put_str(c, NULL);
		return;
	}
	tuple = SearchSysCache1(OPEROID, ObjectIdGetDatum(opno));
	if (!HeapTupleIsValid(tuple))
	{
		c->unsupported = true;
		return;
	}
	form = (Form_pg_operator) GETSTRUCT(tuple);
	put_str(c, NameStr(form->oprname));
	put_namespace(c, form->oprnamespace);
	put_type(c, form->oprleft);
	put_type(c, form->oprright);
	code = form->oprcode;
	ReleaseSysCache(tuple);

	put_function(c, code);
}

static void
put_operator(Walker *c, Oid opno)
{
	put_cached(c, FW_NAME_OPERATOR, opno, encode_operator);
}

static void
encode_collation(Walker *c, Oid collid)
{
	HeapTuple	tuple;
	Form_pg_collation form;

	if (!OidIsValid(collid))
	{
		put_str(c, NULL);
		return;
	}
	tuple = SearchSysCache1(COLLOID, ObjectIdGetDatum(collid));
	if (!HeapTupleIsValid(tuple))
	{
		c->unsupported = true;
		return;
	}
	form = (Form_pg_collation) GETSTRUCT(tuple);
	put_str(c, NameStr(form->collname));
	put_namespace(c, form->collnamespace);
	ReleaseSysCache(tuple);
}

static void
put_collation(Walker *c, Oid collid)
{
	put_cached(c, FW_NAME_COLLATION, collid, encode_collation);
}

static void
put_opclass(Walker *c, Oid opclass)
{
	HeapTuple	tuple;
	Form_pg_opclass form;

	if (!OidIsValid(opclass))
	{
		put_str(c, NULL);
		return;
	}
	tuple = SearchSysCache1(CLAOID, ObjectIdGetDatum(opclass));
	if (!HeapTupleIsValid(tuple))
	{
		c->unsupported = true;
		return;
	}
	form = (Form_pg_opclass) GETSTRUCT(tuple);
	put_str(c, NameStr(form->opcname));
	put_namespace(c, form->opcnamespace);
	ReleaseSysCache(tuple);
}

static void
put_types(Walker *c, const List *oids)
{
	ListCell   *lc;

	tree_op(c, TR_NODE);
	put_int(c, list_length(oids));
	foreach(lc, oids)
		put_type(c, lfirst_oid(lc));
	tree_op(c, TR_END);
}

static void
put_collations(Walker *c, const List *oids)
{
	ListCell   *lc;

	tree_op(c, TR_NODE);
	put_int(c, list_length(oids));
	foreach(lc, oids)
		put_collation(c, lfirst_oid(lc));
	tree_op(c, TR_END);
}

/* A field of a composite value, by name where the type is known. */
static void
put_field(Walker *c, Oid typid, int fieldnum)
{
	Oid			relid = get_typ_typrelid(getBaseType(typid));
	char	   *name = OidIsValid(relid) && fieldnum > 0 ?
		get_attname(relid, fieldnum, true) : NULL;

	put_column(c, name);
	if (!name)
		put_int(c, fieldnum);
}

/* ---------------- constants ---------------- */

/* The value as text, independent of the session's output settings. */
static char *
constant_text(const Const *node)
{
	Oid			output;
	bool		is_varlena;
	int			nest;
	char	   *text;

	getTypeOutputInfo(node->consttype, &output, &is_varlena);

	nest = NewGUCNestLevel();
#define FIX_SETTING(name, value) \
	(void) set_config_option(name, value, PGC_USERSET, PGC_S_SESSION, \
							 GUC_ACTION_SAVE, true, 0, false)
	FIX_SETTING("datestyle", "ISO, YMD");
	FIX_SETTING("intervalstyle", "postgres");
	FIX_SETTING("timezone", "UTC");
	FIX_SETTING("extra_float_digits", "3");
	FIX_SETTING("bytea_output", "hex");
	text = OidOutputFunctionCall(output, node->constvalue);
	AtEOXact_GUC(true, nest);

	return text;
}

static void
put_const(Walker *c, const Const *node)
{
	Oid			base;

	put_tag(c, FW_CONST);
	put_type(c, node->consttype);
	put_int(c, node->consttypmod);
	put_collation(c, node->constcollid);
	put_int(c, node->constisnull);
	if (node->constisnull)
		return;

	base = getBaseType(node->consttype);
	if (is_reg_type(base))
	{
		Oid			value = DatumGetObjectId(node->constvalue);

		put_tag(c, FW_CONST_OBJECT);
		if (base == REGCLASSOID)
			put_relation(c, value);
		else if (base == REGTYPEOID)
			put_type(c, value);
		else if (base == REGPROCOID || base == REGPROCEDUREOID)
			put_function(c, value);
		else if (base == REGOPEROID || base == REGOPERATOROID)
			put_operator(c, value);
		else if (base == REGCOLLATIONOID)
			put_collation(c, value);
		else if (base == REGNAMESPACEOID)
			put_namespace(c, value);
		else
			put_str(c, constant_text(node));
	}
	else if (c->pin_all || base == BOOLOID ||
			 is_reg_type(get_element_type(base)))
	{
		put_tag(c, FW_CONST_PINNED);
		put_str(c, constant_text(node));
	}
	else
		put_tag(c, FW_CONST_FREE);
}

/* ---------------- canonical forms ---------------- */

/* A constant or external parameter, possibly relabeled. */
/*
 * A constant or parameter, possibly converted: "b IN (1, 2)" on a bigint column
 * casts each element.  The conversion stays part of the element's encoding, so
 * elements converted in different ways are not alike.
 */
static bool
is_plain_value(const Node *item)
{
	for (;;)
	{
		if (item && IsA(item, RelabelType))
			item = (const Node *) ((const RelabelType *) item)->arg;
		else if (item && IsA(item, FuncExpr) &&
				 ((const FuncExpr *) item)->funcformat == COERCE_IMPLICIT_CAST &&
				 list_length(((const FuncExpr *) item)->args) == 1)
			item = linitial(((const FuncExpr *) item)->args);
		else
			break;
	}
	return item && (IsA(item, Const) ||
					(IsA(item, Param) &&
					 ((const Param *) item)->paramkind == PARAM_EXTERN));
}

/*
 * x IN (1, 2, 3): if every element of the array is a constant or a parameter
 * with the same encoding, write it once, without the length.  The array may be
 * converted as a whole, as "v IN ('a', 'b')" on a varchar column is to text[].
 */
static bool
put_collapsed_array(Walker *c, const Node *node)
{
	const ArrayExpr *array;
	Node	   *conversion = NULL;	/* the node around the array, without it */
	StringInfo	first = NULL;
	Oid			element;
	ListCell   *lc;

	if (c->pin_all || node == NULL)
		return false;
	if (IsA(node, RelabelType))
	{
		RelabelType *copy = palloc(sizeof(RelabelType));

		*copy = *(const RelabelType *) node;
		node = (const Node *) copy->arg;
		copy->arg = NULL;
		conversion = (Node *) copy;
	}
	else if (IsA(node, ArrayCoerceExpr))
	{
		ArrayCoerceExpr *copy = palloc(sizeof(ArrayCoerceExpr));

		*copy = *(const ArrayCoerceExpr *) node;
		node = (const Node *) copy->arg;
		copy->arg = NULL;
		conversion = (Node *) copy;
	}
	if (node == NULL || !IsA(node, ArrayExpr))
		return false;
	array = (const ArrayExpr *) node;
	element = getBaseType(array->element_typeid);
	if (array->multidims || array->elements == NIL ||
		element == BOOLOID || is_reg_type(element))
		return false;

	foreach(lc, array->elements)
	{
		StringInfo	encoded;

		if (!is_plain_value(lfirst(lc)))
			return false;

		encoded = encode_apart(c, lfirst(lc));
		if (!first)
			first = encoded;
		else if (compare_encoded(&first, &encoded) != 0)
			return false;
	}

	/* what the elements become matters as much as what they are */
	if (conversion)
	{
		Oid			result = get_element_type(getBaseType(exprType(conversion)));

		if (!OidIsValid(result) || result == BOOLOID || is_reg_type(result))
			return false;
		tree_op(c, TR_NODE);
		put_tag(c, FW_COLLAPSED_CAST);
		put_node(c, conversion);
	}
	else
	{
		tree_op(c, TR_NODE);
		put_tag(c, FW_COLLAPSED);
	}
	put_type(c, array->array_typeid);
	put_collation(c, array->array_collid);
	put_encoded(c, first);
	tree_op(c, TR_END);
	return true;
}

/* AND and OR operands in byte order.  Duplicates are kept. */
static void
put_bool_expr(Walker *c, const BoolExpr *node)
{
	int			n = list_length(node->args);
	StringInfo *operands = palloc(n * sizeof(StringInfo));
	ListCell   *lc;
	int			i = 0;

	put_tag(c, FW_BOOLEXPR);
	put_int(c, node->boolop);
	foreach(lc, node->args)
		operands[i++] = encode_apart(c, lfirst(lc));
	if (node->boolop != NOT_EXPR)
		qsort(operands, n, sizeof(StringInfo), compare_encoded);

	put_int(c, n);
	for (i = 0; i < n; i++)
		put_encoded(c, operands[i]);
}

/*
 * Rows of VALUES are sorted, and rows with the same encoding are written once.
 */
static void
put_values(Walker *c, const List *rows)
{
	StringInfo *seen;
	int			n = 0;
	ListCell   *lc;

	tree_op(c, TR_NODE);
	if (rows == NIL)
	{
		put_int(c, 0);
		tree_op(c, TR_END);
		return;
	}
	seen = palloc(list_length(rows) * sizeof(StringInfo));

	foreach(lc, rows)
	{
		StringInfo	row = encode_apart(c, lfirst(lc));
		int			i;

		for (i = 0; i < n; i++)
			if (compare_encoded(&seen[i], &row) == 0)
				break;
		if (i == n)
			seen[n++] = row;
	}
	qsort(seen, n, sizeof(StringInfo), compare_encoded);

	put_int(c, n);
	for (int i = 0; i < n; i++)
		put_encoded(c, seen[i]);
	tree_op(c, TR_END);
}

/* ---------------- queries ---------------- */

/*
 * A target list.  For INSERT and UPDATE, resno is the column number in the
 * target table, so write the column's name instead.
 */
typedef struct Written
{
	const TargetEntry *tle;
	const char *column;			/* NULL if it writes none */
	int			position;
} Written;

/* Written columns by name, then the other entries in their own order. */
static int
compare_written(const void *a, const void *b)
{
	const Written *x = a;
	const Written *y = b;

	if (x->column && y->column)
		return strcmp(x->column, y->column);
	if (x->column || y->column)
		return x->column ? -1 : 1;
	return x->position - y->position;
}

/*
 * PostgreSQL orders written columns by their place in the table, which differs
 * between databases that share a rule set.  So they are encoded by name.
 */
static void
put_target_list(Walker *c, const List *list, Oid target)
{
	Written    *entries = palloc_array(Written, list_length(list));
	ListCell   *lc;
	int			n = 0;

	foreach(lc, list)
	{
		const TargetEntry *tle = lfirst_node(TargetEntry, lc);

		entries[n].tle = tle;
		entries[n].column = OidIsValid(target) && !tle->resjunk ?
			get_attname(target, tle->resno, true) : NULL;
		entries[n].position = n;
		n++;
	}
	if (OidIsValid(target))
		qsort(entries, n, sizeof(Written), compare_written);

	tree_op(c, TR_NODE);
	put_tag(c, FW_LIST);
	put_int(c, n);
	for (int i = 0; i < n; i++)
	{
		const TargetEntry *tle = entries[i].tle;

		tree_op(c, TR_NODE);
		put_tag(c, FW_TARGETENTRY);
		put_node(c, tle->expr);
		if (!OidIsValid(target))
			put_int(c, tle->resno);
		else if (!tle->resjunk)
			put_column(c, entries[i].column);
		put_int(c, tle->ressortgroupref);
		put_int(c, tle->resjunk);
		tree_op(c, TR_END);
	}
	tree_op(c, TR_END);
}

/* The relation whose columns INSERT and UPDATE target lists refer to. */
static Oid
target_relation(const Query *query)
{
	if (query->resultRelation <= 0)
		return InvalidOid;
	return rt_fetch(query->resultRelation, query->rtable)->relid;
}

static void
put_query(Walker *c, const Query *n)
{
	bool		writes_columns = (n->commandType == CMD_INSERT ||
								  n->commandType == CMD_UPDATE);
	bool		merge = false;
	List	   *rtable = n->rtable;

	if (n->utilityStmt != NULL)
	{
		c->unsupported = true;
		return;
	}

	c->queries = lcons((void *) n, c->queries);

#if PG_VERSION_NUM >= 170000
	merge = n->mergeTargetRelation != 0 || n->mergeJoinCondition != NULL;
#endif
#if PG_VERSION_NUM >= 180000

	/*
	 * PostgreSQL 18 adds an entry for GROUP BY at the end of the range table.
	 * put_var() writes the grouped expressions themselves, as older versions
	 * see them.
	 */
	if (n->hasGroupRTE)
	{
		ListCell   *lc;

		rtable = list_copy(rtable);
		foreach(lc, rtable)
		{
			if (lfirst_node(RangeTblEntry, lc)->rtekind == RTE_GROUP)
				rtable = foreach_delete_current(rtable, lc);
		}
	}
#endif

	put_tag(c, merge ? FW_QUERY_MERGE : FW_QUERY);
	put_int(c, n->commandType);
	put_int(c, n->override);
	put_int(c, n->resultRelation);
	put_int(c, n->hasDistinctOn);
	put_int(c, n->hasRecursive);
	put_int(c, n->groupDistinct);
	put_int(c, n->limitOption);
	put_node(c, n->cteList);
	put_node(c, rtable);
	put_node(c, n->jointree);
	put_node(c, n->mergeActionList);
	put_target_list(c, n->targetList,
					writes_columns ? target_relation(n) : InvalidOid);
	put_node(c, n->onConflict);
	put_node(c, n->returningList);
	put_node(c, n->groupClause);
	put_node(c, n->groupingSets);
	put_node(c, n->havingQual);
	put_node(c, n->windowClause);
	put_node(c, n->distinctClause);
	put_node(c, n->sortClause);
	put_node(c, n->limitOffset);
	put_node(c, n->limitCount);
	put_node(c, n->rowMarks);
	put_node(c, n->setOperations);
	put_node(c, n->withCheckOptions);
#if PG_VERSION_NUM >= 170000
	if (merge)
	{
		put_int(c, n->mergeTargetRelation);
		put_node(c, n->mergeJoinCondition);
	}
#endif

	c->queries = list_delete_first(c->queries);
}

/* The Query that is levelsup levels out, or NULL. */
static const Query *
outer_query(Walker *c, int levelsup)
{
	if (levelsup < 0 || levelsup >= list_length(c->queries))
	{
		c->unsupported = true;
		return NULL;
	}
	return list_nth(c->queries, levelsup);
}

static void
put_range_table_entry(Walker *c, const RangeTblEntry *n)
{
	put_tag(c, FW_RTE);
	put_int(c, n->rtekind);
	put_relation(c, n->relid);
	put_int(c, n->relkind);
	put_node(c, n->tablesample);
	put_node(c, n->subquery);
	if (n->rtekind == RTE_SUBQUERY && RECORDING(c) && fw_is_view(n))
		tree_note(c, NOTE_VIEW);
	put_int(c, n->security_barrier);
	put_int(c, n->jointype);
	put_int(c, n->joinmergedcols);
	put_node(c, n->joinaliasvars);
	put_node(c, n->functions);
	put_int(c, n->funcordinality);
	put_node(c, n->tablefunc);
	put_values(c, n->values_lists);

	/* a CTE is referred to by position, not by name */
	if (n->rtekind == RTE_CTE)
	{
		const Query *query = outer_query(c, n->ctelevelsup);
		int			position = 0;
		ListCell   *lc;

		if (!query)
			return;
		foreach(lc, query->cteList)
		{
			if (strcmp(lfirst_node(CommonTableExpr, lc)->ctename,
					   n->ctename) == 0)
				break;
			position++;
		}
		if (position == list_length(query->cteList))
			c->unsupported = true;
		put_int(c, position);
	}
	put_int(c, n->ctelevelsup);
	put_int(c, n->self_reference);
	put_types(c, n->coltypes);
	put_node(c, n->coltypmods);
	put_collations(c, n->colcollations);
	put_str(c, n->enrname);		/* a trigger's transition table */
	put_int(c, n->lateral);
	put_int(c, n->inh);
	put_node(c, n->securityQuals);
}

static void
put_var(Walker *c, const Var *n)
{
	const Query *query = outer_query(c, n->varlevelsup);
	const RangeTblEntry *rte;
	char	   *name = NULL;

	if (!query || n->varno < 1 || n->varno > list_length(query->rtable))
	{
		c->unsupported = true;
		return;
	}
	rte = rt_fetch(n->varno, query->rtable);
#if PG_VERSION_NUM >= 180000
	if (rte->rtekind == RTE_GROUP)
	{
		Node	   *grouped = copyObject(list_nth(rte->groupexprs,
												  n->varattno - 1));

		IncrementVarSublevelsUp(grouped, n->varlevelsup, 0);
		put_any_node(c, grouped);	/* the caller has opened a node */
		return;
	}
#endif
	if (rte->rtekind == RTE_RELATION && n->varattno != 0)
		name = get_attname(rte->relid, n->varattno, true);

#if PG_VERSION_NUM >= 180000
	put_tag(c, n->varreturningtype != VAR_RETURNING_DEFAULT ?
			FW_VAR_RETURNING : FW_VAR);
#else
	put_tag(c, FW_VAR);
#endif
	put_int(c, n->varno);
	put_int(c, n->varlevelsup);
	put_column(c, name);
	if (!name)
		put_int(c, n->varattno);
	put_type(c, n->vartype);
	put_int(c, n->vartypmod);
	put_collation(c, n->varcollid);
#if PG_VERSION_NUM >= 180000
	if (n->varreturningtype != VAR_RETURNING_DEFAULT)
		put_int(c, n->varreturningtype);
#endif
}

/* ---------------- the walker ---------------- */

#define INT(field)		put_int(c, (int32) n->field)
#define NODE(field)		put_node(c, n->field)
#define STR(field)		put_str(c, n->field)
#define TYPE(field)		put_type(c, n->field)
#define TYPES(field)	put_types(c, n->field)
#define COLL(field)		put_collation(c, n->field)
#define COLLS(field)	put_collations(c, n->field)
#define FUNC(field)		put_function(c, n->field)
#define OPER(field)		put_operator(c, n->field)
#define REL(field)		put_relation(c, n->field)

#define NODE_CASE(type, tag) \
	case T_##type: \
		{ \
			const type *n = node; \
			put_tag(c, tag);
#define END_CASE \
			break; \
		}

/* Does the node use a field that only newer versions have? */
static bool
windowfunc_extended(const WindowFunc *n)
{
#if PG_VERSION_NUM >= 190000
	if (n->ignore_nulls != 0)
		return true;
#endif
#if PG_VERSION_NUM >= 170000
	return n->runCondition != NIL;
#else
	return false;
#endif
}

static bool
onconflict_locks(const OnConflictExpr *n)
{
#if PG_VERSION_NUM >= 190000
	return n->lockStrength != 0;
#else
	return false;
#endif
}

static bool
xml_indented(const XmlExpr *n)
{
#if PG_VERSION_NUM >= 160000
	return n->indent;
#else
	return false;
#endif
}

static bool
tablefunc_extended(const TableFunc *n)
{
#if PG_VERSION_NUM >= 170000
	return n->functype != TFT_XMLTABLE;
#else
	return false;
#endif
}

static bool
windowclause_run(const WindowClause *n)
{
#if PG_VERSION_NUM < 170000
	return n->runCondition != NIL;
#else
	return false;
#endif
}

#if PG_VERSION_NUM >= 160000
static bool
jsonconstructor_formatted(const JsonConstructorExpr *n)
{
#if PG_VERSION_NUM >= 190000
	return n->format != NULL;
#else
	return false;
#endif
}
#endif

/* Function, aggregate and window function calls. */
static bool
put_call_node(Walker *c, const void *node)
{
	switch (nodeTag(node))
	{
			NODE_CASE(FuncExpr, FW_FUNCEXPR)
			FUNC(funcid);
			TYPE(funcresulttype);
			INT(funcretset);
			INT(funcvariadic);
			COLL(funccollid);
			COLL(inputcollid);
			NODE(args);
			END_CASE

			NODE_CASE(NamedArgExpr, FW_NAMEDARG)
			NODE(arg);
			STR(name);
			INT(argnumber);
			END_CASE

			NODE_CASE(Aggref, FW_AGGREF)
			FUNC(aggfnoid);
			TYPE(aggtype);
			COLL(aggcollid);
			COLL(inputcollid);
			TYPES(aggargtypes);
			NODE(aggdirectargs);
			NODE(args);
			NODE(aggorder);
			NODE(aggdistinct);
			NODE(aggfilter);
			INT(aggstar);
			INT(aggvariadic);
			INT(aggkind);
			INT(agglevelsup);
			END_CASE

			NODE_CASE(GroupingFunc, FW_GROUPINGFUNC)
			NODE(args);
			NODE(refs);
			INT(agglevelsup);
			END_CASE

			NODE_CASE(WindowFunc, windowfunc_extended(n) ?
					  FW_WINDOWFUNC_EXT : FW_WINDOWFUNC)
			FUNC(winfnoid);
			TYPE(wintype);
			COLL(wincollid);
			COLL(inputcollid);
			NODE(args);
			NODE(aggfilter);
			INT(winref);
			INT(winstar);
			INT(winagg);
#if PG_VERSION_NUM >= 170000
			if (windowfunc_extended(n))
			{
				NODE(runCondition);
#if PG_VERSION_NUM >= 190000
				INT(ignore_nulls);
#endif
			}
#endif
			END_CASE
#if PG_VERSION_NUM >= 170000
			NODE_CASE(WindowFuncRunCondition, FW_RUNCONDITION)
			OPER(opno);
			COLL(inputcollid);
			INT(wfunc_left);
			NODE(arg);
			END_CASE

			NODE_CASE(MergeSupportFunc, FW_MERGESUPPORT)
			TYPE(msftype);
			COLL(msfcollid);
			END_CASE
#endif

		default:
			return false;
	}
	return true;
}

/* Operators, parameters, subscripts and sublinks. */
static bool
put_operator_node(Walker *c, const void *node)
{
	switch (nodeTag(node))
	{
			NODE_CASE(Param, FW_PARAM)
			INT(paramkind);
			/* which of the client's values goes where is up to the client */
			if (n->paramkind != PARAM_EXTERN)
				INT(paramid);
			TYPE(paramtype);
			INT(paramtypmod);
			COLL(paramcollid);
			END_CASE

			NODE_CASE(SubscriptingRef, FW_SUBSCRIPTING)
			TYPE(refcontainertype);
			TYPE(refelemtype);
			TYPE(refrestype);
			INT(reftypmod);
			COLL(refcollid);
			NODE(refupperindexpr);
			NODE(reflowerindexpr);
			NODE(refexpr);
			NODE(refassgnexpr);
			END_CASE

		case T_OpExpr:
		case T_DistinctExpr:
		case T_NullIfExpr:
			{
				const OpExpr *n = node;

				put_tag(c, nodeTag(node) == T_OpExpr ? FW_OPEXPR :
						nodeTag(node) == T_DistinctExpr ? FW_DISTINCTEXPR :
						FW_NULLIFEXPR);
				OPER(opno);
				TYPE(opresulttype);
				INT(opretset);
				COLL(opcollid);
				COLL(inputcollid);
				NODE(args);
				break;
			}

			NODE_CASE(ScalarArrayOpExpr, FW_SCALARARRAYOP)
			OPER(opno);
			INT(useOr);
			COLL(inputcollid);
			put_node(c, linitial(n->args));
			if (!put_collapsed_array(c, lsecond(n->args)))
				put_node(c, lsecond(n->args));
			END_CASE

			NODE_CASE(SubLink, FW_SUBLINK)
			INT(subLinkType);
			INT(subLinkId);
			NODE(testexpr);
			NODE(subselect);
			END_CASE

		default:
			return false;
	}
	return true;
}

/* Casts, field access and domains. */
static bool
put_cast_node(Walker *c, const void *node)
{
	switch (nodeTag(node))
	{
			NODE_CASE(FieldSelect, FW_FIELDSELECT)
			NODE(arg);
			put_field(c, exprType((const Node *) n->arg), n->fieldnum);
			TYPE(resulttype);
			INT(resulttypmod);
			COLL(resultcollid);
			END_CASE

			NODE_CASE(FieldStore, FW_FIELDSTORE)
			ListCell   *lc;

			NODE(arg);
			NODE(newvals);
			put_int(c, list_length(n->fieldnums));
			foreach(lc, n->fieldnums)
				put_field(c, n->resulttype, lfirst_int(lc));
			TYPE(resulttype);
			END_CASE

			NODE_CASE(RelabelType, FW_RELABEL)
			NODE(arg);
			TYPE(resulttype);
			INT(resulttypmod);
			COLL(resultcollid);
			END_CASE

			NODE_CASE(CoerceViaIO, FW_COERCEVIAIO)
			NODE(arg);
			TYPE(resulttype);
			COLL(resultcollid);
			if (is_reg_type(getBaseType(n->resulttype)))
				c->sensitive = true;
			END_CASE

			NODE_CASE(ArrayCoerceExpr, FW_ARRAYCOERCE)
			NODE(arg);
			NODE(elemexpr);
			TYPE(resulttype);
			INT(resulttypmod);
			COLL(resultcollid);
			END_CASE

			NODE_CASE(ConvertRowtypeExpr, FW_CONVERTROWTYPE)
			NODE(arg);
			TYPE(resulttype);
			END_CASE

			NODE_CASE(CollateExpr, FW_COLLATE)
			NODE(arg);
			COLL(collOid);
			END_CASE

			NODE_CASE(CoerceToDomain, FW_COERCETODOMAIN)
			NODE(arg);
			TYPE(resulttype);
			INT(resulttypmod);
			COLL(resultcollid);
			END_CASE

			NODE_CASE(CoerceToDomainValue, FW_COERCETODOMAINVALUE)
			TYPE(typeId);
			INT(typeMod);
			COLL(collation);
			END_CASE

			NODE_CASE(SetToDefault, FW_SETTODEFAULT)
			TYPE(typeId);
			INT(typeMod);
			COLL(collation);
			END_CASE

		default:
			return false;
	}
	return true;
}

/* Conditionals and tests. */
static bool
put_test_node(Walker *c, const void *node)
{
	switch (nodeTag(node))
	{
			NODE_CASE(CaseExpr, FW_CASE)
			TYPE(casetype);
			COLL(casecollid);
			NODE(arg);
			NODE(args);
			NODE(defresult);
			END_CASE

			NODE_CASE(CaseWhen, FW_CASEWHEN)
			NODE(expr);
			NODE(result);
			END_CASE

			NODE_CASE(CaseTestExpr, FW_CASETEST)
			TYPE(typeId);
			INT(typeMod);
			COLL(collation);
			END_CASE

			NODE_CASE(CoalesceExpr, FW_COALESCE)
			TYPE(coalescetype);
			COLL(coalescecollid);
			NODE(args);
			END_CASE

			NODE_CASE(MinMaxExpr, FW_MINMAX)
			TYPE(minmaxtype);
			COLL(minmaxcollid);
			COLL(inputcollid);
			INT(op);
			NODE(args);
			END_CASE

			NODE_CASE(NullTest, FW_NULLTEST)
			NODE(arg);
			INT(nulltesttype);
			INT(argisrow);
			END_CASE

			NODE_CASE(BooleanTest, FW_BOOLEANTEST)
			NODE(arg);
			INT(booltesttype);
			END_CASE

		default:
			return false;
	}
	return true;
}

/* Arrays, rows and other sources of values. */
static bool
put_value_node(Walker *c, const void *node)
{
	switch (nodeTag(node))
	{
			NODE_CASE(ArrayExpr, FW_ARRAY)
			TYPE(array_typeid);
			COLL(array_collid);
			TYPE(element_typeid);
			NODE(elements);
			INT(multidims);
			END_CASE

			NODE_CASE(RowExpr, FW_ROW)
			NODE(args);
			TYPE(row_typeid);
			NODE(colnames);
			END_CASE

			NODE_CASE(RowCompareExpr, FW_ROWCOMPARE)
			ListCell   *lc;

#if PG_VERSION_NUM >= 180000
			INT(cmptype);
#else
			INT(rctype);
#endif
			put_int(c, list_length(n->opnos));
			foreach(lc, n->opnos)
				put_operator(c, lfirst_oid(lc));
			COLLS(inputcollids);
			NODE(largs);
			NODE(rargs);
			END_CASE

			NODE_CASE(SQLValueFunction, FW_SQLVALUE)
			INT(op);
			TYPE(type);
			INT(typmod);
			END_CASE

			NODE_CASE(CurrentOfExpr, FW_CURRENTOF)
			INT(cvarno);
			INT(cursor_param);
			END_CASE

			NODE_CASE(NextValueExpr, FW_NEXTVALUE)
			REL(seqid);
			TYPE(typeId);
			END_CASE

			NODE_CASE(InferenceElem, FW_INFERENCEELEM)
			NODE(expr);
			COLL(infercollid);
			put_opclass(c, n->inferopclass);
			END_CASE
#if PG_VERSION_NUM >= 180000
			NODE_CASE(ReturningExpr, FW_RETURNING)
			INT(retlevelsup);
			INT(retold);
			NODE(retexpr);
			END_CASE
#endif

		default:
			return false;
	}
	return true;
}

/* Targets, the join tree, ON CONFLICT and MERGE. */
static bool
put_jointree_node(Walker *c, const void *node)
{
	switch (nodeTag(node))
	{
			NODE_CASE(TargetEntry, FW_TARGETENTRY)
			NODE(expr);
			INT(resno);
			INT(ressortgroupref);
			INT(resjunk);
			END_CASE

			NODE_CASE(RangeTblRef, FW_RANGETBLREF)
			INT(rtindex);
			END_CASE

			NODE_CASE(JoinExpr, FW_JOINEXPR)
			INT(jointype);
			INT(isNatural);
			NODE(larg);
			NODE(rarg);
			NODE(usingClause);
			NODE(quals);
			INT(rtindex);
			END_CASE

			NODE_CASE(FromExpr, FW_FROMEXPR)
			NODE(fromlist);
			NODE(quals);
			END_CASE

			NODE_CASE(OnConflictExpr, onconflict_locks(n) ?
					  FW_ONCONFLICT_LOCK : FW_ONCONFLICT)
			const Query *query = outer_query(c, 0);

			if (!query)
				break;
			INT(action);
			NODE(arbiterElems);
			NODE(arbiterWhere);
			put_str(c, OidIsValid(n->constraint) ?
					get_constraint_name(n->constraint) : NULL);
			put_target_list(c, n->onConflictSet, target_relation(query));
			NODE(onConflictWhere);
			INT(exclRelIndex);
			NODE(exclRelTlist);
#if PG_VERSION_NUM >= 190000
			if (onconflict_locks(n))
				INT(lockStrength);
#endif
			END_CASE

			NODE_CASE(MergeAction, FW_MERGEACTION)
			const Query *query = outer_query(c, 0);
			Oid			target;
			ListCell   *lc;

			if (!query)
				break;
			target = target_relation(query);
#if PG_VERSION_NUM >= 170000
			INT(matchKind);
#else
			INT(matched);
#endif
			INT(commandType);
			INT(override);
			NODE(qual);
			put_target_list(c, n->targetList,
							n->commandType == CMD_INSERT ||
							n->commandType == CMD_UPDATE ? target : InvalidOid);
			put_int(c, list_length(n->updateColnos));
			foreach(lc, n->updateColnos)
				put_column(c, get_attname(target, lfirst_int(lc), true));
			END_CASE

		default:
			return false;
	}
	return true;
}

/* Sorting, grouping, windows, locking and sampling. */
static bool
put_clause_node(Walker *c, const void *node)
{
	switch (nodeTag(node))
	{
			NODE_CASE(TableSampleClause, FW_TABLESAMPLE)
			FUNC(tsmhandler);
			NODE(args);
			NODE(repeatable);
			END_CASE

			NODE_CASE(TableFunc, tablefunc_extended(n) ?
					  FW_TABLEFUNC_EXT : FW_TABLEFUNC)
#if PG_VERSION_NUM >= 170000
			if (tablefunc_extended(n))
				INT(functype);
#endif
			NODE(ns_uris);
			NODE(ns_names);
			NODE(docexpr);
			NODE(rowexpr);
			NODE(colnames);
			TYPES(coltypes);
			NODE(coltypmods);
			COLLS(colcollations);
			NODE(colexprs);
			NODE(coldefexprs);
			{
				int			column = -1;

				while ((column = bms_next_member(n->notnulls, column)) >= 0)
					put_int(c, column);
				put_int(c, -1);
			}
			INT(ordinalitycol);
#if PG_VERSION_NUM >= 170000
			if (tablefunc_extended(n))
			{
				NODE(colvalexprs);
				NODE(passingvalexprs);
				NODE(plan);
			}
#endif
			END_CASE

			NODE_CASE(SortGroupClause, FW_SORTGROUP)
			INT(tleSortGroupRef);
			OPER(eqop);
			OPER(sortop);
			INT(nulls_first);	/* sortop gives the direction */
			END_CASE

			NODE_CASE(GroupingSet, FW_GROUPINGSET)
			INT(kind);
			NODE(content);
			END_CASE

			NODE_CASE(WindowClause, windowclause_run(n) ?
					  FW_WINDOWCLAUSE_RUN : FW_WINDOWCLAUSE)
			NODE(partitionClause);
			NODE(orderClause);
			INT(frameOptions);
			NODE(startOffset);
			NODE(endOffset);
#if PG_VERSION_NUM < 170000
			if (windowclause_run(n))
				NODE(runCondition);
#endif
			FUNC(startInRangeFunc);
			FUNC(endInRangeFunc);
			COLL(inRangeColl);
			INT(inRangeAsc);
			INT(inRangeNullsFirst);
			INT(winref);
			END_CASE

			NODE_CASE(RowMarkClause, FW_ROWMARK)
			INT(rti);
			INT(strength);
			INT(waitPolicy);
			INT(pushedDown);
			END_CASE

			NODE_CASE(WithCheckOption, FW_WITHCHECK)
			INT(kind);
			NODE(qual);
			INT(cascaded);
			END_CASE

		default:
			return false;
	}
	return true;
}

/* WITH, set operations and functions in FROM. */
static bool
put_with_node(Walker *c, const void *node)
{
	switch (nodeTag(node))
	{
			NODE_CASE(CommonTableExpr, FW_CTE)
			INT(ctematerialized);
			NODE(ctequery);
			NODE(search_clause);
			NODE(cycle_clause);
			INT(cterecursive);
			TYPES(ctecoltypes);
			NODE(ctecoltypmods);
			COLLS(ctecolcollations);
			END_CASE

			NODE_CASE(CTESearchClause, FW_CTESEARCH)
			NODE(search_col_list);
			INT(search_breadth_first);
			END_CASE

			NODE_CASE(CTECycleClause, FW_CTECYCLE)
			NODE(cycle_col_list);
			NODE(cycle_mark_value);
			NODE(cycle_mark_default);
			TYPE(cycle_mark_type);
			INT(cycle_mark_typmod);
			COLL(cycle_mark_collation);
			OPER(cycle_mark_neop);
			END_CASE

			NODE_CASE(SetOperationStmt, FW_SETOPERATION)
			INT(op);
			INT(all);
			NODE(larg);
			NODE(rarg);
			TYPES(colTypes);
			NODE(colTypmods);
			COLLS(colCollations);
			NODE(groupClauses);
			END_CASE

			NODE_CASE(RangeTblFunction, FW_RANGETBLFUNCTION)
			NODE(funcexpr);
			INT(funccolcount);
			NODE(funccolnames);
			TYPES(funccoltypes);
			NODE(funccoltypmods);
			COLLS(funccolcollations);
			END_CASE

		default:
			return false;
	}
	return true;
}

/* XML and the SQL/JSON constructors. */
static bool
put_json_node(Walker *c, const void *node)
{
	switch (nodeTag(node))
	{
			NODE_CASE(XmlExpr, xml_indented(n) ? FW_XML_INDENT : FW_XML)
			INT(op);
			STR(name);
			NODE(named_args);
			NODE(arg_names);
			NODE(args);
			INT(xmloption);
			TYPE(type);
			INT(typmod);
			END_CASE
#if PG_VERSION_NUM >= 160000
			NODE_CASE(JsonFormat, FW_JSONFORMAT)
			INT(format_type);
			INT(encoding);
			END_CASE

			NODE_CASE(JsonReturning, FW_JSONRETURNING)
			NODE(format);
			TYPE(typid);
			INT(typmod);
			END_CASE

			NODE_CASE(JsonValueExpr, FW_JSONVALUE)
			NODE(raw_expr);
			NODE(formatted_expr);
			NODE(format);
			END_CASE

			NODE_CASE(JsonConstructorExpr, jsonconstructor_formatted(n) ?
					  FW_JSONCONSTRUCTOR_FORMAT : FW_JSONCONSTRUCTOR)
			INT(type);
			NODE(args);
			NODE(func);
			NODE(coercion);
			NODE(returning);
			INT(absent_on_null);
			INT(unique);
#if PG_VERSION_NUM >= 190000
			if (jsonconstructor_formatted(n))
				NODE(format);
#endif
			END_CASE

			NODE_CASE(JsonIsPredicate, FW_JSONISPREDICATE)
			NODE(expr);
			NODE(format);
			INT(item_type);
			INT(unique_keys);
#if PG_VERSION_NUM >= 190000
			TYPE(exprBaseType);
#endif
			END_CASE
#endif

		default:
			return false;
	}
	return true;
}

/* SQL/JSON query functions and JSON_TABLE. */
static bool
put_json_query_node(Walker *c, const void *node)
{
	switch (nodeTag(node))
	{
#if PG_VERSION_NUM >= 170000
			NODE_CASE(JsonBehavior, FW_JSONBEHAVIOR)
			INT(btype);
			NODE(expr);
			INT(coerce);
			END_CASE

			NODE_CASE(JsonExpr, FW_JSONEXPR)
			INT(op);
			NODE(formatted_expr);
			NODE(format);
			NODE(path_spec);
			NODE(returning);
			NODE(passing_names);
			NODE(passing_values);
			NODE(on_empty);
			NODE(on_error);
			INT(use_io_coercion);
			INT(use_json_coercion);
			INT(wrapper);
			INT(omit_quotes);
			COLL(collation);
			END_CASE

			NODE_CASE(JsonTablePath, FW_JSONTABLEPATH)
			NODE(value);
			END_CASE

			NODE_CASE(JsonTablePathScan, FW_JSONTABLEPATHSCAN)
			NODE(path);
			INT(errorOnError);
			NODE(child);
			INT(colMin);
			INT(colMax);
			END_CASE

			NODE_CASE(JsonTableSiblingJoin, FW_JSONTABLESIBLINGJOIN)
			NODE(lplan);
			NODE(rplan);
			END_CASE
#endif

		default:
			return false;
	}
	return true;
}

typedef bool (*PutGroup) (Walker *c, const void *node);

/* Each handles the node types it knows, most frequent groups first. */
static const PutGroup put_groups[] = {
	put_call_node,
	put_operator_node,
	put_cast_node,
	put_test_node,
	put_value_node,
	put_jointree_node,
	put_clause_node,
	put_with_node,
	put_json_node,
	put_json_query_node
};

static void
put_any_node(Walker *c, const void *node)
{
	if (c->unsupported)
		return;
	/* most fields of a query are empty */
	if (node == NULL)
	{
		put_tag(c, FW_NULL);
		return;
	}
	check_stack_depth();

	switch (nodeTag(node))
	{
		case T_List:
			{
				ListCell   *lc;

				put_tag(c, FW_LIST);
				put_int(c, list_length(node));
				foreach(lc, (const List *) node)
					put_node(c, lfirst(lc));
				break;
			}

		case T_IntList:
			{
				ListCell   *lc;

				put_tag(c, FW_INTLIST);
				put_int(c, list_length(node));
				foreach(lc, (const List *) node)
					put_int(c, lfirst_int(lc));
				break;
			}

			NODE_CASE(String, FW_STRING)
			STR(sval);
			END_CASE

		case T_Query:
			put_query(c, node);
			break;

		case T_RangeTblEntry:
			put_range_table_entry(c, node);
			break;

		case T_Var:
			put_var(c, node);
			break;

		case T_Const:
			put_const(c, node);
			break;

		case T_BoolExpr:
			put_bool_expr(c, node);
			break;

		default:
			for (int i = 0; i < lengthof(put_groups); i++)
				if (put_groups[i] (c, node))
					return;
			c->unsupported = true;
			ereport(LOG,
					(errmsg("sql_firewall cannot fingerprint node type %d",
							(int) nodeTag(node)),
					 errdetail("PostgreSQL %s, fingerprint version %d. A statement with this node is never allowed by a rule.",
							   PG_VERSION, FW_ENCODING_VERSION)));
			break;
	}
}

static void
put_node(Walker *c, const void *node)
{
	if (node && RECORDING(c))
	{
		tree_op(c, TR_NODE);
		put_any_node(c, node);
		tree_op(c, TR_END);
	}
	else
		put_any_node(c, node);
}

#ifdef FWTREE_RECORD
/*
 * The statement as a tree, appended to *tree.  Nothing is appended if it can't
 * be told from others, or calls something sensitive, whose constants are matched
 * and must not be kept, or if the tree is larger than FW_TREE_MAX.
 */
void
fw_tree(const Query *query, StringInfo tree)
{
	Walker		c = {0};
	MemoryContext old;
	StringInfoData made;
	MemoryContext scratch = scratch_begin(&old);

	c.sensitive_names = sensitive_names();
	c.out = output_buffer();
	initStringInfo(&made);
	appendStringInfoChar(&made, FW_TREE_VERSION);
	c.tree = &made;
	put_node(&c, query);
	MemoryContextSwitchTo(old);
	if (!c.unsupported && !c.sensitive && made.len <= FW_TREE_MAX)
		appendBinaryStringInfo(tree, made.data, made.len);
	scratch_end(scratch, old);
}
#endif

/*
 * sql_firewall.sensitive_functions as a list, parsed again only when the
 * setting changes.
 */
static List *
sensitive_names(void)
{
	static char *buffer = NULL;
	static List *names = NIL;
	MemoryContext old;

	if (!sensitive_stale)
		return names;

	old = MemoryContextSwitchTo(TopMemoryContext);
	if (buffer)
	{
		list_free(names);
		names = NIL;
		pfree(buffer);
		buffer = NULL;
	}
	/* the check hook has already accepted the syntax */
	buffer = pstrdup(fw_sensitive_functions);
	(void) SplitIdentifierString(buffer, ',', &names);
	sensitive_stale = false;
	MemoryContextSwitchTo(old);

	return names;
}

/*
 * SHA-256 of an encoding, remembering recent ones: setting up the hash costs
 * more than walking a small query.  A hit needs the whole encoding to match.
 * A join of a few tables takes several kB, as every column of a join is written.
 */
static void
digest_of(const char *data, int len, uint8 *digest)
{
#define CACHE_SLOTS		64
#define CACHE_MAX_LEN	16384	/* so at most 1 MB in all */
	static struct
	{
		char	   *data;
		int			len;
		uint8		digest[FW_DIGEST_LEN];
	}			cache[CACHE_SLOTS];
	int			slot = hash_bytes((const unsigned char *) data, len) % CACHE_SLOTS;
	char	   *copy;

	if (cache[slot].data && cache[slot].len == len &&
		memcmp(cache[slot].data, data, len) == 0)
	{
		memcpy(digest, cache[slot].digest, FW_DIGEST_LEN);
		return;
	}

	fw_sha256(data, len, digest);

	if (len > CACHE_MAX_LEN)
		return;
	copy = MemoryContextAlloc(TopMemoryContext, len);
	memcpy(copy, data, len);
	if (cache[slot].data)
		pfree(cache[slot].data);
	cache[slot].data = copy;
	cache[slot].len = len;
	memcpy(cache[slot].digest, digest, FW_DIGEST_LEN);
}

/*
 * A context for the many small allocations of one fingerprint, all freed
 * together.  It is a child, so an error frees it too.  One per call, because
 * a utility statement fingerprints the query inside it.
 */
static MemoryContext
scratch_begin(MemoryContext *old)
{
	MemoryContext scratch = AllocSetContextCreate(CurrentMemoryContext,
												  "sql_firewall fingerprint",
												  ALLOCSET_DEFAULT_SIZES);

	*old = MemoryContextSwitchTo(scratch);
	return scratch;
}

static void
scratch_end(MemoryContext scratch, MemoryContext old)
{
	MemoryContextSwitchTo(old);
	MemoryContextDelete(scratch);
}

/*
 * Fingerprint a query.  Returns false if it holds something the walker does not
 * understand.  The caller decides what that means.
 */
/* The operands of an AND, however the ANDs nest. */
static List *
and_operands(Node *node, List *operands)
{
	if (node == NULL)
		return operands;
	if (IsA(node, BoolExpr) && ((BoolExpr *) node)->boolop == AND_EXPR)
	{
		ListCell   *lc;

		foreach(lc, ((BoolExpr *) node)->args)
			operands = and_operands(lfirst(lc), operands);
		return operands;
	}
	return lappend(operands, node);
}

static int
compare_digests(const void *a, const void *b)
{
	return memcmp(a, b, FW_DIGEST_LEN);
}

/* Fill in *split, if the statement is one that is taken apart. */
static void
split_query(Walker *c, const Query *query, FwSplit *split)
{
	Query		base = *query;
	List	   *operands;
	ListCell   *lc;

	if ((query->commandType != CMD_SELECT &&
		 query->commandType != CMD_UPDATE &&
		 query->commandType != CMD_DELETE) ||
		query->setOperations != NULL || query->jointree == NULL)
		return;
	operands = and_operands(query->jointree->quals, NIL);
	if (list_length(operands) > FW_MAX_FILTERS)
		return;

	/* what a filter refers to is found in the statement */
	c->queries = list_make1((void *) query);
	foreach(lc, operands)
	{
		StringInfo	filter = encode_apart(c, lfirst(lc));

		digest_of(filter->data, filter->len,
				  split->filters[split->nfilters++]);
	}
	c->queries = NIL;
	qsort(split->filters, split->nfilters, FW_DIGEST_LEN, compare_digests);

	/* tagged, so that no base is the digest of a whole statement */
	base.jointree = makeFromExpr(query->jointree->fromlist, NULL);
	resetStringInfo(c->out);
	put_tag(c, FW_BASE);
	put_node(c, &base);
	digest_of(c->out->data, c->out->len, split->base);
	split->split = !c->unsupported;
}

/*
 * A statement's flags, functions and parts depend only on what its digest
 * covers, so they are worked out once for each.  A change to a function, for
 * example to its volatility, forgets them all, like the names.
 */
typedef struct Derived
{
	uint8		digest[FW_DIGEST_LEN];	/* must be first */
	uint64		changes;		/* names_changes when worked out */
	uint32		risks;
	int			nfunctions;
	Oid		   *functions;
	FwSplit		split;
} Derived;

#define FW_MAX_DERIVED	500

static HTAB *derived_cache = NULL;
static MemoryContext derived_context = NULL;

static Derived *
derived_find(const uint8 *digest)
{
	Derived    *derived;

	if (!derived_cache)
		return NULL;
	derived = hash_search(derived_cache, digest, HASH_FIND, NULL);
	return derived && derived->changes == names_changes ? derived : NULL;
}

/* changes is names_changes from before they were worked out */
static void
derived_add(const uint8 *digest, uint64 changes, uint32 risks,
			const List *functions, const FwSplit *split)
{
	HASHCTL		info = {.keysize = FW_DIGEST_LEN, .entrysize = sizeof(Derived)};
	Derived    *derived;
	bool		found;
	ListCell   *lc;

	if (changes != names_changes)
		return;
	if (derived_cache && hash_get_num_entries(derived_cache) >= FW_MAX_DERIVED)
	{
		MemoryContextReset(derived_context);
		derived_cache = NULL;
	}
	if (!derived_cache)
	{
		if (!derived_context)
			derived_context = AllocSetContextCreate(TopMemoryContext,
													"sql_firewall statements",
													ALLOCSET_SMALL_SIZES);
		info.hcxt = derived_context;
		derived_cache = hash_create("sql_firewall statements", 64, &info,
									HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	}
	derived = hash_search(derived_cache, digest, HASH_ENTER, &found);
	if (found && derived->functions)
		pfree(derived->functions);
	derived->changes = changes;
	derived->risks = risks;
	derived->split = *split;
	derived->nfunctions = 0;
	derived->functions = list_length(functions) == 0 ? NULL :
		MemoryContextAlloc(derived_context,
						   list_length(functions) * sizeof(Oid));
	foreach(lc, functions)
		derived->functions[derived->nfunctions++] = lfirst_oid(lc);
}

/*
 * Where a statement is encoded.  Kept, as statements are planned one after
 * another and encoding one never plans another.
 */
static StringInfo
output_buffer(void)
{
	static StringInfoData buffer = {0};

	/* an unusually long statement's is not kept */
	if (buffer.data && buffer.maxlen > 64 * 1024)
	{
		pfree(buffer.data);
		buffer.data = NULL;
	}
	if (!buffer.data)
	{
		MemoryContext old = MemoryContextSwitchTo(TopMemoryContext);

		initStringInfo(&buffer);
		MemoryContextSwitchTo(old);
	}
	resetStringInfo(&buffer);
	return &buffer;
}

/* functions may be NULL */
bool
fw_fingerprint_query(const Query *query, uint8 *digest, uint32 *risks,
					 List **functions, FwSplit *split)
{
	Walker		c = {0};
	MemoryContext old;
	MemoryContext scratch = scratch_begin(&old);
	Derived    *derived;
	uint64		changes;

	c.sensitive_names = sensitive_names();
	c.out = output_buffer();
	put_node(&c, query);

	/* Pinning only a sensitive call's own arguments could be bypassed. */
	if (c.sensitive && !c.unsupported)
	{
		c.pin_all = true;
		resetStringInfo(c.out);
		put_node(&c, query);
	}

	if (!c.unsupported)
		digest_of(c.out->data, c.out->len, digest);
	*risks = 0;
	if (functions)
		*functions = NIL;
	memset(split, 0, sizeof(*split));
	derived = c.unsupported ? NULL : derived_find(digest);
	changes = names_changes;
	/* a sensitive call is matched with its constants, and only as a whole */
	if (!c.unsupported && !c.sensitive && !derived)
		split_query(&c, query, split);
	scratch_end(scratch, old);

	/* after the scratch memory is gone: the list outlives this call */
	if (derived)
	{
		*risks = derived->risks;
		*split = derived->split;
		for (int i = 0; functions && i < derived->nfunctions; i++)
			*functions = lappend_oid(*functions, derived->functions[i]);
	}
	else if (!c.unsupported)
	{
		List	   *called;

		*risks = fw_find_traits(query, &called) |
			fw_rules_assess(query);
		derived_add(digest, changes, *risks, called, split);
		if (functions)
			*functions = called;
	}
	return !c.unsupported;
}

void
fw_sha256(const char *data, int len, uint8 *digest)
{
	pg_cryptohash_ctx *hash = pg_cryptohash_create(PG_SHA256);

	if (hash == NULL ||
		pg_cryptohash_init(hash) < 0 ||
		pg_cryptohash_update(hash, (const uint8 *) data, len) < 0 ||
		pg_cryptohash_final(hash, digest, FW_DIGEST_LEN) < 0)
		elog(ERROR, "sql_firewall could not compute SHA-256 of %d bytes: %s",
			 len, pg_cryptohash_error(hash));
	pg_cryptohash_free(hash);
}

/* ---------------- utility statements ---------------- */

static void
put_options(Walker *c, const List *options)
{
	ListCell   *lc;

	put_int(c, list_length(options));
	foreach(lc, options)
	{
		DefElem    *option = lfirst_node(DefElem, lc);

		put_str(c, option->defnamespace);
		put_str(c, option->defname);
		put_str(c, option->arg ? defGetString(option) : NULL);
	}
}

/*
 * A statement holding a query: hash its options and the query's fingerprint.
 * Returns false if inner isn't an optimizable query, for example EXECUTE.
 */
static bool
put_inner_query(Walker *c, const Node *inner, bool *unsupported)
{
	uint8		digest[FW_DIGEST_LEN];
	FwSplit		split;			/* a utility statement is not split */

	if (!inner || !IsA(inner, Query) ||
		((const Query *) inner)->commandType == CMD_UTILITY)
		return false;
	if (!fw_fingerprint_query((const Query *) inner, digest, &c->risks,
							  NULL, &split))
		*unsupported = true;
	else
		appendBinaryStringInfo(c->out, (const char *) digest, FW_DIGEST_LEN);
	return true;
}

/* Drivers make up savepoint names, so leave them out. */
static bool
put_savepoint(Walker *c, const TransactionStmt *stmt)
{
	TransactionStmtKind kind = stmt->kind;

	if (kind != TRANS_STMT_SAVEPOINT && kind != TRANS_STMT_RELEASE &&
		kind != TRANS_STMT_ROLLBACK_TO)
		return false;
	put_str(c, "savepoint");
	put_int(c, kind == TRANS_STMT_SAVEPOINT ? 1 :
			kind == TRANS_STMT_RELEASE ? 2 : 3);
	return true;
}

/* SET application_name matches whatever the value. */
static bool
put_application_name(Walker *c, const VariableSetStmt *stmt)
{
	if (stmt->kind != VAR_SET_VALUE ||
		pg_strcasecmp(stmt->name, "application_name") != 0)
		return false;
	put_str(c, "set application_name");
	put_int(c, stmt->is_local);
	return true;
}

/* FETCH and MOVE, whatever the cursor is called. */
static void
put_fetch(Walker *c, const FetchStmt *stmt)
{
	put_str(c, "fetch");
	put_int(c, stmt->ismove);
	put_int(c, stmt->direction);
	put_str(c, psprintf("%ld", stmt->howMany));
}

/* CLOSE of one cursor, whatever it is called, or CLOSE ALL. */
static void
put_close(Walker *c, const ClosePortalStmt *stmt)
{
	put_str(c, "close");
	put_int(c, stmt->portalname == NULL);
}

/* Where CREATE TABLE AS and SELECT INTO put their result. */
static void
put_into(Walker *c, const CreateTableAsStmt *stmt)
{
	const IntoClause *into = stmt->into;
	ListCell   *lc;

	put_int(c, stmt->objtype == OBJECT_MATVIEW);
	put_int(c, stmt->is_select_into);
	put_int(c, stmt->if_not_exists);
	put_str(c, into->rel->schemaname);
	put_str(c, into->rel->relname);
	put_int(c, into->rel->relpersistence);
	put_int(c, list_length(into->colNames));
	foreach(lc, into->colNames)
		put_str(c, strVal(lfirst(lc)));
	put_str(c, into->accessMethod);
	put_options(c, into->options);
	put_int(c, into->onCommit);
	put_str(c, into->tableSpaceName);
	put_int(c, into->skipData);
}

/*
 * Fingerprint a utility statement.  Most are matched by their tokens, so that
 * only whitespace, comments and the case of unquoted words don't matter.
 * Needs no catalog access unless the statement holds a query.
 */
bool
fw_fingerprint_utility(const Node *stmt, const char *statement, uint8 *digest,
					   uint32 *risks)
{
	Walker		c = {0};
	bool		unsupported = false;
	bool		done = false;
	MemoryContext old;
	MemoryContext scratch = scratch_begin(&old);

	c.out = makeStringInfo();
	put_str(&c, namespace_search_path);		/* decides what names mean */
	put_int(&c, nodeTag(stmt) == T_ExplainStmt ? 1 :
			nodeTag(stmt) == T_DeclareCursorStmt ? 2 :
			nodeTag(stmt) == T_CreateTableAsStmt ? 3 : 0);

	switch (nodeTag(stmt))
	{
		case T_TransactionStmt:
			done = put_savepoint(&c, (const TransactionStmt *) stmt);
			break;
		case T_FetchStmt:
			put_fetch(&c, (const FetchStmt *) stmt);
			done = true;
			break;
		case T_ClosePortalStmt:
			put_close(&c, (const ClosePortalStmt *) stmt);
			done = true;
			break;
		case T_VariableSetStmt:
			done = put_application_name(&c, (const VariableSetStmt *) stmt);
			break;
		case T_ExplainStmt:
			put_options(&c, ((const ExplainStmt *) stmt)->options);
			done = put_inner_query(&c, ((const ExplainStmt *) stmt)->query,
								   &unsupported);
			break;
		case T_DeclareCursorStmt:
			put_int(&c, ((const DeclareCursorStmt *) stmt)->options);
			done = put_inner_query(&c, ((const DeclareCursorStmt *) stmt)->query,
								   &unsupported);
			break;
		case T_CreateTableAsStmt:
			put_into(&c, (const CreateTableAsStmt *) stmt);
			done = put_inner_query(&c, ((const CreateTableAsStmt *) stmt)->query,
								   &unsupported);
			break;
		default:
			break;
	}

	if (!unsupported)
	{
		if (!done)
			fw_put_tokens(c.out, statement);
		digest_of(c.out->data, c.out->len, digest);
	}
	*risks = c.risks;			/* of the query inside, if there is one */
	scratch_end(scratch, old);
	return !unsupported;
}
