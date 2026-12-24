/*-------------------------------------------------------------------------
 *
 * fwtree.h
 *		The stored form of a statement's tree, statements.tree.
 *
 * A tree is the encoding that is hashed, with its boundaries, kinds and notes:
 *
 *	tree  := version item*
 *	item  := 0x80|tag				the encoder's own node tag
 *		   | 0x40|n					the number n, 0 to 63
 *		   | INT zigzag-varint		any other number
 *		   | NONE					no string
 *		   | STR varint bytes		a string that names nothing
 *		   | COLUMN varint bytes	a column's name
 *		   | NODE item* END
 *		   | PART item* END			hashed with its length in front
 *		   | NAME+kind item* END	an object by its qualified name
 *		   | NOTE code				not hashed
 *
 * Stripped of the boundaries and notes it is what was hashed, so it can always
 * be checked against the digest of its row; see test/treestrip.c.  Stored
 * trees are kept for good: no number here or in FwTag or FwName may change,
 * and anything else that does needs a new FW_TREE_VERSION.
 *
 * An empty value says that the statement has no tree and is to get none.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 *
 *-------------------------------------------------------------------------
 */
#ifndef FWTREE_H
#define FWTREE_H

#define FW_TREE_VERSION		1
/* a larger tree is not kept */
#define FW_TREE_MAX			32768

#define TR_INT				1
#define TR_NONE				2
#define TR_STR				3
#define TR_COLUMN			4
#define TR_NODE				5
#define TR_PART				6
#define TR_END				7
#define TR_NOTE				8
#define TR_NAME				16	/* + FwName */
#define TR_NAMES			8
#define TR_SMALL			0x40
#define TR_TAG				0x80

/* after TR_NOTE: what only the catalogs said when the tree was made */
#define NOTE_VOLATILE		2	/* the function */
#define NOTE_STABLE			3
#define NOTE_VIEW			4	/* the subquery is a view's */

#endif							/* FWTREE_H */
