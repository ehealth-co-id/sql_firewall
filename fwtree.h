/*-------------------------------------------------------------------------
 *
 * fwtree.h
 *		The stored form of a statement's tree, statements.tree.
 *
 * A tree is what is hashed: sha256(tree) is the statement's digest.
 *
 *	tree  := node
 *	node  := 0x80|tag item* END		the encoder's own node tag; FW_NULL stands
 *									alone, without items or END
 *	item  := node
 *		   | 0x40|n					the number n, 0 to 63
 *		   | INT zigzag-varint		any other number
 *		   | NONE					no string
 *		   | STR varint bytes		a string that names nothing
 *		   | COLUMN varint bytes	a column's name
 *		   | LIST item* END			a list of what is no node
 *		   | PART item* END			one of several, sorted as their order
 *									means nothing
 *		   | NAME+kind item* END	an object by its qualified name
 *
 * No number here or in FwTag or FwName may change without a new
 * FW_ENCODING_VERSION, which every row has: it changes the digests.
 *
 * An empty value says that the statement has no tree and is to get none.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 *
 *-------------------------------------------------------------------------
 */
#ifndef FWTREE_H
#define FWTREE_H

/* a larger tree is not kept */
#define FW_TREE_MAX			32768

#define TR_INT				1
#define TR_NONE				2
#define TR_STR				3
#define TR_COLUMN			4
#define TR_LIST				5
#define TR_PART				6
#define TR_END				7
#define TR_NAME				16	/* + FwName */
#define TR_NAMES			8
#define TR_SMALL			0x40
#define TR_TAG				0x80


#endif							/* FWTREE_H */
