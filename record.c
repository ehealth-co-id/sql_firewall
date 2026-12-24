/*
 * record.c
 *		The encoder once more, this time able to make trees: fw_tree().  It is
 *		compiled twice so that the walk that every planned statement takes has
 *		no trace of recording in it.
 *
 * The copy's other functions are not used, but for record_forget_names(), so
 * they get names of their own.  So do its other static variables: what is set
 * in one copy must be set in both.
 */
#define FWTREE_RECORD
#define fw_forget_names			record_forget_names
#define fw_fingerprint_query	record_fingerprint_query
#define fw_fingerprint_utility	record_fingerprint_utility
#define fw_sha256				record_sha256
#include "fingerprint.c"
