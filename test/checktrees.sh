# Sourced by a test with psql set up to reach the rules database as a superuser.
# check_trees prints "N trees, M that do not hash to their digest".
check_trees() {	# directory of the tests
	cc -O2 -Wall -Werror -o /tmp/treestrip "$1/treestrip.c" || return 1
	psql -X -q -At -F ' ' -v ON_ERROR_STOP=1 -c "SELECT encode(digest, 'hex'), encode(tree, 'hex')
		FROM sql_firewall.statements WHERE length(tree) > 0" >/tmp/trees &&
	/tmp/treestrip </tmp/trees >/tmp/stripped &&
	printf '%s\n' 'CREATE TEMP TABLE stripped (digest text, plain text);' \
		"\\copy stripped FROM '/tmp/stripped' WITH (DELIMITER ' ')" \
		"SELECT count(*) || ' trees, ' || count(*) FILTER (WHERE plain = 'DAMAGED' OR
			CASE WHEN plain <> 'DAMAGED' THEN encode(sha256(decode(plain, 'hex')), 'hex') END
			IS DISTINCT FROM digest) || ' that do not hash to their digest' FROM stripped;" |
		PGOPTIONS='-c sql_firewall.firewall=disabled' psql -X -q -At -v ON_ERROR_STOP=1
}
