# Runs inside the test image as postgres; see bench.sh.
set -eu
PATH="$(pg_config --bindir):$PATH"
export PGDATA=/tmp/bench PGHOST=/tmp PGDATABASE=postgres
initdb -A trust >/dev/null
cat >>"$PGDATA/postgresql.conf" <<CONF
shared_preload_libraries = 'sql_firewall'
listen_addresses = ''
unix_socket_directories = '/tmp'
max_connections = 500
shared_buffers = '2GB'
include = 'mode.conf'
CONF
mode() {
	echo "sql_firewall.firewall = '$1'" >"$PGDATA/mode.conf"
	pg_ctl reload -s
	sleep 1
}
echo "sql_firewall.firewall = 'disabled'" >"$PGDATA/mode.conf"
pg_ctl start -s -w -l /tmp/log
psql -X -q -c 'create extension sql_firewall'	# holds the rules
pgbench -i -q -s "$SCALE" >/dev/null 2>&1
if [ "$LEARN" = 1 ]; then
	mode learning
	for proto in simple prepared; do pgbench -n -S -M $proto -t 200 >/dev/null; done
	sleep 3			# learned rules take a moment to load
fi

cores=$(nproc)
echo "cores $cores, PostgreSQL $(psql -Atc 'show server_version'), scale $SCALE"
echo "$PAIRS pairs of ${SECONDS_PER_RUN}s runs per line"
for proto in simple prepared; do
	for clients in $CLIENTS; do
		threads=$clients
		[ "$threads" -le "$cores" ] || threads=$cores
		i=0
		: >/tmp/pairs
		while [ $i -lt "$PAIRS" ]; do
			i=$((i + 1))
			# alternate the order, so that drift cancels out
			if [ $((i % 2)) = 0 ]; then order="disabled $MODE"
			else order="$MODE disabled"; fi
			for m in $order; do
				mode $m
				tps=$(pgbench -n -S -M $proto -c "$clients" -j "$threads" \
					-T "$SECONDS_PER_RUN" 2>/dev/null | sed -n 's/^tps = \([0-9.]*\).*/\1/p')
				if [ $m = disabled ]; then tps_off=$tps; else tps_on=$tps; fi
			done
			echo "$tps_on $tps_off" >>/tmp/pairs
		done
		awk '{ print $1 / $2, $1, $2 }' /tmp/pairs | sort -n | awk -v p=$proto -v c="$clients" -v m="$MODE" '
			{ r[NR] = $1; e += $2; d += $3 }
			END { printf "%-8s clients %3d: %s/disabled median %.3f (middle half %.3f to %.3f); mean tps %.0f vs %.0f\n",
				p, c, m, (r[int((NR + 1) / 2)] + r[int(NR / 2) + 1]) / 2,
				r[int(NR / 4) + 1], r[int(3 * NR / 4) + 1], e / NR, d / NR }'
	done
done
# when enforcing, every statement must have had a rule
echo "reported: $(grep -c 'Prohibited\|not loaded' /tmp/log || true)"
pg_ctl stop -s -m fast
