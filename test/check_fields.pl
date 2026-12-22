#!/usr/bin/env perl
# Fail if a walked node type has a field that fingerprint_fields.txt lacks.
# Usage: check_fields.pl FIELDS_FILE INCLUDEDIR_SERVER
use strict;
use warnings;

my ($fields_file, $include_dir) = @ARGV;
my %listed;

open my $list, '<', $fields_file or die "cannot open $fields_file: $!\n";
while (<$list>)
{
	$listed{$1}{$2} = 1 if /^(\w+)\.(\w+) /;
}
die "no fields listed in $fields_file\n" unless %listed;

my (%seen, @missing);
for my $header ('primnodes.h', 'parsenodes.h')
{
	my $path = "$include_dir/nodes/$header";
	open my $fh, '<', $path or die "cannot open $path: $!\n";
	my $source = do { local $/; <$fh> };
	$source =~ s{/\*.*?\*/}{}gs;
	while ($source =~ /typedef struct (\w+)\s*\{(.*?)\n\}\s*\1;/gs)
	{
		my ($struct, $body) = ($1, $2);
		next unless $listed{$struct};
		$seen{$struct} = 1;
		$body =~ s/^\s*#.*$//mg;
		$body =~ s/pg_node_attr\([^()]*(?:\([^()]*\))?[^()]*\)//g;
		for my $statement (split /;/, $body)
		{
			$statement =~ s/\[.*?\]//g;
			next unless $statement =~ /(\w+)\W*$/;
			push @missing, "$struct.$1" unless $listed{$struct}{$1};
		}
	}
}
die "no listed node type found under $include_dir\n" unless %seen;
die "not in $fields_file: @missing\n" if @missing;
