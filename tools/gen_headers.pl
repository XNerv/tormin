#!/usr/bin/perl
# gen_headers.pl — renderiza headers publicos do OpenSSL 3.2.3 sem rodar o Configure completo.
use strict; use warnings;
my ($src) = @ARGV or die "uso: gen_headers.pl <dir-fonte-openssl-3.2.3>\n";
require OpenSSL::stackhash;

my %CFG = (
    major => 3, minor => 2, patch => 3,
    prerelease => '', version => '3.2.3',
    full_version => 'OpenSSL 3.2.3',
    release_date => '4 Jun 2024',
    shlib_version => '3', build_metadata => '',
    b64 => 1, b64l => 0, bits => 64,
);

my $inc = "$src/include/openssl";
opendir(my $dh, $inc) or die "$inc: $!";
my @files = grep { /\.h(\.in)?$/ } readdir($dh);
for my $f (sort @files) {
    my ($path, $out);
    if ($f =~ /^(.*)\.h\.in$/) {
        next if $1 eq 'configuration';
        $path = "$inc/$f"; $out = "$inc/$1.h";
    } elsif ($f =~ /^opensslv\.h$/) {
        $path = "$inc/$f"; $out = "$inc/$f";
    } else { next; }
    local $/; open my $fh, '<', $path or die "$path: $!"; my $content = <$fh>; close $fh;
    next unless $content =~ /\{-/;
    $content =~ s/\{-(.*?)-\}/render($1)/gse;
    open my $o, '>', $out or die "$out: $!"; print $o $content; close $o;
    print "rendered $f -> $out\n";
}

sub render {
    my ($code) = @_;
    return ' All files in this distribution are subject to the terms of the Apache License 2.0.' if $code =~ /autowarntext/;
    (my $c = $code) =~ s/^\s+|\s+$//g;
    return '' if $c =~ /^use\b/;
    my $out = '';
    while ($c =~ /(generate_\w+)\s*\(\s*"([^"]*)"\s*\)/g) {
        my ($fn, $arg) = ($1, $2);
        if (my $sub = OpenSSL::stackhash->can($fn)) { $out .= $sub->($arg); }
        else { return ''; }
    }
    return $out if $out ne '';
    if ($c =~ /generate_public_macros/) {
        my $ok = eval { require OpenSSL::paramnames; OpenSSL::paramnames->import('generate_public_macros'); 1 };
        return $ok ? OpenSSL::paramnames::generate_public_macros() : '';
    }
    # condicional tipo: {- $config{b64} ? "#define" : "#undef" -}
    if ($c =~ /^\$config\{(\w+)\}\s*\?\s*"([^"]*)"\s*:\s*"([^"]*)"$/) {
        return $CFG{$1} ? $2 : $3;
    }
    (my $d = $c) =~ s/\$config\{(\w+)\}/defined $CFG{$1} ? $CFG{$1} : ''/ge;
    return $d if $d !~ /\$/ && $d !~ /generate_/;
    return '';
}
