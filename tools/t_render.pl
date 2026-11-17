use strict; use warnings;
my %CFG=(major=>3,minor=>2,patch=>3,version=>"3.2.3",full_version=>"OpenSSL 3.2.3",release_date=>"4 Jun 2024",shlib_version=>"3",prerelease=>"",build_metadata=>"");
sub render { my ($code)=@_;
  return "AUTOWARN" if $code =~ /autowarntext/;
  $code =~ s/\s+$//; $code =~ s/^\s+//;
  return "USEBLOCK" if $code =~ /^use\b/;
  my $out="";
  while ($code =~ /(generate_stack_macros|generate_const_stack_macros|generate_lhash_macros)\s*\(\s*"([^"]+)"\s*\)/g) { $out .= "GEN<$1:$2>"; }
  return "GEN:$out" if $out ne "";
  my $c=$code;
  $c =~ s/\$config\{(\w+)\}/defined $CFG{$1} ? $CFG{$1} : ""/ge;
  return "CFG:$c" if $c !~ /\$/;
  return "OTHER:[$code]";
}
my $s = qq{a {- \$config{major} -} b\n{- join("\\n * ", \@autowarntext) -}\n{-\n generate_stack_macros("X");\n-}\n};
$s =~ s/\{-(.*?)-\}/render($1)/gse;
print "RESULT:\n$s";
