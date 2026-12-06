package LynxNoNet;
# Loaded with -MLynxNoNet before a Perl tool (ExifTool) is compiled. Every later
# call to socket() or connect() dies, so the tool cannot open a network
# connection. Part of Lynx Gaze (Apache-2.0).
use strict;
use warnings;

BEGIN {
    no warnings 'once';
    *CORE::GLOBAL::socket  = sub { die "LynxNoNet: network access is disabled for this tool\n" };
    *CORE::GLOBAL::connect = sub { die "LynxNoNet: network access is disabled for this tool\n" };
}

1;
