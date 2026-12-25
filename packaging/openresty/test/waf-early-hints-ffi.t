#!/usr/bin/perl
use warnings;
use strict;
use Test::More;
BEGIN { use FindBin; chdir($FindBin::Bin); }
use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

my $t = Test::Nginx->new()->has(qw/http http_v2/);
$t->write_file_expand('nginx.conf', <<'EOF');
%%TEST_GLOBALS%%
daemon off;
events {}
http {
    %%TEST_GLOBALS_HTTP%%
    lua_package_path '%%TESTDIR%%/?.lua;;';
    server {
        listen 127.0.0.1:8080;
        http2 on;
        modsecurity_rules '
            SecRuleEngine On
            SecRule REQUEST_HEADERS:X-Block "@streq yes" "id:330001,phase:2,deny,status:403,log"
        ';
        location /ffi-drop {
            modsecurity on;
            content_by_lua_block { require("hint").send(); ngx.say("served") }
        }
        location /ffi-pass {
            modsecurity on;
            modsecurity_early_hints pass;
            content_by_lua_block { require("hint").send(); ngx.say("served") }
        }
        location /node {
            modsecurity off;
            access_by_lua_block {
                require("hint").send()
                return ngx.exec("@waf")
            }
        }
        location @waf {
            modsecurity on;
            content_by_lua_block { ngx.say("served") }
        }
    }
}
EOF
$t->write_file('hint.lua', <<'EOF');
local ffi = require("ffi")
local base = require("resty.core.base")
ffi.cdef[[
typedef struct { size_t len; const unsigned char *data; } ew_hint_t;
int ngx_http_ffi_send_early_hints(ngx_http_request_t *, ew_hint_t *, size_t);
]]
return { send = function()
    local text = "</native.css>; rel=preload; as=style"
    local value = ffi.new("ew_hint_t[1]")
    value[0].data, value[0].len = text, #text
    assert(ffi.C.ngx_http_ffi_send_early_hints(base.get_request(), value, 1) == 0)
end }
EOF
$t->try_run('no early hints FFI')->plan(8);

sub headers {
    my ($path, $block) = @_;
    my $s = Test::Nginx::HTTP2->new();
    my $sid = $s->new_stream({
        path => $path,
        headers => $block ? [
            {name => ':method', value => 'GET'},
            {name => ':scheme', value => 'http'},
            {name => ':path', value => $path},
            {name => ':authority', value => 'localhost'},
            {name => 'x-block', value => 'yes', mode => 2},
        ] : undef,
    });
    my $frames = $s->read(all => [{sid => $sid, fin => 1}]);
    return map { $_->{headers} } grep { $_->{type} eq 'HEADERS' } @$frames;
}
my @h = headers('/ffi-drop');
is(scalar(grep { $_->{':status'} eq '103' } @h), 0, 'transaction default drops FFI hints');
is($h[-1]->{':status'}, '200', 'default still serves final response');
@h = headers('/ffi-pass');
is($h[0]->{':status'}, '103', 'upstream pass accepts FFI hints');
is($h[0]->{'link'}, '</native.css>; rel=preload; as=style', 'FFI link preserved');
is($h[-1]->{':status'}, '200', 'pass serves final response');
@h = headers('/node', 1);
is($h[0]->{':status'}, '103', 'Node original location emits before WAF transaction');
is($h[-1]->{':status'}, '403', 'subsequent named-location phase 2 still blocks');
like($t->read_file('error.log'), qr/\[id "330001"\]/, 'blocked rule logged');
