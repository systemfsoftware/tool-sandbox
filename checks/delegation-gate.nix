# The exported gate's three exits, read by a caller that builds its own sandbox.
{ pkgs, delegationGate, seccompDenyNs }:
let
  gate = "${delegationGate { name = "probe"; }}/bin/probe-delegation-gate";
  never = "${delegationGate { name = "probe"; allowDelegation = false; }}/bin/probe-delegation-gate";
  deny = "${seccompDenyNs}/bin/seccomp-deny-ns";
in
pkgs.runCommand "delegation-gate" { } ''
  fail() { echo "delegation-gate: $*" >&2; exit 1; }
  rc() { set +e; "$@" 2>/dev/null; echo $?; set -e; }
  [ "$(rc ${gate})" = 1 ] || fail "without the signal, expected exit 1"
  [ "$(rc ${deny} ${gate})" = 1 ] || fail "without the signal under the filter, expected exit 1"
  [ "$(SANDBOX_DELEGATED=1 rc ${gate})" = 126 ] || fail "the signal where nesting works, expected exit 126"
  [ "$(SANDBOX_DELEGATED=1 rc ${deny} ${gate})" = 0 ] || fail "the signal under the filter, expected exit 0"
  [ "$(SANDBOX_DELEGATED=1 rc ${deny} ${never})" = 126 ] || fail "allowDelegation = false, expected exit 126"
  touch $out
''
