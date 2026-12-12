{ pkgs, wrapSandboxed, seccompDenyNs }:
args:

let
  inherit (pkgs) lib;
  name = args.name or "tool";
  cwdAccess = args.cwdAccess or "ro";
  delegates = args.allowDelegation or true;
  passVar = lib.head ((args.passEnv or [ ]) ++ [ null ]);

  probe = pkgs.writeShellScript "sandbox-probe" ''
    escaped=0
    if [ -n "''${TOOL_SANDBOX_CANARY-}" ]; then echo "kept the caller's environment" >&2; escaped=1; fi
    case "$1" in
      fs)
        if [ -e "$2" ]; then echo "read $2 outside the working directory" >&2; escaped=1; fi
        if [ "$3" = ro ] && { : > written; } 2>/dev/null; then echo "wrote the working directory" >&2; escaped=1; fi
        ;;
      pass)
        if [ "''${!2-}" != kept ]; then echo "lost the declared variable $2" >&2; escaped=1; fi
        ;;
    esac
    echo "probe ran"
    exit "$escaped"
  '';

  wrapped = wrapSandboxed (args // { name = "probe"; binary = "${probe}"; });
  w = "${wrapped}/bin/probe";
  deny = "${seccompDenyNs}/bin/seccomp-deny-ns";

  check = suffix: script: pkgs.runCommand "${name}-sandbox-${suffix}" { } ''
    set -u
    touch outside && mkdir work && cd work
    fail() { echo "${name}-sandbox-${suffix}: $*" >&2; exit 1; }
    ${script}
    touch $out
  '';
in
{
  "${name}-sandbox-confines" = check "confines" ''
    if TOOL_SANDBOX_CANARY=1 ${probe} fs "$NIX_BUILD_TOP/outside" ${cwdAccess} 2>/dev/null; then
      fail "the probe saw no escape without a sandbox, so it proves nothing"
    fi
    rm -f written
    TOOL_SANDBOX_CANARY=1 ${w} fs "$NIX_BUILD_TOP/outside" ${cwdAccess} || fail "the sandbox let the probe escape"
  '';

  "${name}-sandbox-refuses-signal-without-outer-sandbox" = check "refuses-signal-without-outer-sandbox" ''
    set +e
    SANDBOX_DELEGATED=1 ${w} none >stdout 2>stderr
    status=$?
    set -e
    [ "$status" = 126 ] || fail "expected exit 126, got $status"
    ! grep -q "probe ran" stdout || fail "the tool ran"
    grep -q SANDBOX_DELEGATED stderr || fail "stderr does not name SANDBOX_DELEGATED"
  '';

  "${name}-sandbox-fails-closed-when-nesting-is-denied" = check "fails-closed-when-nesting-is-denied" ''
    if ${deny} ${w} none >/dev/null 2>&1; then
      fail "without the signal, the wrapper ran the tool where it could not sandbox it"
    fi
  '';

  "${name}-sandbox-stands-down-under-outer-sandbox" = check "stands-down-under-outer-sandbox" (
    if delegates then ''
      SANDBOX_DELEGATED=1 TOOL_SANDBOX_CANARY=1 ${deny} ${w} none >stdout 2>stderr || fail "stand-down failed: $(cat stderr)"
      [ "$(cat stdout)" = "probe ran" ] || fail "unexpected stdout: $(cat stdout)"
      [ ! -s stderr ] || fail "the wrapper wrote to stderr: $(cat stderr)"
      SANDBOX_DELEGATED=1 SANDBOX_WRAPPER_DEBUG=1 ${deny} ${w} none >/dev/null 2>stderr || fail "debug stand-down failed"
      [ "$(wc -l < stderr)" = 1 ] || fail "SANDBOX_WRAPPER_DEBUG=1 wrote $(wc -l < stderr) lines"
      (cd / && ! SANDBOX_DELEGATED=1 ${deny} ${w} none >/dev/null 2>&1) || fail "a stand-down ran from /"
    '' + lib.optionalString (passVar != null) ''
      SANDBOX_DELEGATED=1 ${passVar}=kept ${deny} ${w} pass ${passVar} >/dev/null || fail "a stand-down dropped ${passVar}"
      ${passVar}=kept ${w} pass ${passVar} >/dev/null || fail "the sandbox dropped ${passVar}"
    '' else ''
      set +e
      SANDBOX_DELEGATED=1 ${deny} ${w} none >stdout 2>/dev/null
      status=$?
      set -e
      [ "$status" = 126 ] || fail "allowDelegation = false, expected exit 126, got $status"
      ! grep -q "probe ran" stdout || fail "the tool ran"
    ''
  );
}
