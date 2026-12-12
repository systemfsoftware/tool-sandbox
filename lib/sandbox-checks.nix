{ pkgs, wrapSandboxed, seccompDenyNs }:
args:

let
  inherit (pkgs) lib;
  name = args.name or "tool";
  cwdAccess = args.cwdAccess or "ro";
  delegates = args.allowDelegation or true;
  passEnv = args.passEnv or [ ];
  cwdRequired = args.cwdRequired or false;

  probe = pkgs.writeShellScript "sandbox-probe" ''
    escaped=0
    if [ -n "''${TOOL_SANDBOX_CANARY-}" ]; then echo "kept the caller's environment" >&2; escaped=1; fi
    case "$1" in
      fs)
        if [ -e "$2" ]; then echo "read $2 outside the working directory" >&2; escaped=1; fi
        case "$3" in
          ro)
            [ -e "$4" ] || { echo "cannot read the working directory" >&2; escaped=1; }
            if { : > "$4.written"; } 2>/dev/null; then echo "wrote the read-only working directory" >&2; escaped=1; fi
            ;;
          rw)
            [ -e "$4" ] || { echo "cannot read the working directory" >&2; escaped=1; }
            { : > "$4.written"; } 2>/dev/null || { echo "cannot write the writable working directory" >&2; escaped=1; }
            ;;
          none)
            if [ -e "$4" ]; then echo "saw the unmounted working directory" >&2; escaped=1; fi
            ;;
        esac
        ;;
      cwd-empty)
        if [ -n "$(ls -A)" ]; then echo "ran in a working directory that is not empty: $PWD" >&2; escaped=1; fi
        ;;
      pass)
        shift
        for v in "$@"; do
          if [ "''${!v-}" != kept ]; then echo "lost the declared variable $v" >&2; escaped=1; fi
        done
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
    touch outside && mkdir work && cd work && touch inside
    fail() { echo "${name}-sandbox-${suffix}: $*" >&2; exit 1; }
    ${script}
    touch $out
  '';
in
{
  "${name}-sandbox-confines" = check "confines" (''
    if TOOL_SANDBOX_CANARY=1 ${probe} fs "$NIX_BUILD_TOP/outside" ${cwdAccess} "$PWD/inside" 2>/dev/null; then
      fail "the probe saw no escape without a sandbox, so it proves nothing"
    fi
    rm -f inside.written
    TOOL_SANDBOX_CANARY=1 ${w} fs "$NIX_BUILD_TOP/outside" ${cwdAccess} "$PWD/inside" || fail "the sandbox let the probe escape"
    rm -f inside.written
    HOME= ${w} fs "$NIX_BUILD_TOP/outside" ${cwdAccess} "$PWD/inside" || fail "with HOME empty, the wrapper lost the working directory"
  '' + lib.optionalString cwdRequired ''
    (cd / && ! ${w} none >/dev/null 2>&1) || fail "cwdRequired, yet the tool ran from /"
  '' + lib.optionalString (passEnv != [ ]) ''
    ${lib.concatMapStrings (v: "${v}=kept ") passEnv}${w} pass ${lib.concatStringsSep " " passEnv} >/dev/null || fail "the sandbox dropped a passEnv variable"
  '');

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
    if ${deny} ${w} none >stdout 2>/dev/null; then
      fail "without the signal, the wrapper ran the tool where it could not sandbox it"
    fi
    ! grep -q "probe ran" stdout || fail "the tool ran without its sandbox"
  '';

  "${name}-sandbox-stands-down-under-outer-sandbox" = check "stands-down-under-outer-sandbox" (
    if delegates then ''
      SANDBOX_DELEGATED=1 TOOL_SANDBOX_CANARY=1 ${deny} ${w} none >stdout 2>stderr || fail "stand-down failed: $(cat stderr)"
      [ "$(cat stdout)" = "probe ran" ] || fail "unexpected stdout: $(cat stdout)"
      [ ! -s stderr ] || fail "the wrapper wrote to stderr: $(cat stderr)"
      SANDBOX_DELEGATED=1 SANDBOX_WRAPPER_DEBUG=1 ${deny} ${w} none >/dev/null 2>stderr || fail "debug stand-down failed"
      [ "$(wc -l < stderr)" = 1 ] || fail "SANDBOX_WRAPPER_DEBUG=1 wrote $(wc -l < stderr) lines"
    '' + (if cwdRequired then ''
      (cd / && ! SANDBOX_DELEGATED=1 ${deny} ${w} none >/dev/null 2>&1) || fail "cwdRequired, yet a stand-down ran from /"
    '' else ''
      (cd / && SANDBOX_DELEGATED=1 ${deny} ${w} cwd-empty) >/dev/null || fail "an optional-cwd stand-down from / did not run in an empty directory"
      mkdir "$NIX_BUILD_TOP/home" && touch "$NIX_BUILD_TOP/home/file"
      (cd "$NIX_BUILD_TOP/home" && HOME="$NIX_BUILD_TOP/home" SANDBOX_DELEGATED=1 ${deny} ${w} cwd-empty) >/dev/null || fail "an optional-cwd stand-down from HOME did not run in an empty directory"
    '') + ''
    '' + lib.optionalString (passEnv != [ ]) ''
      SANDBOX_DELEGATED=1 ${lib.concatMapStrings (v: "${v}=kept ") passEnv}${deny} ${w} pass ${lib.concatStringsSep " " passEnv} >/dev/null || fail "a stand-down dropped a passEnv variable"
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
