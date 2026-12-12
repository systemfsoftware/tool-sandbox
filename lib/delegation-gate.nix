# The two-key stand-down decision as a program, for wrappers that tool-sandbox does not build.
# Exit 0: stand down (SANDBOX_DELEGATED=1 and the outer sandbox forbids nesting).
# Exit 1: no signal; sandbox as usual.
# Exit 126: refuse; the signal is set where nesting works, or the tool never delegates.
pkgs:
{ name, allowDelegation ? true }:

assert builtins.match "[A-Za-z0-9_.-]+" name != null;

let
  q = pkgs.lib.escapeShellArg;
  probe =
    if pkgs.stdenv.hostPlatform.isLinux then
      "${pkgs.util-linux}/bin/unshare --user --mount ${pkgs.coreutils}/bin/true 2>/dev/null"
    else if pkgs.stdenv.hostPlatform.isDarwin then
      "/usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true 2>/dev/null"
    else throw "${name}: tool-sandbox has no sandbox for ${pkgs.stdenv.hostPlatform.system}";
in
pkgs.writeShellScriptBin "${name}-delegation-gate" (''
  [ "''${SANDBOX_DELEGATED-}" = 1 ] || exit 1
'' + (if !allowDelegation then ''
  echo ${q name}": refusing to stand down sandbox: SANDBOX_DELEGATED=1 is set, but this tool never delegates its sandbox" >&2
  exit 126
'' else ''
  if ${probe}; then
    echo ${q name}": refusing to stand down sandbox: SANDBOX_DELEGATED=1 is set, but no outer sandbox forbids nesting here. Unset SANDBOX_DELEGATED on unsandboxed hosts." >&2
    exit 126
  fi
  exit 0
''))
