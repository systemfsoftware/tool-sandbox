pkgs:
{
  name,
  binary,
  cwdAccess ? "ro",
  cwdRequired ? false,
  network ? false,
  extraRoBinds ? [ ],
  extraRwBinds ? [ ],
  passEnv ? [ ],
  allowDelegation ? true,
}:

assert builtins.elem cwdAccess [ "ro" "rw" "none" ];
assert builtins.match "[A-Za-z0-9_.-]+" name != null;
assert builtins.all (v: builtins.match "[A-Za-z_][A-Za-z0-9_]*" v != null) passEnv;

let
  inherit (pkgs) lib;
  q = lib.escapeShellArg;

  guard = ''
    safe_cwd() {
      home_real=""
      [ -n "''${HOME-}" ] && home_real="$(cd "$HOME" 2>/dev/null && pwd -P)"
      case "$1" in
        "" | /) return 1 ;;
      esac
      for h in "''${HOME-}" "''${HOME%/}" "$home_real" "''${home_real%/}"; do
        [ -n "$h" ] && [ "$1" = "$h" ] && return 1
      done
      case "$1" in
        *[!A-Za-z0-9_/.-]*) return 1 ;;
      esac
      return 0
    }
    refuse_cwd() {
      echo ${q name}": refusing to run: working directory '$1' is not a plain path in [A-Za-z0-9_/.-], / or \$HOME" >&2
      exit 1
    }
    real="$(pwd -P)"
    cwd_ok=0
    safe_cwd "$real" && cwd_ok=1
  '' + lib.optionalString cwdRequired ''
    [ "$cwd_ok" = 1 ] || refuse_cwd "$real"
  '';

  keepEnv = lib.concatMapStrings (v: ''
    [ -n "''${${v}+x}" ] && envs+=(${q v}="''${${v}}")
  '') passEnv;

  standDown = { probe, env, mktemp }: ''
    if [ "''${SANDBOX_DELEGATED-}" = 1 ]; then
  '' + (if !allowDelegation then ''
      echo ${q name}": refusing to stand down sandbox: SANDBOX_DELEGATED=1 is set, but this tool never delegates its sandbox" >&2
      exit 126
  '' else ''
      if ${probe}; then
        echo ${q name}": refusing to stand down sandbox: SANDBOX_DELEGATED=1 is set, but no outer sandbox forbids nesting here. Unset SANDBOX_DELEGATED on unsandboxed hosts." >&2
        exit 126
      fi
      # The guard already refused an unsafe directory when cwdRequired; an optional tool
      # runs from an empty directory, as it does inside the sandbox, never from / or $HOME.
      if [ "$cwd_ok" != 1 ]; then empty="$(${mktemp} -d)" && cd "$empty" || exit 1; fi
      if [ "''${SANDBOX_WRAPPER_DEBUG-}" = 1 ]; then
        echo ${q name}": inner sandbox stood down (delegated, nesting forbidden, environment scrubbed)" >&2
      fi
      envs=()
      ${keepEnv}
      exec ${env} -i ''${envs[@]+"''${envs[@]}"} ${q binary} "$@"
  '') + ''
    fi
  '';

  linuxCwd = {
    ro = ''[ "$cwd_ok" = 1 ] && args+=(--ro-bind "$real" "$real" --chdir "$real")'';
    rw = ''[ "$cwd_ok" = 1 ] && args+=(--bind "$real" "$real" --chdir "$real")'';
    none = "";
  }.${cwdAccess};

  linux = pkgs.writeShellScriptBin name ''
    ${guard}
    ${standDown { probe = "${pkgs.util-linux}/bin/unshare --user --mount ${pkgs.coreutils}/bin/true 2>/dev/null"; env = "${pkgs.coreutils}/bin/env"; mktemp = "${pkgs.coreutils}/bin/mktemp"; }}
    args=(
      --ro-bind /nix/store /nix/store
      --dev /dev --tmpfs /tmp
      --unshare-all ${lib.optionalString network "--share-net"}
      --new-session --clearenv --die-with-parent
      ${lib.concatMapStringsSep " " (p: "--ro-bind-try ${q p} ${q p}") extraRoBinds}
      ${lib.concatMapStringsSep " " (p: "--bind-try ${q p} ${q p}") extraRwBinds}
    )
    ${linuxCwd}
    envs=()
    ${keepEnv}
    for e in ''${envs[@]+"''${envs[@]}"}; do args+=(--setenv "''${e%%=*}" "''${e#*=}"); done
    exec ${pkgs.bubblewrap}/bin/bwrap "''${args[@]}" -- ${q binary} "$@"
  '';

  seatbelt = pkgs.writeText "${name}.sb" (''
    (version 1)
    (deny default)
    (allow process-fork)
    (allow process-exec)
    (allow signal (target same-sandbox))
    (allow sysctl-read)
    (allow file-read-metadata)
    (allow mach-lookup
        (global-name "com.apple.system.notification_center")
        (global-name "com.apple.system.logger")
        (global-name "com.apple.distributed_notifications@Uv3")
        (global-name "com.apple.CoreServices.coreservicesd")
        (global-name "com.apple.FSEvents"))
    (allow file-read-data (literal "/"))
    (allow file-read*
        (subpath "/nix")
        (subpath "/usr/lib")
        (subpath "/usr/share")
        (subpath "/System")
        (subpath "/Library")
        (subpath "/private/etc")
        (subpath "/private/var/db/dyld")
        (subpath "/private/var/db/timezone"))
    (allow file-map-executable (subpath "/nix"))
    (allow file-read* (subpath "/dev/fd"))
    (allow file-read* file-write* file-ioctl
        (literal "/dev/tty")
        (regex #"^/dev/ttys[0-9]+$"))
    (allow file-read* file-write*
        (literal "/dev/null")
        (literal "/dev/zero")
        (literal "/dev/random")
        (literal "/dev/urandom"))
  '' + lib.optionalString network ''
    (allow network*)
  '' + lib.concatMapStrings (p: ''
    (allow file-read* (subpath ${builtins.toJSON p}))
  '') extraRoBinds + lib.concatMapStrings (p: ''
    (allow file-read* file-write* (subpath ${builtins.toJSON p}))
  '') extraRwBinds);

  darwinCwd = {
    ro = ''[ "$cwd_ok" = 1 ] && profile="$profile (allow file-read* (subpath \"$real\"))"'';
    rw = ''[ "$cwd_ok" = 1 ] && profile="$profile (allow file-read* file-write* (subpath \"$real\"))"'';
    none = "";
  }.${cwdAccess};

  darwin = pkgs.writeShellScriptBin name ''
    ${guard}
    ${standDown { probe = "/usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true 2>/dev/null"; env = "/usr/bin/env"; mktemp = "/usr/bin/mktemp"; }}
    profile=$(/bin/cat ${seatbelt})
    ${darwinCwd}
    envs=()
    ${keepEnv}
    exec /usr/bin/env -i ''${envs[@]+"''${envs[@]}"} /usr/bin/sandbox-exec -p "$profile" -- ${q binary} "$@" \
      2> >(/usr/bin/grep -vF 'sandbox-exec is deprecated' >&2)
  '';
in
if pkgs.stdenv.hostPlatform.isLinux then linux
else if pkgs.stdenv.hostPlatform.isDarwin then darwin
else throw "${name}: tool-sandbox has no sandbox for ${pkgs.stdenv.hostPlatform.system}"
