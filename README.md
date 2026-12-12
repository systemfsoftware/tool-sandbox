# tool-sandbox

A Nix library that wraps a command-line tool in a kernel sandbox: bubblewrap on Linux, `sandbox-exec` on macOS.

When the tool already runs inside an outer sandbox that forbids nesting, the wrapper can stand its own sandbox down. An agent sandbox whose seccomp filter denies `mount` and `unshare` is one example: a nested bwrap there dies with `bwrap: Failed to make / slave: Operation not permitted`.

## When the wrapper stands down

Standing down takes two keys:

1. The caller sets `SANDBOX_DELEGATED=1`.
2. The kernel shows that nesting is forbidden:
   - on Linux, an attempt to create a new user and mount namespace (`unshare --user --mount true`) fails;
   - on macOS, a nested `sandbox-exec -p '(version 1)(allow default)' /usr/bin/true` fails.

| `SANDBOX_DELEGATED` | Nesting possible | Result |
|---|---|---|
| unset | either | The tool runs inside the sandbox. |
| `1` | no | The tool runs without the inner sandbox, with the working-directory guard and an empty environment plus `passEnv`. |
| `1` | yes | Exit 126. The tool never runs, and stderr names the reason. |
| `1`, with `allowDelegation = false` | either | Exit 126. |

A stand-down prints nothing. With `SANDBOX_WRAPPER_DEBUG=1` it prints one line to stderr.

## Use

```nix
{
  inputs.tool-sandbox.url = "github:systemfsoftware/tool-sandbox";

  outputs = { self, nixpkgs, tool-sandbox, ... }:
    let
      pkgs = nixpkgs.legacyPackages.x86_64-linux;
      sandbox = {
        name = "mytool";
        cwdAccess = "ro";
      };
    in {
      packages.x86_64-linux.mytool = tool-sandbox.lib.wrapSandboxed pkgs (sandbox // {
        binary = "${mytool-unwrapped}/bin/mytool";
      });
      checks.x86_64-linux = tool-sandbox.lib.mkSandboxChecks pkgs sandbox;
    };
}
```

Pass `mkSandboxChecks` the same arguments as `wrapSandboxed`, without `binary`. It wraps a probe with those settings.

### Arguments

| Argument | Default | Meaning |
|---|---|---|
| `name` | required | The executable's name. |
| `binary` | required | Absolute path of the real executable. |
| `cwdAccess` | `"ro"` | `"ro"`, `"rw"`, or `"none"`: how the working directory is mounted. |
| `cwdRequired` | `false` | Refuse to run from `/`, `$HOME`, or a path outside `[A-Za-z0-9_/.-]`. Otherwise the tool runs without the directory. A stand-down follows the same rule: it refuses when this is set, and otherwise runs the tool from a new empty directory. |
| `network` | `false` | Share the host network. |
| `extraRoBinds`, `extraRwBinds` | `[ ]` | Extra paths mounted read-only or read-write when they exist. |
| `passEnv` | `[ ]` | Environment variables passed through when set. Every other variable is cleared. |
| `allowDelegation` | `true` | `false` means the tool never stands down. |

## A sandbox you build yourself

A wrapper that `wrapSandboxed` cannot express can still take the same decision. Examples are an egress proxy, published ports, or flags parsed at run time. `lib.delegationGate pkgs { name; allowDelegation ? true; }` builds `bin/<name>-delegation-gate`, which only decides: it reads `SANDBOX_DELEGATED`, runs the nesting probe, and changes no environment or directory:

| Exit | Meaning |
|---|---|
| `0` | Stand down: `SANDBOX_DELEGATED=1` is set and the outer sandbox forbids nesting. |
| `1` | No signal: build your sandbox as usual. |
| `126` | Refuse: the signal is set where nesting works, or `allowDelegation = false`. The gate has printed why. |

```sh
rc=0; "$gate" || rc=$?
case $rc in
  0) # stand down: apply your working-directory policy, then scrub the environment yourself
     cd -- "${checked_dir:?}" && exec env -i PATH="$PATH" "$@" ;;
  1) ;;                                 # sandbox as usual below
  *) exit "$rc" ;;
esac
```

`wrapSandboxed` calls the same gate.

To check such a sandbox, `lib.seccompDenyNs pkgs` builds `bin/seccomp-deny-ns COMMAND [ARG]...`. It runs the command under a filter that denies the namespace calls, like an outer agent sandbox. Under it, your wrapper should stand down with `SANDBOX_DELEGATED=1` and fail closed without it. Outside it, the gate exits 126 when the signal is set.

## Checks

`mkSandboxChecks` returns four check derivations for a wrapped probe:

- **`confines`:** without the signal, the probe cannot read outside the working directory, cannot write a read-only one, and sees no ambient variable.
- **`refuses-signal-without-outer-sandbox`:** with the signal and no outer sandbox, the wrapper exits 126 and the probe never runs.
- **`fails-closed-when-nesting-is-denied`:** without the signal, under a filter that denies the namespace calls, the run fails.
- **`stands-down-under-outer-sandbox`:** with the signal, under that filter, the probe runs. The check verifies the probe's output, the empty stderr, the scrubbed environment, the one debug line, the refusal from `/` and `$HOME` when `cwdRequired` is set (otherwise the run from a new empty directory), and the declared `passEnv`. With `allowDelegation = false`, it verifies exit 126 instead.

`checks.<system>.delegation-gate` checks the gate's three exits, with and without the filter.

The outer filter is `seccomp-deny-ns` (`checks/seccomp-deny-ns.c`). It denies `mount`, `umount2`, `unshare`, `setns` and `pivot_root` with `EPERM`, then runs a command, so the checks need no outer sandbox to be installed.

Network isolation is not checked, because a Nix build has no network to deny. The macOS wrapper is evaluated but not run.

## License

Apache-2.0
