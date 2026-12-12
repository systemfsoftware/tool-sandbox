{
  description = "Wrap a command-line tool in a kernel sandbox that stands down only inside an outer sandbox that forbids nesting";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      linux = [ "x86_64-linux" "aarch64-linux" ];
      darwin = [ "x86_64-darwin" "aarch64-darwin" ];
      forEach = systems: fn: lib.genAttrs systems (system: fn nixpkgs.legacyPackages.${system});

      seccompDenyNs = pkgs: pkgs.runCommandCC "seccomp-deny-ns" { } ''
        mkdir -p $out/bin
        $CC -O2 -Wall -Werror -o $out/bin/seccomp-deny-ns ${./checks/seccomp-deny-ns.c}
      '';
    in
    {
      lib = {
        wrapSandboxed = pkgs: import ./lib/wrap-sandboxed.nix pkgs;
        delegationGate = pkgs: import ./lib/delegation-gate.nix pkgs;
        # A filter that denies mount, umount2, unshare, setns and pivot_root, then runs a command:
        # the outer sandbox a check needs to prove a hand-built sandbox stands down and fails closed.
        seccompDenyNs = seccompDenyNs;
        mkSandboxChecks = pkgs: import ./lib/sandbox-checks.nix {
          inherit pkgs;
          wrapSandboxed = self.lib.wrapSandboxed pkgs;
          seccompDenyNs = self.lib.seccompDenyNs pkgs;
        };
      };

      checks = forEach linux (pkgs:
        let mk = self.lib.mkSandboxChecks pkgs; in
        mk { name = "readonly"; passEnv = [ "TOOL_SANDBOX_PASS" "TOOL_SANDBOX_PASS_TWO" ]; cwdRequired = true; }
        // mk { name = "writable"; cwdAccess = "rw"; }
        // mk { name = "nocwd"; cwdAccess = "none"; }
        // mk { name = "nodelegation"; allowDelegation = false; }
        // mk { name = "network"; network = true; extraRoBinds = [ "/etc/resolv.conf" ]; }
        // {
          delegation-gate = import ./checks/delegation-gate.nix {
            inherit pkgs;
            delegationGate = self.lib.delegationGate pkgs;
            seccompDenyNs = self.lib.seccompDenyNs pkgs;
          };
        }
      ) // forEach darwin (pkgs: {
        wrapper-evaluates = (self.lib.wrapSandboxed pkgs) { name = "probe"; binary = "/usr/bin/true"; };
        delegation-gate-evaluates = (self.lib.delegationGate pkgs) { name = "probe"; };
      });
    };
}
