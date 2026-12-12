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
        mkSandboxChecks = pkgs: import ./lib/sandbox-checks.nix {
          inherit pkgs;
          wrapSandboxed = self.lib.wrapSandboxed pkgs;
          seccompDenyNs = seccompDenyNs pkgs;
        };
      };

      packages = forEach linux (pkgs: { seccomp-deny-ns = seccompDenyNs pkgs; });

      checks = forEach linux (pkgs:
        let mk = self.lib.mkSandboxChecks pkgs; in
        mk { name = "readonly"; passEnv = [ "TOOL_SANDBOX_PASS" ]; cwdRequired = true; }
        // mk { name = "writable"; cwdAccess = "rw"; }
        // mk { name = "nocwd"; cwdAccess = "none"; }
        // mk { name = "nodelegation"; allowDelegation = false; }
        // mk { name = "network"; network = true; extraRoBinds = [ "/etc/resolv.conf" ]; }
      ) // forEach darwin (pkgs: {
        wrapper-evaluates = (self.lib.wrapSandboxed pkgs) { name = "probe"; binary = "/usr/bin/true"; };
      });
    };
}
