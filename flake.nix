{
  description = "Development environment for Verlock";

  # nixpkgs 26.11 dropped x86_64-darwin. 26.05 still builds all four systems
  # below and received security fixes through 2026.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "aarch64-darwin"
        "x86_64-darwin"
        "x86_64-linux"
        "aarch64-linux"
      ];
    in
    {
      devShells = nixpkgs.lib.genAttrs systems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        {
          # nixos-26.05 still ships Go 1.26.10. go.mod and GitHub Actions use
          # 1.26.12, which is the release that clears the net/http findings
          # govulncheck reports for this module. The shell stays on the pin
          # until nixpkgs moves.
          # mkShell provides a C toolchain so `go test -race` can build cgo.
          default = pkgs.mkShell {
            packages = with pkgs; [
              go
              golangci-lint
              gopls
              gotools
              govulncheck
              git
            ];
          };
        }
      );
    };
}
