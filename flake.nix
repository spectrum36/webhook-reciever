{
    description = "gotask flake";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux"; # Adjust for your architecture if needed
    pkgs = import nixpkgs { inherit system; };
    in {
      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [
          pkgs.pkgsCross.aarch64-multiplatform.stdenv.cc
          go
          gopls
          go-tools
          delve
        ];
      };
      shellHook = ''
        exec fish
      '';
    };
}
