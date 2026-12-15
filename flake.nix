{
  description = "mcptun - self-hosted remote MCP development gateway";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            rustc
            cargo
            gcc
            git
            cloudflared
            bubblewrap
            cargo-sweep
          ];
          shellHook = ''
            if [ -x ./scripts/trim-target.sh ] && [ -d target ]; then
              ./scripts/trim-target.sh
            fi
          '';
        };
      });
    };
}
