{
  description = "A Go reimplementation of nix-serve, a Nix binary cache server";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs = { self, nixpkgs }:
    let
      version = "0.1.0";

      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];

      forAllSystems = f:
        nixpkgs.lib.genAttrs systems (system: f (import nixpkgs { inherit system; }));

      mkPackage = pkgs: pkgs.buildGoModule {
        pname = "nix-serve";
        inherit version;

        src = self;

        vendorHash = null;
        subPackages = [ "." ];

        env.CGO_ENABLED = 0;

        ldflags = [
          "-s"
          "-w"
          "-X main.version=${version}"
        ];

        nativeBuildInputs = [ pkgs.makeWrapper ];

        postInstall = ''
          if [ -e "$out/bin/nix-serf" ]; then
            mv "$out/bin/nix-serf" "$out/bin/nix-serve"
          fi

          wrapProgram "$out/bin/nix-serve" \
            --prefix PATH : "${pkgs.lib.makeBinPath [ pkgs.nix ]}"
        '';

        meta = {
          description = "Serve a Nix store as a binary cache over HTTP";
          mainProgram = "nix-serve";
          platforms = pkgs.lib.platforms.unix;
        };
      };
    in
    {
      packages = forAllSystems (pkgs:
        let
          pkg = mkPackage pkgs;
        in
        {
          default = pkg;
          nix-serve = pkg;
        });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${mkPackage pkgs}/bin/nix-serve";
        };
      });

      checks = forAllSystems (pkgs: {
        default = mkPackage pkgs;
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [ pkgs.go ];
        };
      });
    };
}
