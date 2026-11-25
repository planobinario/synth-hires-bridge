{
  description = "SynthHires Bridge Desktop Daemon";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
        };

        nativeBuildInputs = with pkgs; [
          pkg-config
          rustPlatform.cargoSetupHook
          cargo
          rustc
          wrapGAppsHook3
        ];

        buildInputs = with pkgs; [
          openssl
          glib
          gtk3
          dbus
          libayatana-appindicator
          xdotool
          libxkbcommon
          xorg.libxcb
          xorg.libX11
          xorg.libXcursor
          xorg.libXrandr
          xorg.libXi
        ];
      in
      {
        packages.default = pkgs.rustPlatform.buildRustPackage {
          pname = "synth-hires-bridge";
          # Single source of truth: the workspace version in Cargo.toml.
          # A manual copy here drifts on every bump (deb=rust vs nix).
          version = (builtins.fromTOML (builtins.readFile ./apps/desktop-daemon/Cargo.toml)).workspace.package.version;
          # Wrap the repo so the unpacked source gets a STABLE directory name
          # (`synth-hires-bridge-source`): plain store-path srcs (src = ./.)
          # land under their hashed basename, which broke sourceRoot below.
          src = pkgs.runCommand "synth-hires-bridge-source" { } ''
            cp -r ${./.} $out
          '';
          sourceRoot = "synth-hires-bridge-source/apps/desktop-daemon";

          cargoLock = {
            lockFile = ./apps/desktop-daemon/Cargo.lock;
          };

          inherit nativeBuildInputs buildInputs;

          # GUI/egui tests need X11/IPC, absent in the nix sandbox — but the
          # protocol + core crates are headless and fast. Run exactly those
          # (same gate as apps/desktop-daemon/AGENTS.md), not nothing.
          doCheck = true;
          # The nix sandbox has no pseudo-terminal and no process-group
          # semantics of its own, so the PTY and the process-group tests
          # fail there for reasons that have nothing to do with the
          # package. They are SKIPPED here and run by the CI on the
          # three platforms that have a real TTY. What is left — 120
          # tests — is still a gate, which is the point: the build was
          # checking nothing at all before.
          # `--lib` restricts the run to the UNIT tests of each crate.
          # The integration tests (tests/*.rs) exercise the HOST — the
          # process listing, the filesystem watch — and a build sandbox
          # is not a host: `list_processes` has nothing to list there.
          # Those tests belong to the CI, which runs on three real
          # platforms.
          #
          # The PTY and process-group unit tests are skipped for the same
          # reason: no pseudo-terminal, and process-group semantics the
          # sandbox does not provide.
          cargoTestFlags = [
            "-p" "daemon-protocol" "-p" "daemon-core" "--lib"
            "--" "--skip" "pty_ops::tests"
            "--skip" "shell::tests::cancellation_kills_the_whole_process_group"
            "--skip" "shell::tests::timeout_reaps_the_whole_process_group"
          ];

          meta = with pkgs.lib; {
            description = "SynthHires Desktop Daemon — bridges the AI agent to your PC's filesystem and terminal";
            homepage = "https://github.com/planobinario/synth-hires-bridge";
            license = licenses.mit;
            maintainers = [];
            mainProgram = "synth-hires-bridge";
            platforms = platforms.linux;
          };
        };

        apps.default = flake-utils.lib.mkApp {
          drv = self.packages.${system}.default;
        };

        devShells.default = pkgs.mkShell {
          inherit buildInputs;
          nativeBuildInputs = nativeBuildInputs ++ [ pkgs.rust-analyzer ];
        };
      }
    ) // {
      nixosModules.default = { config, lib, pkgs, ... }:
        let
          cfg = config.services.synth-hires-bridge;
        in {
          options.services.synth-hires-bridge = {
            enable = lib.mkEnableOption "SynthHires Bridge Desktop Daemon";
            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.system}.default;
              description = "The synth-hires-bridge package to use.";
            };
            # Headless by default: the module targets servers/VMs as well
            # as desktops. GUI mode needs a display; set headless=false
            # only inside a graphical session.
            headless = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = "Run with --headless (no egui window).";
            };
            backendUrl = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              example = "https://synthhires.com";
              description = "Backend origin passed as --backend-url.";
            };
            configDir = lib.mkOption {
              type = lib.types.nullOr lib.types.path;
              default = null;
              description = "State dir passed as --config-dir.";
            };
            localPort = lib.mkOption {
              type = lib.types.nullOr lib.types.port;
              default = null;
              description = "Local HTTP port passed as --local-port.";
            };
          };

          config = lib.mkIf cfg.enable {
            systemd.user.services.synth-hires-bridge = {
              description = "SynthHires Bridge Daemon";
              # default.target covers headless servers/VMs without a
              # graphical session; graphical-session.target covers desktops.
              wantedBy = [ "default.target" "graphical-session.target" ];
              partOf = [ "graphical-session.target" ];
              serviceConfig = {
                ExecStart = "${cfg.package}/bin/synth-hires-bridge"
                  + lib.optionalString cfg.headless " --headless"
                  + lib.optionalString (cfg.backendUrl != null) " --backend-url ${cfg.backendUrl}"
                  + lib.optionalString (cfg.configDir != null) " --config-dir ${cfg.configDir}"
                  + lib.optionalString (cfg.localPort != null) " --local-port ${toString cfg.localPort}"
                  + " run";
                Restart = "always";
                RestartSec = "5s";
              };
            };
          };
        };
    };
}
