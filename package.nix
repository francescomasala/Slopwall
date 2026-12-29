{ lib, rustPlatform, pkg-config, aws-lc }:
rustPlatform.buildRustPackage {
  pname = "slopwall";
  inherit ((lib.importTOML ./Cargo.toml).package) version;
  # Only what cargo needs: target/, prototype/ and stray key files never reach the store.
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [ ./Cargo.toml ./Cargo.lock ./src (lib.fileset.maybeMissing ./tests) ];
  };
  cargoLock.lockFile = ./Cargo.lock;
  nativeBuildInputs = [ pkg-config ];
  buildInputs = [ aws-lc ]; # TLS library of ureq; the nixpkgs Rust hooks refuse the bundled copy
  meta.mainProgram = "slopwall";
}
