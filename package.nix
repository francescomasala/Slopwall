{ lib, rustPlatform, pkg-config, aws-lc }:
rustPlatform.buildRustPackage {
  pname = "slopwall";
  inherit ((lib.importTOML ./Cargo.toml).package) version;
  # Only what cargo needs: no rebuild for a changed test, no stray key file in the store.
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [ ./Cargo.toml ./Cargo.lock ./src ./rules ./docs/manuale.md ./LICENSE ];
  };
  cargoLock.lockFile = ./Cargo.lock;
  nativeBuildInputs = [ pkg-config ];
  buildInputs = [ aws-lc ]; # TLS library of ureq; the nixpkgs Rust hooks refuse the bundled copy
  doCheck = false; # panic = "abort" makes cargo compile every crate again for the tests: run cargo test and test.sh instead
  meta = { mainProgram = "slopwall"; license = lib.licenses.mit; };
}
