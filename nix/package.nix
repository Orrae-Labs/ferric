# Source build of Ferric from this repository.
#
# Version is read from entrypoint/Cargo.toml.
#
# Dependencies come from Cargo.lock at the repository root, so no need
# for a separate vendor hash.
{
  lib,
  rustPlatform,
  pkg-config,
  cmake,
  perl,
  stdenv,
  fetchFromGitHub,
}:

let
  manifest = lib.importTOML ../entrypoint/Cargo.toml;

  # Git submodules are not part of the flake's git-tracked source.
  # BUT, they would be automatically synced in CI/CD

  # Needed by modules/observability-otlp/build.rs (protobuf definitions).
  otlp-proto = fetchFromGitHub {
    owner = "open-telemetry";
    repo = "opentelemetry-proto";
    rev = "0e66a7c05a693204fa5e9660659e224017f431c5";
    hash = "sha256-d2KMYZP19WpFAbcr/+WdESq1sTJejU4Z8fRTHglvq2U=";
  };
  # Needed by modules/http-basicauth/build.rs (argon2 C sources).
  argon2 = fetchFromGitHub {
    owner = "P-H-C";
    repo = "phc-winner-argon2";
    rev = "f57e61e19229e23c4445b85494dbf7c07de721cb";
    hash = "sha256-AK7ENx1zChILb9wACxKcPHXmo4Hosytj2OBGppYW4W4=";
  };
in
rustPlatform.buildRustPackage {
  pname = "ferric";
  version = manifest.package.version;

  # Plain `../.` is the flake's git-tracked tree, so target/, dist/, .git/ are
  # already excluded, so no need for a filter.
  #
  # BUT, replace Git submodules with fetched replacements
  src = stdenv.mkDerivation {
    name = "ferric-source";
    src = ../.;
    dontBuild = true;
    dontConfigure = true;
    installPhase = ''
      cp -r $src $out
      chmod -R u+w $out
      rm -rf $out/modules/observability-otlp/opentelemetry-proto
      cp -r ${otlp-proto} $out/modules/observability-otlp/opentelemetry-proto
      rm -rf $out/modules/http-basicauth/phc-winner-argon2
      cp -r ${argon2} $out/modules/http-basicauth/phc-winner-argon2
      chmod -R u+w $out
    '';
  };

  cargoLock = {
    lockFile = ../Cargo.lock;
  };

  # aws-lc-rs uses the `bindgen` feature, so libclang must be available at
  # build time.
  #
  # bindgenHook sets LIBCLANG_PATH automatically. aws-lc-sys also needs
  # cmake (and perl) to configure its C build.
  nativeBuildInputs = [
    pkg-config
    cmake
    perl
    rustPlatform.bindgenHook
  ];

  # Main `ferric` binary + utilities
  cargoBuildFlags = [
    "-p"
    "ferric"
    "-p"
    "ferric-fmt"
    "-p"
    "ferric-kdl2ferric"
    "-p"
    "ferric-passwd"
    "-p"
    "ferric-precompress"
    "-p"
    "ferric-serve"
  ];

  # Tests need network / Docker in places, so skip `cargo test`.
  doCheck = false;

  postInstall = ''
    mkdir -p $out/share/ferric
    cp ${../configs/ferric.pkgunix.conf} $out/share/ferric/ferric.conf.example
    cp -r ${../wwwroot} $out/share/ferric/wwwroot
  '';

  meta = with lib; {
    description = "Ferric web server";
    homepage = "https://github.com/Orrae-Labs/ferron";
    license = licenses.mit;
    maintainers = [ ];
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
    mainProgram = "ferric";
  };
}
