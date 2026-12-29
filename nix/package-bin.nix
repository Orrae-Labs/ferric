# Binary-download variant of the Ferric package.
#
# Fetches the release archive from the Ferric download server, with this
# URL:
#   https://dl.ferron.sh/{version}/ferric-{version}-{triple}.tar.gz
# where `version` would be the latest published release (fetched from
# https://dl.ferron.sh/latest3.ferron) and `triple` would be the target
# triple of the host (like `x86_64-unknown-linux-gnu` for 64-bit x86
# Linux)
#
# Checksums are published at https://dl.ferron.sh/{version}/SHA256SUMS
#
# Refresh hashes using `nix/update-pins.sh` (which is run automatically
# when Ferric is released).
{
  lib,
  stdenv,
  fetchurl,
  autoPatchelfHook,
  version ? "3.0.0-rc.10",

  # `releaseHashes`, not `hashes` because `pkgs.hashes` exists.
  releaseHashes ? {
    x86_64-linux = "sha256-GqAO4/NYnm2lB+TuzWyDywVneNw8ag4vgs07+U0FXII=";
    aarch64-linux = "sha256-folfK/X5jHHK1KzGgtHVn5yi/gjhuE4ObmiZ3CxD3fQ=";
  },
}:

let
  triples = {
    x86_64-linux = "x86_64-unknown-linux-gnu";
    aarch64-linux = "aarch64-unknown-linux-gnu";
  };

  triple =
    triples.${stdenv.hostPlatform.system}
      or (throw "unsupported system: ${stdenv.hostPlatform.system}");
in
stdenv.mkDerivation {
  pname = "ferric-bin";
  inherit version;

  src = fetchurl {
    url = "https://dl.ferron.sh/${version}/ferric-${version}-${triple}.tar.gz";
    sha256 = releaseHashes.${stdenv.hostPlatform.system};
  };

  # Search for dynamically-linked dependencies and patch them
  # (pre-built Ferric uses only GNU libc and companions anyway)
  nativeBuildInputs = [ autoPatchelfHook ];
  buildInputs = [ stdenv.cc.cc.lib ];

  # Without this, stdenv's unpackPhase would pick wwwroot/ (a webroot!)
  # as sourceRoot and installPhase would run in the wrong directory.
  sourceRoot = ".";

  # The archive contains the binaries, ferric.conf and wwwroot at top level
  # (see packaging/archive/package.sh).
  installPhase = ''
    runHook preInstall
    mkdir -p $out/bin $out/share/ferric
    for bin in ferric ferric-fmt ferric-kdl2ferric ferric-passwd ferric-precompress ferric-serve; do
      if [ -f "$bin" ]; then
        install -m0755 "$bin" $out/bin/
      fi
    done
    if [ -f ferric.conf ]; then
      cp ferric.conf $out/share/ferric/ferric.conf.example
    fi
    if [ -d wwwroot ]; then
      cp -r wwwroot $out/share/ferric/wwwroot
    fi
    runHook postInstall
  '';

  meta = with lib; {
    description = "Ferric web server (prebuilt binaries)";
    homepage = "https://ferron.sh";
    license = licenses.mit;
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
    mainProgram = "ferric";
  };
}
