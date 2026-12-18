# daedalus-web.nix — pure static packaging of the pre-built Daedalus web bundle.
#
# The bundle is built OFF-BOX (Webpack on a fast host/CI — never on the RK3399)
# and handed in as `src` (default: the repo's dist/web/). This derivation only
# copies the finished static files into /share/daedalus-web and, when the
# brotli/gzip tools are available in the build environment, adds precompressed
# .br/.gz siblings that Caddy serves via `file_server { precompressed br gzip }`.
#
# Zero Node.js / Electron in the runtime closure: the output is plain static
# files built with stdenvNoCC; brotli/gzip are nativeBuildInputs (build-time
# only) and are not referenced by the output.
{
  lib,
  stdenvNoCC,
  brotli ? null,
  gzip ? null,
  distDir ? ../../dist/web,
}:

stdenvNoCC.mkDerivation {
  pname = "daedalus-web";
  version = "11.3.0";

  src = distDir;
  dontUnpack = true;

  nativeBuildInputs = lib.optional (brotli != null) brotli ++ lib.optional (gzip != null) gzip;

  buildPhase = ''
    runHook preBuild
    mkdir -p work
    cp -a ${distDir}/. work/
    chmod -R u+w work
    if command -v brotli >/dev/null 2>&1; then
      find work -type f \( -name '*.js' -o -name '*.css' -o -name '*.html' -o -name '*.wasm' -o -name '*.json' -o -name '*.svg' -o -name '*.txt' \) \
        -exec brotli -q 6 -k -f {} +
    fi
    if command -v gzip >/dev/null 2>&1; then
      find work -type f \( -name '*.js' -o -name '*.css' -o -name '*.html' -o -name '*.wasm' -o -name '*.json' -o -name '*.svg' -o -name '*.txt' \) \
        -exec gzip -9 -n -k -f {} +
    fi
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p $out/share/daedalus-web
    cp -a work/. $out/share/daedalus-web/
    runHook postInstall
  '';

  meta = {
    description = "De-Electronified Daedalus v11.3.0 web bundle (pre-built static SPA) for the bean-daedalus appliance";
    license = lib.licenses.asl20;
    platforms = lib.platforms.all;
  };
}
