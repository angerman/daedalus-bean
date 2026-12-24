# bean-wallet.nix — pure packaging of the pre-built bean-wallet installDist.
#
# The wallet is built OFF-BOX (`gradle installDist` on a fast host/CI — never
# on the RK3399) and handed in as `distDir` (default: ./bean-wallet-dist, the
# installDist root with bin/ + lib/). This derivation never runs Gradle: it
# merges the thin installDist jars into one executable
# share/bean-wallet/bean-wallet.jar and installs a Java 25 wrapper in bin/,
# which is exactly the layout services.bean-daedalus.beanWalletPackage
# consumes (`java -jar .../share/bean-wallet/bean-wallet.jar serve ...`).
#
# The argument is named `distDir`, never `src`, so callPackage can never
# collide with the `src` formal that nixpkgs callPackage would otherwise try
# to auto-fill. Zero Gradle / Node.js / Electron on the device: the output is
# plain jars copied with stdenvNoCC; the JDK is a nativeBuildInput used only
# to unpack/re-jar at build time (plus the bin/ wrapper target).
#
# Native crypto libraries (libsodium-vrf, secp256k1, blst) are optional: pass
# any of them and the bin/bean-wallet wrapper exports LD_LIBRARY_PATH (Linux)
# and DYLD_FALLBACK_LIBRARY_PATH (macOS) pointing at them, which is how the
# FFM downcalls in crypto-ffi-sodium resolve libsodium. The NixOS module
# launches the jar directly (its own JVM flags), so under systemd add the
# same paths via `systemd.services.bean-wallet.environment` if needed.
{
  lib,
  stdenvNoCC,
  jdk_headless,
  makeWrapper,
  libsodiumVrf ? null,
  secp256k1 ? null,
  blst ? null,
  distDir ? ./bean-wallet-dist,
  mainClass ? "kr.co.bitgongjakso.cardano.wallet.App",
}:

let
  nativeLibs = lib.filter (p: p != null) [ libsodiumVrf secp256k1 blst ];
  nativeLibPath = lib.makeLibraryPath nativeLibs;

  # Java 25 wrapper: same JVM posture as the NixOS module, minus its
  # memory caps. Native-access grant is required by the FFM sodium leaf.
  wrapperCmd =
    "makeWrapper ${jdk_headless}/bin/java $out/bin/bean-wallet"
    + " --add-flags \"-XX:+UseCompactObjectHeaders -XX:+UseSerialGC --enable-native-access=ALL-UNNAMED -jar $out/share/bean-wallet/bean-wallet.jar\"";
  wrapperNativeCmd =
    lib.optionalString (nativeLibs != [ ])
      " --add-flags \"-Djava.library.path=${nativeLibPath}\" --set LD_LIBRARY_PATH ${nativeLibPath} --set DYLD_FALLBACK_LIBRARY_PATH ${nativeLibPath}";
in

stdenvNoCC.mkDerivation {
  pname = "bean-wallet";
  version = "0.1.0";

  # No `src`: the pre-built installDist is referenced as ${distDir} directly.
  dontUnpack = true;

  nativeBuildInputs = [ jdk_headless makeWrapper ];

  installPhase = ''
    runHook preInstall
    mkdir -p $out/share/bean-wallet $out/bin

    root=${distDir}
    if [ -f "$root" ]; then
      # A single pre-built executable jar handed in directly.
      cp "$root" $out/share/bean-wallet/bean-wallet.jar
    elif [ -f "$root/share/bean-wallet/bean-wallet.jar" ]; then
      # Already in appliance layout (executable jar under share/bean-wallet/).
      cp -a $root/share/bean-wallet/. $out/share/bean-wallet/
      chmod -R u+w $out/share/bean-wallet
    else
      # Gradle installDist: accept either the install root itself
      # (bin/ + lib/) or its parent (bean-wallet/bin/ + bean-wallet/lib/).
      if [ ! -d "$root/lib" ] && [ -d "$root/bean-wallet/lib" ]; then
        root=$root/bean-wallet
      fi
      if [ ! -d "$root/lib" ]; then
        echo "bean-wallet.nix: no lib/ in distDir (${distDir}); expected a Gradle installDist (bin/ + lib/)" >&2
        exit 1
      fi
      mkdir -p $out/share/bean-wallet/lib work/fat
      cp -a $root/lib/. $out/share/bean-wallet/lib/
      chmod -R u+w $out/share/bean-wallet/lib
      # Merge the thin jars into one executable bean-wallet.jar (the module
      # launches it with `java -jar`): unpack every runtime jar, drop the
      # signature / module metadata that would collide across jars, re-jar.
      for jarFile in $out/share/bean-wallet/lib/*.jar; do
        case "$jarFile" in *-sources.jar|*-javadoc.jar) continue ;; esac
        (cd work/fat && jar xf "$jarFile") || exit 1
      done
      rm -f work/fat/META-INF/*.SF work/fat/META-INF/*.DSA work/fat/META-INF/*.RSA work/fat/META-INF/*.EC
      find work/fat -name 'module-info.class' -delete
      jar --create --file $out/share/bean-wallet/bean-wallet.jar \
        --main-class ${mainClass} -C work/fat . || exit 1
      rm -rf $out/share/bean-wallet/lib
    fi

    ${wrapperCmd}${wrapperNativeCmd}

    runHook postInstall
  '';

  meta = {
    description = "bean-wallet daemon (pre-built Gradle installDist) for the bean-daedalus appliance";
    license = lib.licenses.asl20;
    platforms = lib.platforms.unix;
  };
}
