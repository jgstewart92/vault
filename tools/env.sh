# . tools/env.sh, with root set to the tree: the folders a script takes from this computer (C23_MK, CTG, UI,
# PALETTE_JSON, ANDROID_HOME, ANDROID_NDK_HOME, JAVA_HOME), as the Makefile has them (its defaults, and local.mk), for
# any not set in the environment. Run through make, they are set already.
if [ -z "${CTG:-}" ] || [ -z "${ANDROID_HOME:-}${ANDROID_SDK_ROOT:-}" ] || [ -z "${JAVA_HOME:-}" ]; then
    _env=$(make -s --no-print-directory -C "$root" env 2>/dev/null) && eval "$_env"
    unset _env
fi
