# The C flags vault's build takes from the project that keeps them (C23_STD, C23_FEATURES, C23_FP, C23_DEBUG,
# C23_REF; the others are that project's own builds').

C23_STD = -std=c23

C23_FEATURES = -D_GNU_SOURCE

C23_FP = -ffp-contract=off

C23_DEBUG ?= -g -ffile-prefix-map=$(CURDIR)=.

C23_REF = $(C23_STD) -O2 $(C23_FP) $(C23_DEBUG)

C23_MARCH ?= native
C23_FAST = $(C23_STD) -O3 -march=$(C23_MARCH) $(C23_FP) $(C23_DEBUG) -fno-math-errno -fno-builtin-pow -fno-trapping-math -funroll-loops \
           -fno-semantic-interposition -fno-pie -no-pie -fno-plt -flto=auto

C23_LINK = -flto=auto -no-pie

C23_LIB = $(C23_STD) -O3 -march=$(C23_MARCH) $(C23_FP) $(C23_DEBUG) -fno-math-errno -fno-builtin-pow -fno-trapping-math -funroll-loops \
          -fno-semantic-interposition -fno-plt -flto=auto -ffat-lto-objects

C23_PGO_GEN = -fprofile-generate -fprofile-update=prefer-atomic
C23_PGO_USE = -fprofile-use -fprofile-partial-training -fprofile-correction -Wno-missing-profile
