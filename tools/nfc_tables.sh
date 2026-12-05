#!/bin/sh
# nfc_tables.sh UCD_FOLDER > nfc_tables.h: the tables nfc.c needs, from Unicode's UnicodeData.txt and
# DerivedNormalizationProps.txt: combining classes, canonical decompositions, and the pairs that compose (a canonical
# pair decomposition whose character is not excluded from composition). Hangul is done by arithmetic in nfc.c.
set -eu
ucd=$1
version=$(sed -n '1s/^# DerivedNormalizationProps-\([0-9.]*\)\.txt.*/\1/p' "$ucd/DerivedNormalizationProps.txt")
echo "/* Written by tools/nfc_tables.sh from Unicode $version's UnicodeData.txt and DerivedNormalizationProps.txt. */"
echo "#define NFC_UNICODE \"$version\""
awk -F';' '$4 != "0" { printf "    {0x%s, %d},\n", $1, $4 }' "$ucd/UnicodeData.txt" > nfc_ccc.tmp
awk -F';' '$6 != "" && $6 !~ /^</ { n = split($6, d, " "); printf "    {0x%s, 0x%s, 0x%s},\n", $1, d[1], (n > 1 ? d[2] : "0") }' \
    "$ucd/UnicodeData.txt" > nfc_decomp.tmp
awk -F';' '$2 ~ /Full_Composition_Exclusion/ {
        r = $1; gsub(/ /, "", r); n = split(r, e, /\.\./)
        lo = strtonum("0x" e[1]); hi = (n > 1 ? strtonum("0x" e[2]) : lo)
        for (c = lo; c <= hi; c++) printf "%X\n", c
    }' "$ucd/DerivedNormalizationProps.txt" > nfc_excluded.tmp
awk -F';' 'NR == FNR { ex[$1] = 1; next }
    $6 != "" && $6 !~ /^</ { n = split($6, d, " "); if (n == 2 && !(sprintf("%X", strtonum("0x" $1)) in ex)) printf "%06X %06X %s\n", strtonum("0x" d[1]), strtonum("0x" d[2]), $1 }' \
    nfc_excluded.tmp "$ucd/UnicodeData.txt" | sort -k1,1 -k2,2 | awk '{ printf "    {0x%s, 0x%s, 0x%s},\n", $1, $2, $3 }' > nfc_compose.tmp
echo "static const struct { uint32_t c; uint8_t ccc; } NFC_CCC[] = {"
cat nfc_ccc.tmp
echo "};"
echo "static const struct { uint32_t c, a, b; } NFC_DECOMP[] = {"
cat nfc_decomp.tmp
echo "};"
echo "static const struct { uint32_t a, b, c; } NFC_COMPOSE[] = {"
cat nfc_compose.tmp
echo "};"
rm -f nfc_ccc.tmp nfc_decomp.tmp nfc_excluded.tmp nfc_compose.tmp
