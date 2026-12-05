#ifndef VAULT_SELFTEST_H
#define VAULT_SELFTEST_H
/* vault's self-test, the same on every device it runs on: each primitive against its published answer, the key
   setting timed at a vault's own setting, sample vaults of rising difficulty (files earlier versions wrote, passwords
   in other scripts and Unicode forms, 10,000 items, a damaged file, a cut save, a merge where both sides changed one
   login), randomness health and the address rule against its table. Each test says what it checks, what should
   happen, what did, and how long it took. Samples are made and removed in a folder of DIR (NULL: of the vault's own
   folder, the storage the vault lives on, else of the temporary folder). Of the vault at VAULT (NULL:
   none) only what vault_facts says is read: never its password, an item, a name, an address or a count of them. */
#include "json.h"

/* memory_kib: the key setting to time; 0 times the vault's own (else the default). version and platform head the
   report. extra (NULL: none): the app's own tests, already run (a clipboard), as [{"id", "what", "expected", "actual",
   "pass", "ms"}], counted and reported with the rest. *out: {"version", "platform", "unicode", "passed", "failed", "key_ms", "key_mib", "save_ms" (null when not
   measured), "vault" (vault_facts' lines, or null), "tests": [{"id", "what", "expected", "actual", "pass", "ms"}],
   "report": the plain text to copy}. */
bool selftest_run(const char *dir, const char *vault, uint32_t memory_kib, const char *version, const char *platform,
                  const Json *extra, Arena *a, Json **out);
#endif
