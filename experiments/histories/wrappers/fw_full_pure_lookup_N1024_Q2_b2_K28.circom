pragma circom 2.0.0;
include "fw_full_pure_lookup_tpl.circom";
component main {public [scope_id, ver, cfg_root, policy_hash]} = FullAuditLookup(10, 2, 2, 28, 0);
