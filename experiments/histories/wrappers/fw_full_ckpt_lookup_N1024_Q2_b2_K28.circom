pragma circom 2.0.0;
include "fw_full_ckpt_lookup_tpl.circom";
component main {public [scope_id, ver, cfg_root, aux_root, policy_hash]} = FullAuditLookup(10, 2, 2, 28, 1);
