pragma circom 2.0.0;
include "fw_full_tpl.circom";
component main {public [scope_id, ver, cfg_root, aux_root, policy_hash]} = FullAudit(6, 2, 2, 12);
