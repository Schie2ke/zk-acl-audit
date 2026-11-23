pragma circom 2.0.0;
include "fw_delta_cert_freeze_tpl.circom";
component main {public [scope_id, prev_ver, new_ver, prev_cfg_root, new_cfg_root, policy_hash]} = DeltaCertFreeze(6, 2, 2, 2);
