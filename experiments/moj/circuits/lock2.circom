pragma circom 2.0.0;
include "fw_delta_light_strong_tpl.circom";
component main {public [scope_id, prev_ver, new_ver, prev_cfg_root, prev_aux_root, new_cfg_root, policy_hash]} = DeltaLight(5, 4, 2, 1);
