pragma circom 2.0.0;
include "fw_delta_cert_tpl.circom";
component main {public [scope_id, prev_ver, new_ver, prev_cfg_root, prev_aux_root, new_cfg_root, new_aux_root, policy_hash]} = DeltaCert(6, 2, 4, 2, 12);
