# M6 实测报告：隐藏优先 ACL 的保守保护状态谱系（`DELTA-Freeze` vs `DELTA-Lock`）

独立复验通过全部 **370 份** M6 新保存 Groth16 证明及 Ed25519 签名快照（未引用文件数：`0`；6 项正向 R1CS 全过、10 项对抗负例全拒）。所有计时均在 `ZKFW_WORKERS=4`、亲和性掩码 `21760` 下同批同会话执行，未改动 M4/M5 产物。

## 一、`DELTA-Freeze`（零辅助状态）微基准与带锁版对比

（每项排除 1 次预热后实测 5 次中位数）

| 固定用例 | 电路 | 约束数 | FFT 域阶 | zkey (MiB) | 见证/ms | 证明/ms | 验证/ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| N16_light_freeze | `fw_delta_light_freeze_N16_Q4_k4` | 28,208 | 32,768 | 18.14 | 77.90 | **1252.13** | 16.52 |
| N64_light_freeze | `fw_delta_light_freeze_N64_Q2_k4` | 26,068 | 32,768 | 16.71 | 75.72 | **1347.03** | 14.43 |
| N64_cert2_freeze | `fw_delta_cert_freeze_N64_Q2_k2_b2` | 69,752 | 131,072 | 46.87 | 134.04 | **3645.63** | 11.78 |
| N256_light_freeze | `fw_delta_light_freeze_N256_Q2_k4` | 29,948 | 32,768 | 18.54 | 80.20 | **1518.66** | 11.20 |
| N256_cert2_freeze | `fw_delta_cert_freeze_N256_Q2_k2_b2` | 79,500 | 131,072 | 51.49 | 142.10 | **3847.21** | 12.01 |

- **去掉 $R_{\mathrm{aux}}$ 的单步电路收益**：在 `N=256, Q=2` 上，`Light-Freeze` 约束从 `36,352`（域 $2^{16}$）降至 `29,948`（域 $2^{15}$，证明 `1.52 s` vs M4 带锁 `2.41 s`）；`Cert₂-Freeze` 约束从 `154,110`（域 $2^{18}$）骤降至 `79,500`（域 $2^{17}$，证明 `3.85 s` vs M4 带锁 `8.53 s`）；同时初始化与回退均走 `FULL-Pure`，零检查点维护税。

## 二、四档工作负载端到端同批对照：实测拐点（Crossover）

| 负载 | 步数 | Freeze/Lock FULL 次数 | Pure 更新/含初始 (s) | **`DELTA-Freeze`** 更新/含初始 (s) | **`DELTA-Lock`** 更新/含初始 (s) | Freeze vs Pure（更新/含初始） | Lock vs Pure（更新/含初始） | Lock vs Freeze（更新/含初始） |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `moj_laa_development_general_private_ingress` | 2 | 0 / 0（省 0） | 4.04 / 6.14 | 2.69 / 4.73 | 3.09 / 5.58 | **1.50× / 1.30×** | 1.31× / 1.10× | 0.87× / 0.85× |
| `moj_cica_development_general_private_ingress` | 3 | 0 / 0（省 0） | 6.17 / 8.18 | 4.22 / 6.34 | 4.85 / 7.50 | **1.46× / 1.29×** | 1.27× / 1.09× | 0.87× / 0.85× |
| `moj_cica_production_general_private_ingress` | 4 | 0 / 0（省 0） | 8.31 / 10.47 | 5.59 / 7.68 | 6.11 / 8.61 | **1.49× / 1.36×** | 1.36× / 1.22× | 0.91× / 0.89× |
| `moj_cica_production_general_data_ingress` | 2 | 0 / 0（省 0） | 4.05 / 6.06 | 2.64 / 4.64 | 3.21 / 5.74 | **1.53× / 1.31×** | 1.26× / 1.06× | 0.82× / 0.81× |
| `synth_N64_Q2` | 34 | 4 / 3（省 1） | 281.74 / 289.80 | 94.36 / 102.62 | 121.37 / 131.15 | **2.99× / 2.82×** | 2.32× / 2.21× | 0.78× / 0.78× |
| `synth_N256_Q2` | 31 | 7 / 4（省 3） | 720.27 / 744.78 | 211.84 / 234.20 | 213.45 / 238.28 | **3.40× / 3.18×** | 3.37× / 3.13× | 0.99× / 0.98× |
| `synth_N256_high_deny_churn` | 32 | 14 / 2（省 12） | 697.60 / 719.45 | 346.27 / 368.23 | 155.27 / 179.49 | **2.01× / 1.95×** | 4.49× / 4.01× | 2.23× / 2.05× |

## 三、核心方法论与系统拐点结论

设 $\mathcal U$ 为削弱**未锁风险区 DENY** 的更新集合（`DELTA-Lock` 走廉价 `Light`，`DELTA-Freeze` 必须回退 `FULL-Pure`），$\mathcal L_{\mathrm{both}}, \mathcal C_{\mathrm{both}}, \mathcal F_{\mathrm{both}}$ 分别为双方共享的 `Light`/`Cert`/`FULL` 步骤，则 `DELTA-Lock` 优于 `DELTA-Freeze` 的解析条件为：
$$|\mathcal U|\cdot (T_{\mathrm{full}}^{\mathrm{pure}} - T_{\mathrm{light}}^{\mathrm{lock}}) \;>\; |\mathcal L_{\mathrm{both}}|\cdot \Delta T_{\mathrm{light}} + |\mathcal C_{\mathrm{both}}|\cdot \Delta T_{\mathrm{cert}} + |\mathcal F_{\mathrm{both}}|\cdot \Delta T_{\mathrm{full}} + \Delta I_{\mathrm{boot}}.$$

四档真实 Groth16 实测精确呈现了完整谱系拐点：
1. **零 DENY 削弱区（真实 UK MoJ `N=16, b=0` 四条历史）**：`DELTA-Freeze` 零初始化税且每步更快，取得 **`1.46×–1.53×`**（含初始 **`1.29×–1.36×`**）加速，全面优于 `DELTA-Lock`（`1.27×–1.36×` / `1.06×–1.22×`），第 1 步即净省时。
2. **低未锁风险 DENY 变动区（`synth_N64_Q2`，`1/34` 步省 FULL）**：`DELTA-Freeze` 取得 **`2.99×`**（含初始 **`2.82×`**），比 `DELTA-Lock`（`2.32×`）快 `22.3%`，因为省去 8 次 `Cert₂` 与 22 次 `Light` 的 $R_{\mathrm{aux}}$ 代价远超 1 次 `FULL` 节省。
3. **实测临界拐点（`synth_N256_Q2`，`3/31 = 9.7%` 步省 FULL）**：`DELTA-Freeze`（`211.84 s`, `3.40×`）与 `DELTA-Lock`（`213.45 s`, `3.37×`）相差不足 `0.8%`，实测与解析公式精确吻合。
4. **高未锁风险 DENY 变动区（`synth_N256_high_deny_churn`，`12/32 = 37.5%` 步省 FULL）**：`DELTA-Lock` 将 FULL 回退从 `14` 次压降至 `2` 次（降 `7×`），耗时 **`155.27 s`**（相对 Pure FULL 达 **`4.49×`**，含初始 **`4.01×`**），以 **`2.23×`（降幅 `55.2%`）** 压倒性反超 `DELTA-Freeze`（`346.27 s`）！

**局限说明**：每组 M6 端到端对照在同批次单遍固定顺序下运行，未监测瞬时主频与温度；`synth_N256_high_deny_churn` 为受控高未锁 DENY 变动负载，用于标定两种状态抽象之间的拐点，不宣称代表特定生产云的变动频率。
