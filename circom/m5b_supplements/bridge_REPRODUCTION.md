# 固定 K_cov=12 的 N 桥接：已准备，未计时

本子任务已经完成两个隔离 N=256 电路的 O2 编译与 Groth16 setup，并准备了同批 N=64／N=256 的四组固定静态夹具。依照父任务的单一计时队列要求，本 agent **没有运行任何 Groth16 计时证明**，没有生成微基准时间或声称新证明验收完成。

## 当前可执行入口

使用 `circom/m5b_supplements/bridge_agent_runner.cjs`。在准备进程运行期间，根目录的 `run_m5b_bridge_micro.cjs` 被另一写入者替换；本 agent 没有覆盖那份并行修改，完整的隔离实现另存于上述唯一入口。

准备产物均位于 `m5b_supplements/build_bridge/`，构建清单为 `bridge_build_manifest.json`，未写入旧 `build_manifest.json` 或旧 keys。

| 新电路 | 约束数 | 证明域 | zkey 字节数 |
| --- | ---: | ---: | ---: |
| fw_full_pure_lookup_N256_Q2_b2_K12 | 538620 | 1048576 | 421966796 |
| fw_full_ckpt_lookup_N256_Q2_b2_K12 | 686908 | 1048576 | 558086336 |

数字来自实际编译输出与二进制头／文件体积核对；两者使用既有 power20 研究参数。源模板只读，新增 wrapper 位于 `bridge_wrappers/`。

## 夹具与控制条件

取 `trace_N64_Q2.json` 的初始 64 槽配置，不改变活动规则、策略或原始槽位；N=256 只追加 192 个规范 DUMMY 槽。四组均为 24 条活动规则、4 个风险实例，固定 Q=2、b=2、K_cov=12。配置随机种子为 551212，辅助锁随机种子为 651212；四组前 64 个配置盐哈希一致。确切源文件、策略与盐哈希见 `bridge_fixture_description.json`。

测量包括同一批次的 N64 pure／ckpt 与 N256 pure／ckpt 四组，每组排除一次预热后实测五次。包括预热在内，计划保存 24 份证明及签名；这是计划数量，实际验收以运行后核验输出为准。每项时间来自新运行，不导入旧 M4／M5A 计时。

## 后续命令（由父任务统一队列执行）

在 `circom/` 目录固定资源后运行：

```powershell
$bridgeProcess = [System.Diagnostics.Process]::GetCurrentProcess()
$bridgeProcess.ProcessorAffinity = [IntPtr]21760
$env:ZKFW_WORKERS = '4'
$env:ZKFW_AFFINITY = '21760'
node --max-old-space-size=8192 m5b_supplements/bridge_agent_runner.cjs --measure --self-contained
node --max-old-space-size=8192 m5b_supplements/bridge_agent_runner.cjs --verify
```

`--self-contained` 使用桥接入口内的本地证明适配器，避免依赖尚未就绪的公共模块；若父任务已提供并确认相同 ABI 的 `m5b_common.cjs`，可省略该参数。两种模式都只写新输出，不改冻结结果。独立公钥文件在 `authorities/`，不保存私钥。

所有新证明（含预热）都进入 `bridge_evidence_index.json`。独立 `--verify` 从源轨迹和种子重算四个静态夹具的公开量，重新执行 Groth16、签名与公开量核对，并核查桥接命名空间中未引用证明数为 0，输出 `bridge_evidence_verification.json`。父任务仍须将这些证明纳入覆盖 M5B 与 MoJ Stage B 全部命名空间的总复验。

预期性能输出为 `n256_k12_bridge_micro.json`，含逐次 witness／prove／verify／签名检查时间、总耗时中位数和参数规模。当前尚不存在实际完成的性能输出，不得以准备数据填表。

## 解释边界

这是受控 N 单因素夹具，不是把真实 ACL 人为膨胀到 N=256。真实 MoJ 表容量仍应单独按最小匹配 N_fit 选择。旧 N256 K28 实验使用不同的活动规则夹具，不能仅由它与本桥接的时间差推断纯 K_cov 效应。

`bridge_freeze_integrity.json` 记录准备结束时对父任务登记的 1096 个冻结文件的核查，全部未变。它只代表该检查时刻，不代替父任务最终冻结验收。
