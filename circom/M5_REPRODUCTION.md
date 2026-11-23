# M5 重复测量与完整轨迹复现说明

本批次的登记方案见 `M5_PLAN.md`，方法和解释边界见 `M5_methods_and_limits.md`，统计审查见 `M5_statistics_audit.md`。计划为 21 次完整轨迹重放、708 份包含初始证明的证据；实际验收数量只由最终核验 JSON 确定。

## 结果与证据入口

- `m5_validation_20261122/M5_results.md`：最终结果视图。
- `report.json`：逐轮总耗时、逐轮配对比值、中位数、范围及符号检验。
- `manifest.json`：运行计划、源代码哈希、36 个参数文件的哈希与体积、运行环境。
- `runs/`：每次完成重放的逐步计时和证明关联；不得将 `.partial.json` 当作完成结果。
- `proofs/`：证明、公开量和签名快照；`authorities/`：各运行的独立公钥文件。
- `verification.json`：重新执行 Groth16、签名、公开量和锚点链核验的结果。
- `trace_root_verification.json`：固定原始轨迹与策略、按登记种子复算配置根、操作及模式计数重算、当前公钥下的快照链复验、参数哈希和未引用文件审计。

`report.json` 中 `summaries[].bootstrap_seconds` 单列初始证明流水线计时；初始配置准备没有计时。资产载入被排除在更新计时之外，M5 未将其 `loadMs` 逐次输出。登记计划中“资产载入另列”的措辞以本说明和方法审查的实际记录说明为准，不补造缺失计时。

## 重新核验原证据

设置 `ZKFW_NODE_MODULES` 指向所需 npm 依赖目录；默认位置是相邻的 `issuer-hiding-recruitment/node_modules`。版本由登记清单的 environment 和编译清单定位。维持归档目录结构后运行：

```powershell
node --max-old-space-size=8192 verify_m5_validation.cjs
node --max-old-space-size=8192 verify_m5_trace_roots.cjs
node --max-old-space-size=8192 summarize_m5_validation.cjs
node format_m5_report.cjs
```

第一条命令只需归档中的冻结源码、输入轨迹、验证密钥、公钥与证明证据。第二条命令还会完整校验本机登记的 `.r1cs`、`.wasm`、`.zkey` 和验证密钥，因此需要原始参数文件全部存在。最终核验记录保留每项体积、SHA-256 和检查结果。

交付包排除大型可再生产物 `.r1cs`、`.wasm`、`.zkey`、`.sym`、`.ptau` 和已安装依赖；保留原始验证密钥及参数哈希。重新执行 setup 可能生成新的密钥，不能将新验证密钥用于旧证明，也不能默认新文件与登记哈希相同。重新编译／setup 应在独立目录或批次内进行。

## 重新运行计时

冻结的计时程序为这台机器登记了四个 worker 和 CPU 亲和性 21760。原始数据已经存在时，该程序会跳过完成的运行，不会自动生成另一组独立重复。若需要新实验，应另建批次和重新登记，保留本批次原始文件及源码。

本机原登记测量命令为：

```powershell
node run_m5_validation.cjs --dry
$validationProcess = [System.Diagnostics.Process]::GetCurrentProcess()
$validationProcess.ProcessorAffinity = [IntPtr]21760
$env:ZKFW_AFFINITY = '21760'
$env:ZKFW_WORKERS = '4'
node --max-old-space-size=8192 run_m5_validation.cjs
```

改变硬件、亲和性、worker 数、轨迹或源代码应作为新条件登记，不能拼入现有三轮样本。

## 阅读结果时的边界

计时指标是配置准备、签名检查、见证、证明与验证的更新流水线累计耗时。它不包含全部启动、网络、签名生成或落盘延迟。N=64 使用 34 步轨迹，N=256 使用另一条 31 步轨迹，比较应先在各规模内部配对。

三轮是同一合成安全更新负载的重复计时，不能当作三个独立生产工作负载，或把每步更新当作独立样本扩大样本量。加速比汇总取逐轮配对比值的中位数，不是两个耗时中位数相除。三轮不能凭所报告的符号检验声称统计显著；未显著也不证明等效。

Cert₂／Cert₄ 指增量编辑槽上限 `k_max=2/4`，同时对应不同辅助更新上限；FULL 风险池容量另为 `K_cov=12/28`。N=256 未登记 Cert₄。本原型使用 TCP/UDP、Q=2、覆盖树深度 b=2；这些实验不是对全部平台、协议或生产生命周期的认证。

最终 Markdown 可作术语和口径校订，冻结的登记脚本保持原始字节以便哈希复验。重新运行冻结汇总脚本会重建原始视图；方法和审查说明记录这些编辑性校订的依据。性能数字始终来自未改动的原始计时与 JSON 汇总。
