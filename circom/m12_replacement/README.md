# 单叶替换覆盖实验

本目录扩展现有 Circom/Groth16 研究原型。源文件 fw_replace1_N128_Q2_k4.circom 固定 128 槽位、2 个禁止盒、最多 4 个活动编辑。替换覆盖针对旧 DENY 与每个禁止盒的整个交集。电路在最终配置根上认证另一条严格早于旧位置的 DENY。普通 Freeze 与 Lock 仍使用原有六个电路。

## 核验已经生成的证明

将本目录放入项目的 circom/m12_replacement。以仓库提交 ec3202d996322bb274d05d2473e97ba76f25c4e9 的源代码和锁定的 npm 依赖为基准。从仓库根目录执行。核验已有证明只需要验证密钥和原始轨迹。

```powershell
$env:M12_OUT = (Resolve-Path 'evidence/results').Path
$env:M12_VK_DIR = (Resolve-Path 'evidence/vks').Path
node circom/m12_replacement/verify.cjs
python -B circom/m12_replacement/summarize.py $env:M12_OUT
```

verify.cjs 逐轮从原始规则表重新构造配置承诺和签名快照，逐机制检查作用域、政策、前锚点、版本和验证密钥，并重新验证全部 Groth16 证明。原始输入摘要位于 manifest.json。对比旧电路可核查仓库 PRODUCTION_R1CS_VK_DIGESTS.json。独立核验成功后会在结果目录写入 independent-verification.json。

## 从头重跑

在具有对应运行环境的 Windows 主机安装项目锁定的 npm 依赖。准备旧的六种 N=128 电路产物和 pot17_research_final.ptau。将以下示例路径替换为本机绝对路径。正式回放沿用原仓库基准的 CPU、Node 版本、4 个工作线程和亲和性设置。复核证明与重新统计可以使用其他主机。

```powershell
$env:ZKFW_BUILD_N128 = (Resolve-Path '../zk-firewall-audit/circom/build_n128').Path
$env:M12_PTAU = (Resolve-Path '../work/jisa-v7-final/build/pot17_research_final.ptau').Path
$env:M12_BUILD = Join-Path $PWD 'm12-build'
$env:M12_OUT = Join-Path $PWD 'm12-results'
$env:ZKFW_WORKERS = '4'
$env:ZKFW_AFFINITY = '21760'
(Get-Process -Id $PID).ProcessorAffinity = [IntPtr]21760

python -B circom/m12_replacement/geometry.py $env:M12_OUT
node circom/m12_replacement/build.cjs $env:M12_BUILD $env:M12_PTAU
node circom/m12_replacement/test_witnesses.cjs $env:M12_BUILD
node circom/m12_replacement/checks.cjs
node --max-old-space-size=8192 circom/m12_replacement/run.cjs
node circom/m12_replacement/verify.cjs
python -B circom/m12_replacement/summarize.py $env:M12_OUT
```

每个命令应正常退出再执行下一步。对一组新测量使用新的结果目录。中断后同一目录可重跑，完整回放以 33 步的 runs 文件为完成标志。固定测试种子用于复现相同的快照链，Groth16 生成证明时仍使用运行时随机性。每轮对三种机制使用同一条快照链，Lock 维护自己的辅助根。

## 文件说明

| 文件或目录 | 内容 |
| --- | --- |
| proofs、runs | 每个版本的证明与签名、启动和更新的逐阶段时间。初始化为 v00。 |
| geometry.json | 逐版本明文安全性、变化槽位和单叶可行性，含实际候选槽位。 |
| tests | 正负例判定、目标 R1CS 摘要和正例证明。检查器为诊断信号建立到正式电路的映射，合法样本还需与正式见证字节一致。 |
| manifest.json、micro.json | 环境、输入及电路摘要，三种局部电路各五次微基准的原值。 |
| version-timings.csv、grouped-timings.csv | 逐版本原值、按轮次和更新类别归集的毫秒数。 |
| paired-comparisons.csv、summary.json、micro-summary.csv | 同轮比值与差值、轨迹结果及电路开销汇总。 |

参考串、验证密钥和测量均面向研究基准。正式负例检查针对与生产规格源码一致的优化 R1CS。用于计算测试候选见证的观察器仅供约束检查，正式证明始终使用标准编译产物。
