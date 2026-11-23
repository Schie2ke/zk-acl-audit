'use strict';
// Publication-view edits only. Original timings and report.json are unchanged.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const M = require('./fw_m4_measure.cjs');
const { ROOT } = require('./run_m5_validation.cjs');
const read = file => JSON.parse(fs.readFileSync(path.join(ROOT, file)));
async function main() {
  const report = read('report.json'), primary = read('verification.json'), post = read('trace_root_verification.json');
  assert(report.complete && primary.complete && post.complete);
  assert.equal(report.runs, 21); assert.equal(primary.proofs, 708);
  assert.equal(post.root_checks, primary.proofs); assert.equal(post.canonical_policy_checks, primary.proofs);
  assert.equal(post.source_step_checks, 687); assert.equal(post.artifact_verification.files, 36);
  assert(post.snapshot_envelopes_rechecked_with_current_authority);
  assert.equal(post.proof_directory_audit.unreferenced_count, 0);
  assert.equal(post.proof_directory_audit.unexpected_entries.length, 0);
  const labels = { pure_full: '纯查表 FULL', strong_light_full: '强 Light＋FULL',
    strong_light_cert2_full: '强 Light＋Cert₂＋FULL', strong_light_cert4_full: '强 Light＋Cert₄＋FULL' };
  const f = x => x.toFixed(2);
  const reportFile = path.join(ROOT, 'M5_results.md');
  let base = fs.readFileSync(reportFile, 'utf8').split('\n## 发布补充\n')[0];
  base = base.replaceAll('岗位策略', '禁行策略');
  base = base.replace('运行顺序：run_m5_validation.cjs --dry → 固定 CPU 环境后运行 run_m5_validation.cjs → verify_m5_validation.cjs → summarize_m5_validation.cjs。',
    '复现命令与计时口径见 M5_REPRODUCTION.md；主复验与后置语义／参数核验均需通过。');
  const lines = ['', '## 发布补充', '', '### 初始证明另列', '',
    '以下为初始证明流水线耗时，包含签名检查、见证、证明与验证，未计入上述更新总耗时；初始配置准备没有计时。资产载入排除在计时外，M5 未逐次输出其耗时。', '',
    '| N | 架构 | 初始证明中位数/秒 | 最小–最大/秒 |', '| --- | --- | --- | --- |',
    ...report.summaries.map(x => `| ${x.n} | ${labels[x.architecture]} | ${f(x.bootstrap_seconds.median)} | ${f(x.bootstrap_seconds.min)}–${f(x.bootstrap_seconds.max)} |`), '',
    '### 多 agent 审查与后置复核', '',
    `三个 agent 分别完成统计审查、证明证据审查、方法与报告边界审查。主复验接受 ${primary.proofs} 份保存证明及其签名与锚点链；后置检查将同一批文件的 SHA 绑定到主复验结果。`, '',
    `后置核验核对 ${post.root_checks} 个规范配置根和 ${post.canonical_policy_checks} 个策略公开量、${post.source_step_checks} 个原始更新步骤，以及 ${post.artifact_verification.files} 个登记参数文件的体积与 SHA-256。各运行的当前 PEM 公钥下重新检查快照签名和连续锚点。证明目录未引用文件数为 ${post.proof_directory_audit.unreferenced_count}。`, '',
    '后置核验还重算实际模式和 FULL 原因的直方图；原因标签未独立重跑路由求解器。参数哈希说明核验时与登记产物一致，不代表持续监控期间所有文件访问。信任公钥来自本地实验文件，不能表述为已完成真实生产控制器的身份认证。', '',
    '### 结论的准确范围', '',
    '三轮均重复同一条合成安全更新轨迹，在同一长进程中复用电路缓存。它们用于描述本负载的重复计时，不是三个独立抽样的生产工作负载。符号检验还依赖符号观测的独立性等条件；三轮不能支持统计显著性的断言，也不能从未显著推出方案等效。', '',
    'N=64 为 34 步，N=256 为 31 步，操作组合、禁行区域和 FULL 容量同时不同。各规模内的逐轮配对比较成立；跨规模耗时或加速比变化不能单独归因于 N。N=64 的顺序并非完全平衡，N=256 只平衡顺序位置，没有消除全部前序效应。', '',
    'Cert₂／Cert₄ 的 k_max 是增量编辑槽上限，同时关联不同的辅助更新容量；它们与 FULL 的风险池容量 K_cov=12/28 不同。N=64 的 Cert₄ 三轮均慢于强 Light 对照；N=256 没有登记 Cert₄，不能宣称 Cert₂ 全局最优。', '',
    '本批次只覆盖已导出的安全更新轨迹，不能扩展成含不安全快照、断点恢复的全部生产生命周期验证。协议原型使用 TCP/UDP、Q=2、b=2。M4 的历史正／负向检查未计入 M5 的新验收数量。', '',
    '冻结的登记和汇总代码保持原始字节，本文仅作术语、计时范围和审查说明的编辑性补充。详细方法见 M5_methods_and_limits.md，统计设计审查见 M5_statistics_audit.md。', ''];
  fs.writeFileSync(reportFile, base.trimEnd() + '\n' + lines.join('\n'));
  const files = ['manifest.json', 'report.json', 'verification.json', 'trace_root_verification.json', 'M5_results.md'];
  const finalHashes = {};
  for (const file of files) finalHashes[file] = await M.sha256(path.join(ROOT, file));
  M.writeJson(path.join(ROOT, 'release_verification.json'), { complete: true, created_utc: new Date().toISOString(),
    runs: report.runs, proofs: primary.proofs, root_checks: post.root_checks, parameter_files: post.artifact_verification.files,
    unreferenced_proof_files: post.proof_directory_audit.unreferenced_count,
    raw_numeric_report_modified: false, report_view_formatter_sha256: await M.sha256(__filename), files_sha256: finalHashes,
    review_documents: ['M5_statistics_audit.md', 'M5_methods_and_limits.md', 'M5_REPRODUCTION.md'] });
  console.log(JSON.stringify({ complete: true, runs: report.runs, proofs: primary.proofs, parameter_files: post.artifact_verification.files }));
}
main().then(() => process.exit(0)).catch(error => { console.error(error); process.exit(1); });
