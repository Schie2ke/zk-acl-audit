'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const M = require('./fw_m4_measure.cjs');
const { architectures } = require('./run_m4_experiments.cjs');
const R = path.join(__dirname, 'm4_results');
const read = file => JSON.parse(fs.readFileSync(path.join(R, file)));
const sum = rows => rows.reduce((v, row) => v + row.total_ms, 0);
async function main() {
  const micros = read('microbenchmarks.json');
  const correctness = read('correctness.json'), inheritance = read('inheritance_negative.json');
  const lookupLock = read('lookup_lock_negative.json');
  const correctness256 = read('correctness_N256.json');
  const evidenceVerification = read('evidence_verification.json');
  assert(correctness.complete && correctness256.complete && inheritance.complete && lookupLock.rejected && evidenceVerification.complete);
  const verifiedEvidence = new Set(evidenceVerification.records.map(x => x.file));
  const traces = architectures.map(a => read(`trace_${a}.json`));
  for (const t of traces) {
    assert(t.complete && t.rows.length === 34 && t.rows.every(r => r.verified));
    assert(Math.abs(t.summary.total_ms.sum - sum(t.rows)) < 1e-6);
    for (const row of [...t.rows, t.bootstrap]) {
      const proof = read(row.proof_evidence_file);
      assert(proof.proof && proof.publicSignals && proof.circuit);
      assert(verifiedEvidence.has(path.basename(row.proof_evidence_file)));
    }
  }
  const baseline = sum(traces.find(t => t.architecture === 'pure_full').rows);
  const checkpoint = sum(traces.find(t => t.architecture === 'checkpoint_full').rows);
  const strong = sum(traces.find(t => t.architecture === 'strong_light_full').rows);
  const comparisons = traces.map(t => ({ architecture: t.architecture, counts: t.counts,
    update_total_ms: sum(t.rows), update_total_with_bootstrap_ms: sum(t.rows) +
      ['witness_ms', 'prove_ms', 'verify_ms', 'envelope_ms'].reduce((n, k) => n + t.bootstrap[k], 0),
    p50_ms: t.summary.total_ms.p50, p95_ms: t.summary.total_ms.p95,
    speedup_vs_pure_lookup_full: baseline / sum(t.rows),
    speedup_vs_checkpoint_lookup_full: checkpoint / sum(t.rows),
    speedup_vs_strong_light_full: strong / sum(t.rows) }));
  const artifactHashes = {};
  for (const name of new Set(micros.records.map(r => r.circuit))) {
    const files = M.artifacts(name);
    artifactHashes[name] = {};
    for (const type of ['r1cs', 'wasm', 'zkey', 'vk']) artifactHashes[name][`${type}_sha256`] = await M.sha256(files[type]);
  }
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, 'build_manifest.json')));
  const report = { complete: micros.complete && traces.every(t => t.complete),
    created_utc: new Date().toISOString(), micro: micros, comparisons, correctness, correctness_N256: correctness256,
    inheritance, lookup_lock_negative: lookupLock, evidence_verification: evidenceVerification,
    environment: read('environment.json'), artifact_hashes: artifactHashes, build_manifest: manifest,
    caveats: [
      'Only synthetic traces; no claim of production workload representativeness.',
      'N64 trace replay has one measured run per architecture; microbenchmarks have 5 measured runs after 1 excluded warmup.',
      'Original N64 trace has no additional Strong-Light hits; inherited-ALLOW fixture measured separately.',
      'Original N64 updates all safe; unsafe proposals were filtered before this trace was exported.',
      'Asset load and initial bootstrap excluded from update totals and reported separately; bootstrap preparation is not timed.',
      'Proof evidence file output and witness-density scanning are outside the recorded timed regions.',
      'Fixed execution order; temperature and instantaneous clock not instrumented.',
      'Setup uses local research parameters; results do not establish a production trusted setup.',
      'N256 full lookup measured as a static microbenchmark, not an N256 end-to-end trace replay.',
    ] };
  M.writeJson(path.join(R, 'm4_report.json'), report);
  const fmt = x => x.toFixed(2), lines = [
    '# 防火墙 ZK 审计 M4 实测', '',
    '所有时间、体积和约束数均取自本次输出。Checkpoint 3 的旧计时未参与比较。', '',
    '纯查表 FULL 独立证明快照安全；检查点查表 FULL 还绑定后续增量证明所需的锁根。分别保留两个基线，避免把检查点维护成本混入纯 FULL 的最优成本。', '',
    '## 同一条 N=64、Q=2、34 步轨迹', '',
    '| 架构 | Light / Cert / FULL | 更新总耗时/秒 | 相对纯查表 FULL 加速 | 相对强 Light+FULL 加速 |',
    '| --- | --- | --- | --- | --- |',
    ...comparisons.map(x => `| ${x.architecture} | ${(x.counts.light || x.counts.strong || 0)} / ${x.counts.cert || 0} / ${(x.counts.pure_lookup || x.counts.ckpt_lookup || 0)} | ${fmt(x.update_total_ms / 1000)} | ${fmt(x.speedup_vs_pure_lookup_full)}× | ${fmt(x.speedup_vs_strong_light_full)}× |`), '',
    '总耗时含配置准备、快照签名检查、见证、证明与验证。资产载入及初始检查点另列；轨迹每架构实跑一遍，不能从单遍结果推断统计显著性。', '',
    '## 微基准', '',
    '每项排除一次预热，再实测五次。表内均为中位数；全部逐次数据与证明见 JSON。', '',
    '| 配置 | 约束数 | 域阶 | zkey/MiB | 见证/ms | 证明/ms | 验证/ms |',
    '| --- | --- | --- | --- | --- | --- | --- |',
    ...micros.records.map(x => `| ${x.id} | ${manifest.circuits[x.circuit].constraints} | ${x.domain} | ${fmt(x.zkey_bytes / 2 ** 20)} | ${fmt(x.summary.witness_ms.p50)} | ${fmt(x.summary.prove_ms.p50)} | ${fmt(x.summary.verify_ms.p50)} |`), '',
    '## 验证与解释边界', '',
    `通过 ${correctness.positive.length + correctness256.positive.length} 项正向 R1CS 检查（N=64：${correctness.positive.length}，N=256：${correctness256.positive.length}）；拒绝 ${correctness.negative.length} 项输入或见证攻击、${inheritance.records.length} 项绕过路由器的继承攻击、1 项重算辅助根后的未锁引用攻击和 ${correctness.verifier_negative.length} 项协议层攻击。独立复核 ${evidenceVerification.proofs} 份已保存证明及其快照签名。输入生成器拒绝与直接 R1CS 见证篡改的结果分开记录。`, '',
    '原始轨迹没有新增的继承命中，强 Light 与弱 Light 均为 23 步。不得将其成本差解释成命中率提高。继承样例单独证明“缩小范围且不提高优先级”可以走强 Light；提升优先级、扩大范围和新插入风险 ALLOW 均被拒绝。', '',
    ...report.caveats.map(x => `- ${x}`), '',
    '复现顺序：编译与 setup → run_m4_correctness.cjs → run_m4_inheritance_checks.cjs → run_m4_experiments.cjs --micro → run_m4_experiments.cjs → summarize_m4.cjs。计时环境使用 ZKFW_WORKERS=4，CPU 亲和性见 environment.json。', '',
    `完整性：${report.complete ? '完成' : '仍有缺失'}；缺失微基准参数：${micros.missing.join(', ') || '无'}。`, ''
  ];
  fs.writeFileSync(path.join(R, 'M4_results.md'), lines.join('\n'));
  console.log(JSON.stringify({ complete: report.complete, comparisons, microbenchmarks: micros.records.length }, null, 2));
}
main().then(() => process.exit(0)).catch(error => { console.error(error); process.exit(1); });
