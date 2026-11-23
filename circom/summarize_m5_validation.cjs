'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const M = require('./fw_m4_measure.cjs');
const { ROOT } = require('./run_m5_validation.cjs');
const read = file => JSON.parse(fs.readFileSync(path.join(ROOT, file)));
const median = values => M.stats(values).p50;
function range(values) { return { values, median: median(values), min: Math.min(...values), max: Math.max(...values) }; }
// An exact two-sided sign test uses complete repeated traces as its units.
// With three non-tied pairs the minimum two-sided p-value is 0.25; no smaller
// value is manufactured by counting individual updates as independent samples.
function signTest(differences) {
  const nonzero = differences.filter(x => x !== 0), n = nonzero.length;
  if (!n) return { n: 0, ties: differences.length, p_two_sided: 1 };
  const positive = nonzero.filter(x => x > 0).length, k = Math.min(positive, n - positive);
  let term = 1, tail = 1;
  for (let i = 1; i <= k; i++) { term *= (n - i + 1) / i; tail += term; }
  return { n, ties: differences.length - n, positive, negative: n - positive,
    p_two_sided: Math.min(1, 2 * tail / 2 ** n) };
}
function main() {
  const manifest = read('manifest.json'), verification = read('verification.json');
  assert(verification.complete && verification.run_count === manifest.schedule.length);
  const runs = manifest.schedule.map(item => read(`runs/${item.id}.json`));
  assert(runs.every(run => run.complete));
  const summaries = [], paired = [];
  for (const n of [64, 256]) {
    for (const architecture of manifest.scale_architectures[n]) {
      const selected = runs.filter(run => run.n === n && run.architecture === architecture).sort((a, b) => a.repeat - b.repeat);
      assert.equal(selected.length, manifest.repetitions);
      assert(selected.every(run => JSON.stringify(run.counts) === JSON.stringify(selected[0].counts)));
      summaries.push({ n, architecture, repeats: selected.length, counts: selected[0].counts,
        update_total_seconds: range(selected.map(run => run.summary.total_ms.sum / 1000)),
        bootstrap_seconds: range(selected.map(run => ['envelope_ms', 'witness_ms', 'prove_ms', 'verify_ms'].reduce((s, k) => s + run.bootstrap[k], 0) / 1000)),
        run_ids: selected.map(run => run.id) });
    }
    const comparisons = [['pure_full', 'strong_light_full'], ['pure_full', 'strong_light_cert2_full'],
      ['strong_light_full', 'strong_light_cert2_full']];
    if (n === 64) comparisons.push(['strong_light_full', 'strong_light_cert4_full'], ['strong_light_cert4_full', 'strong_light_cert2_full']);
    for (const [baseline, target] of comparisons) {
      const rows = [];
      for (let repeat = 1; repeat <= manifest.repetitions; repeat++) {
        const b = runs.find(run => run.n === n && run.repeat === repeat && run.architecture === baseline);
        const t = runs.find(run => run.n === n && run.repeat === repeat && run.architecture === target);
        rows.push({ repeat, baseline_seconds: b.summary.total_ms.sum / 1000,
          target_seconds: t.summary.total_ms.sum / 1000, speedup: b.summary.total_ms.sum / t.summary.total_ms.sum,
          saved_seconds: (b.summary.total_ms.sum - t.summary.total_ms.sum) / 1000 });
      }
      paired.push({ n, baseline, target, pairs: rows, speedup: range(rows.map(row => row.speedup)),
        saved_seconds: range(rows.map(row => row.saved_seconds)), sign_test: signTest(rows.map(row => row.saved_seconds)) });
    }
  }
  const report = { complete: true, generated_utc: new Date().toISOString(), repetitions: manifest.repetitions,
    runs: runs.length, verified_proofs: verification.proofs, summaries, paired_comparisons: paired,
    limitations: ['合成轨迹；每种架构仅三轮，不能视为生产工作负载的总体推断。',
      '配对单位为整条轨迹；三对观测的双侧精确符号检验最小 p 值为 0.25，不能声称统计显著。',
      '执行顺序调整，N=256 的三个顺序位置均衡；未监测温度和瞬时频率。',
      '本批次与 M4 单次结果分开，不将旧数据拼入新样本。',
      'N=256 未测量 Cert4 路线；该规模的结论限于登记的三个核心架构。',
      '更新总耗时排除资产载入、初始证明、签名生成和证据文件写出，初始证明另列。'] };
  M.writeJson(path.join(ROOT, 'report.json'), report);
  const f = x => x.toFixed(2), labels = { pure_full: '纯查表 FULL', strong_light_full: '强 Light＋FULL',
    strong_light_cert2_full: '强 Light＋Cert₂＋FULL', strong_light_cert4_full: '强 Light＋Cert₄＋FULL' };
  const lines = ['# M5 重复测量与 N=256 完整轨迹', '',
    `完成 ${report.runs} 次完整重放；${verification.proofs} 份保存证明、快照签名和锚点链通过独立复验。`, '',
    '同一规模、同一轮的所有架构共享配置盐、配置根与岗位策略；辅助锁随机源单独维护。固定 4 workers、CPU 亲和性 21760。新批次保存独立原始数据。', '',
    '## 三轮总耗时', '', '| N | 架构 | Light / Cert / FULL | 第1轮/秒 | 第2轮/秒 | 第3轮/秒 | 中位数/秒 |',
    '| --- | --- | --- | --- | --- | --- | --- |',
    ...summaries.map(x => `| ${x.n} | ${labels[x.architecture]} | ${x.counts.strong || 0} / ${x.counts.cert || 0} / ${(x.counts.pure_lookup || x.counts.ckpt_lookup || 0)} | ${x.update_total_seconds.values.map(f).join(' | ')} | ${f(x.update_total_seconds.median)} |`), '',
    '## 逐轮配对加速比', '', '| N | 对照 → 目标 | 第1轮 | 第2轮 | 第3轮 | 中位数 | 双侧符号检验 p |',
    '| --- | --- | --- | --- | --- | --- | --- |',
    ...paired.map(x => `| ${x.n} | ${labels[x.baseline]} → ${labels[x.target]} | ${x.speedup.values.map(v => f(v) + '×').join(' | ')} | ${f(x.speedup.median)}× | ${x.sign_test.p_two_sided} |`), '',
    '加速比按同一轮的整条轨迹总耗时相除；未将不同更新步骤当作独立样本扩大样本量。中位数与范围描述本批次测量稳定性，不能代替统计显著性或跨负载泛化。', '',
    '## 范围与复现', '', ...report.limitations.map(x => '- ' + x), '',
    'manifest.json 固定执行计划、源代码与参数哈希；runs/ 保留逐步计时；proofs/ 与 authorities/ 保留独立复验证据。', '',
    '运行顺序：run_m5_validation.cjs --dry → 固定 CPU 环境后运行 run_m5_validation.cjs → verify_m5_validation.cjs → summarize_m5_validation.cjs。', ''];
  fs.writeFileSync(path.join(ROOT, 'M5_results.md'), lines.join('\n'));
  console.log(JSON.stringify({ complete: true, runs: report.runs, proofs: report.verified_proofs, summaries, paired_comparisons: paired }, null, 2));
}
if (require.main === module) { try { main(); process.exit(0); } catch (error) { console.error(error); process.exit(1); } }
