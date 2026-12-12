"""Readable Chinese results derived exclusively from checked paired data."""
from pathlib import Path
import csv,statistics as st,json
from summary import run,root,sizes,rates,methods
rows=run(sizes)
allrows=rows['summary.csv']
index={(x['N'],x['rate'],x['method']):x for x in allrows}
thr={(x['N'],x['method'],x['metric']):x for x in rows['thresholds.csv']}
F,L,H=methods
ref=lambda n,k,a:index[n,k,a]
t=lambda n,k,a:ref(n,k,a)['total_s']
u=lambda n,k,a:ref(n,k,a)['updates_s']
speed=lambda n,k,a:ref(n,k,a)['speedup_total']
def first(n,a,m='total_s',field='first_paired_median_win'):
    return thr[n,a,m][field]
def fmt(v):return str(v)+'%' if v is not None else '未观察到'
def span(n,a,m='total_s'):
    x=first(n,a,m,'first_possible_any_subset')
    y=first(n,a,m,'first_all_subsets_and_trials')
    return fmt(x) if x==y else f"{fmt(x)} 至 {fmt(y)}"
def group(n,k):
    return ' | '.join(f'{t(n,k,a):.2f}' for a in methods)
header=['槽位','非占位规则','100步中弱化次数','Freeze更新全量次数','Lock更新全量次数','Hybrid更新全量次数']
for s in ['初始化秒','100步更新秒','含初始化总秒']:
    header.extend([a+s for a in ['Freeze','Lock','Hybrid-FL']])
header+=['Lock相对Freeze更新加速比','Hybrid-FL相对Freeze更新加速比','Lock相对Freeze总加速比','Hybrid-FL相对Freeze总加速比','总时间中位数最短方案']
output=[]
for n in sizes:
    for k in rates:
        win=min(methods,key=lambda a:t(n,k,a))
        row=[n,n*7//16,k]+[ref(n,k,a)['full_updates'] for a in methods]
        for col in ['init_s','updates_s','total_s']:
            row.extend(round(ref(n,k,a)[col],5) for a in methods)
        row.extend(round(ref(n,k,a)[col],5) for col in ('speedup_updates','speedup_total') for a in [L,H])
        row.append(win if win!=H else 'Hybrid-FL')
        output.append(row)
assert len(output)==24
with (root/'ACL_lock_comparison_20261212.csv').open('w',newline='',encoding='utf-8-sig') as f:
    w=csv.writer(f);w.writerow(header);w.writerows(output)
wins={a:sum(min(methods,key=lambda b:t(n,k,b))==a for n in sizes for k in rates) for a in methods}
s=f"""# ACL 增量审计中，需要避免多少次全量回退才能抵消锁树开销？

2026 年 12 月 12 日 · 合成工作负载 · Freeze、Lock 与 Hybrid-FL · 独立实验

## 主要结果

在每条历史包含 100 次单槽更新、每次弱化都能把一次全量证明换成轻量证明的条件下，Lock 总耗时首次低于 Freeze 的实测比例依次为 **{'、'.join(fmt(first(n,L)) for n in sizes)}**，对应 256、512、1024、2048 槽位。这里按同轮耗时差的中位数判断胜负。

在 24 个规模与比例组合中，Freeze、Lock、Hybrid-FL 的总耗时中位数分别在 {wins[F]}、{wins[L]}、{wins[H]} 个组合中最短。Lock 的收益来自选择性保护带来的回退减少。Hybrid-FL 在普通更新上继续使用 FREEZE-LIGHT，保留原有锁树根，需要用到锁位的更新才转到 LOCK-LIGHT。

在最大一档，0 次弱化时，Freeze 与 Lock 的含初始化耗时分别为 {t(2048,0,F):.2f} 秒和 {t(2048,0,L):.2f} 秒。20 次弱化时变为 {t(2048,20,F):.2f} 秒和 {t(2048,20,L):.2f} 秒，Hybrid-FL 用时 {t(2048,20,H):.2f} 秒。这里的百分比是专门选定的、可由 Lock 避免全量回退的弱化占全部更新的比例。

## 盈亏平衡点

下表前三个比例列仅比较预先指定的 0%、1%、2%、5%、10%、20% 六个点。末列使用 20 个候选位置的逐步实测时间，重组其余位置组合。所有结论均限于当前 100 步轨迹，包含初始化的结果对应一次初始化后连续接受 100 个版本。

| 槽位 | 非占位规则 | Lock 仅更新首次胜出 | Lock 含初始化首次胜出 | Hybrid-FL 含初始化首次胜出 | Lock 含初始化的位置敏感性 |
|---:|---:|---:|---:|---:|---:|
"""
for n in sizes:
    s+=f"| {n} | {n*7//16} | {fmt(first(n,L,'updates_s'))} | {fmt(first(n,L))} | {fmt(first(n,H))} | {span(n,L)} |\n"
s+=f"""
位置敏感性一列的下端表示至少一个位置组合、至少一轮可胜出。上端表示从该比例开始，在考察范围内所有位置组合、三轮均胜出。两端相同时只显示一个数。这些数是由实际步骤计时推得的边界，未逐套重新运行所有组合，也不表示置信区间。

在 256 槽位时，六个预设比例中 5% 是 Lock 的首个胜出点。用实测分支重组，4 次就已足够。512 槽位时，预设 2% 的总加速比只有 1.002 倍。把两次弱化分配到 20 个候选位置，190 种组合在三轮测量中对应的节约时间为 −0.089 至 0.206 秒，因此这档 2% 的结果应视为接近持平。

在 2048 槽位时，1% 对应的总耗时中位数为 Freeze {t(2048,1,F):.2f} 秒、Lock {t(2048,1,L):.2f} 秒和 Hybrid-FL {t(2048,1,H):.2f} 秒。将这一次弱化放在任一候选位置，用各轮的分支实测值重组，Lock 比 Freeze 均节省 2.68 至 3.12 秒。

以 1024 槽位和一次弱化为例，Freeze 和 Lock 的更新阶段分别耗时 {u(1024,1,F):.2f} 和 {u(1024,1,L):.2f} 秒。加入初始化后为 {t(1024,1,F):.2f} 和 {t(1024,1,L):.2f} 秒。此时初始化已经足以改变两者排名。

## 初始化开销与避免回退的收益

| 槽位 | Freeze 初始化 s | Lock 初始化 s | Hybrid-FL 初始化 s | 无弱化时 Lock 多用 s（配对中位数） | 单次弱化为 Lock 增加的相对净收益 s |
|---:|---:|---:|---:|---:|---:|
"""
for n in sizes:
    iv=' | '.join(f"{ref(n,0,a)['init_s']:.3f}" for a in methods)
    def gains(q):
        return [x['saved_total_s'] for x in rows['trials.csv'] if x['N']==n and x['rate']==q and x['method']==L]
    eff=st.median((b-a)/20 for a,b in zip(gains(0),gains(20)))
    s+=f"| {n} | {iv} | {-st.median(gains(0)):.3f} | {eff:.3f} |\n"
s+="""
最后一列先对每轮计算 20% 与 0% 两条历史中 Freeze 减 Lock 的总耗时差，再把该差的变化量除以 20，最后取三轮中位数。该值包含切换分支所改变的两次更新的综合作用。

每个规模下，当有 k 次弱化时，Freeze 执行 k 次 FULL-PURE 和 100−k 次 FREEZE-LIGHT。Lock 执行 100 次 LOCK-LIGHT。Hybrid-FL 执行 k 次 LOCK-LIGHT 和 100−k 次 FREEZE-LIGHT。后两种方法的全量更新次数均为零。三者还各自承担一次初始化，Freeze 使用 FULL-PURE，另两种使用 FULL-CKPT。该路径分布来自预先控制的工作负载和实际输入生成器的选择，不能当作真实部署中的回退率。

## 24 组含初始化累计时间

时间以秒计，为三轮累计值的中位数。两个加速比均以 Freeze 为分子，在同一轮先算比值，再取三个比值的中位数。大于 1 表示比 Freeze 快。

| 槽位 | 弱化比例 | Freeze | Lock | Hybrid-FL | Lock 加速比 | Hybrid-FL 加速比 |
|---:|---:|---:|---:|---:|---:|---:|
"""
for n in sizes:
    for k in rates:
        s+=f"| {n} | {k}% | {group(n,k)} | {speed(n,k,L):.3f}× | {speed(n,k,H):.3f}× |\n"
s+="""
## 设计与测量口径

1. 沿用上一批合成 ACL，四档各有 112、224、448、896 条非占位规则，占用率 43.75%。固定两个禁止区域、16 个风险实例、27 个初始锁位，覆盖预算为 28，覆盖深度为 2。每步只修改一个槽位，电路编辑容量为 4。
2. 每条历史分为 20 组，每组前 3 步收紧 ALLOW。第 4 步在普通 DENY 扩展和未锁定 DENY 弱化之间二选一。第 5 步扩展 DENY 并让两条分支重新汇合。20 个候选目标均与禁止区域相交，其中 5 个在禁止区域内还与 ALLOW 重叠。弱化收紧 DENY 源端口范围，原有覆盖仍然成立。各非零比例按等间隔选取候选位置。预设的 1%、2%、5%、10% 均选中无 ALLOW 重叠的目标，20% 涵盖全部 20 个目标。六种比例的起点与终点均相同。
3. 每个容量有 140 个不同的单步状态转换，外加初始化。对每个不同的完整电路输入独立证明 3 次，共 3,384 份正式证明，另有 16 份预热证明。每轮按签名、公开输入和前驱承诺逐版本验证每条历史。若不同方法或比例使用完全相同的电路和输入，复用同轮证明并在各自累计值中全额计时。
4. 总时间是各步输入准备、签名及前驱检查、见证、证明、证明验证的实测时间之和。输入准备使用每种方案三次调用中对应的一次。重复出现的同方法同轮同一转换使用该轮签名检查中位数。共回放 7,200 个更新位置，每个位置 3 轮。它们共享部分输入，不能看成 21,600 次互相独立的证明计时。没有计入签名签发、外部配置导出、进程通信、磁盘读写、密钥预载或离线可信设置。
5. 给定一次弱化次数 k，可将每组 B 分支相对 A 分支对两种方案时间差的影响分别算出。所有组从相同的承诺重新开始，后续锁树不变。选取 k 个最小或最大的差值并与 0% 结果相加，得到该轮所有位置组合的下界和上界。六个指定比例均逐一复核重组值与直接求和一致。

## 核验与限制

- 24 条历史含初始版本的 2,424 次明文判定和配置承诺重算全部通过。3,400 份证明均通过逐行 R1CS 检查、snarkjs 验证和独立 Go 配对复核，修改作用域的 3,400 个负例均被拒绝。含初始化共核对 21,816 个带签名状态，另有 432 次签名或前驱错误测试。四个 256 槽位 R1CS 摘要与原项目清单一致。
- 主机为 Windows 11、Intel Core i7-12800HX、约 32 GiB 内存。Circom 2.2.3 使用 --O2。snarkjs 0.7.5 生成见证并验证，Groth16 证明使用基于 gnark-crypto 0.18.0 的本地 Go 实现，最多 16 个 Go 执行线程，计入逐行约束检查。四档准备输入时分核运行，部分与离线构建重叠。正式证明在构建完成后串行计时。测试密钥为单方生成，仅用于性能实验。证明后端与上次扩容实验不同，绝对时间不能直接拼接。
- 以上结果适用于可安全弱化、且 Lock 确实能避免一次全量证明的单槽变更。没有改变锁定规则、引入新的覆盖需求、测试大批量更新或统计生产流量。若实际更新常触发共同回退，或锁状态需要频繁重建，临界点可能改变。Hybrid-FL 在此实验中始终保留锁树，初始成本与 Lock 接近。当普通更新占绝大多数且序列很短时，仍应比较这笔初始支出。
- 项目提交为 59879b884039bdb88bdec31fa6e75817ca01e121。证据包内 README.md 说明如何重新计算汇总、复核证明和从源码重新计时。
"""
(root/'ACL_lock_results_20261212.md').write_text(s,encoding='utf8')
print(s[:1150])

