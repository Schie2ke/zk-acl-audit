"""Read-only acceptance audit of the existing MoJ pilot artifacts.

Does not rerun, overwrite, or certify the existing scan. A full history scan is
still required when missing input revisions or per-rule provenance are found.
"""
from pathlib import Path
import hashlib
import json
import subprocess
from datetime import datetime, timezone

HERE = Path(__file__).resolve().parent
REPO = HERE / 'repo'

def git(*args):
    p = subprocess.run(['git', '-C', str(REPO), *args], capture_output=True, encoding='utf-8', errors='strict')
    if p.returncode:
        raise RuntimeError(p.stderr.strip())
    return p.stdout

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def line_of(source, text):
    return next((i for i, line in enumerate(source.splitlines(), 1) if text in line), None)

def main():
    head = git('rev-parse', 'HEAD').strip()
    shallow = git('rev-parse', '--is-shallow-repository').strip()
    origin = git('remote', 'get-url', 'origin').strip()
    history = git('rev-list', '--count', head).strip()
    module_commits = set(git('log', '--format=%H', head, '--', 'terraform/modules/vpc-nacls/').splitlines())
    dependency_paths = ['terraform/modules/vpc-nacls/', 'environments-networks/', 'terraform/environments/core-vpc/']
    candidates = git('log', '--full-history', '--reverse', '--format=%H', head, '--', *dependency_paths).splitlines()
    unique_candidates = list(dict.fromkeys(candidates))
    absent = [sha for sha in unique_candidates if sha not in module_commits]
    network_commits = list(dict.fromkeys(git('log', '--full-history', '--reverse', '--format=%H', head, '--', 'environments-networks/').splitlines()))
    examples = []
    # Audit examples establish omissions; this is not a substitute for a full
    # semantic classification of every candidate commit.
    for sha in reversed(network_commits):
        if sha in module_commits:
            continue
        names = git('diff-tree', '--root', '--no-commit-id', '--name-only', '-r', sha, '--', 'environments-networks/').splitlines()
        if not names:
            continue
        examples.append({'commit': sha, 'commit_date': git('show', '-s', '--format=%cI', sha).strip(),
                         'changed_network_input_files': names, 'present_in_module_only_scan': False})
        if len(examples) == 10:
            break
    policy = HERE / 'preregistered_policy.json'
    actual_policy = digest(policy)
    sidecar = (HERE / 'preregistered_policy.sha256').read_text(encoding='utf-8-sig').split()[0].lower()
    existing = json.loads((HERE / 'stageA_inventory_and_ledger.json').read_text(encoding='utf-8-sig'))
    scanner = (HERE / 'run_stageA_moj_audit.py').read_text(encoding='utf-8-sig')
    findings = [
      {'id':'POLICY_SIDECAR_MISMATCH','severity':'blocking_for_preregistration_acceptance',
       'actual_policy_sha256':actual_policy, 'sidecar_policy_sha256':sidecar,
       'matches':actual_policy == sidecar,
       'note':'Do not rewrite the policy or sidecar to conceal this mismatch; preserve both and establish registration chronology.'},
      {'id':'MODULE_ONLY_HISTORY_SCOPE','severity':'blocking_for_full_history_claim',
       'source_file':'run_stageA_moj_audit.py','source_line':line_of(scanner,'for l in git("log", "--reverse"'),
       'module_commits':len(module_commits),'candidate_dependency_commits':len(unique_candidates),
       'candidate_commits_absent_from_module_only_history':len(absent),
       'note':'The candidate set is a dependency-path superset and includes irrelevant/format commits. It must be filtered with a retained ledger, not treated as all semantic changes.'},
      {'id':'HEAD_INPUTS_USED_FOR_HISTORICAL_REPLAY','severity':'blocking_for_historical_input_fidelity',
       'source_file':'run_stageA_moj_audit.py','source_line':line_of(scanner,'vpc_cidr = head_envs[vpc_name]'),
       'additional_source_line':line_of(scanner,'st, err, tbls, _ = evaluate_commit_for_vpc(sha, vpc_name, vpc_cidr, [], [], head_cidr_map)'),
       'note':'Existing selected-scope replay feeds HEAD CIDRs and empty additional_vpcs/additional_cidrs into historical commits. Historical callers and JSON inputs must be read at each commit.'},
      {'id':'SELECTED_SCOPES_NOT_ALL_ENVIRONMENT_HISTORY','severity':'blocking_for_all_environment_distribution_claim',
       'source_file':'run_stageA_moj_audit.py','source_line':line_of(scanner,'target_scopes = ['),
       'existing_selected_scopes':list(existing.get('replay_summaries',{})),
       'note':'A representative list cannot establish which fully resolved environment has the richest semantic history across all environments.'},
      {'id':'PER_RULE_HISTORY_LEDGER_NOT_EXPORTED','severity':'blocking_for_zero_silent_drop_acceptance',
       'existing_output_top_level_keys':list(existing),
       'note':'Existing output exposes HEAD category counts and selected replay summaries, rather than one source/line/expression/commit/environment record for each raw rule and dynamic expansion across history.'},
      {'id':'STAGE_B_POLICY_SUBSET','severity':'scope_limitation',
       'note':'Existing Stage B proves P_admin_rdp with Q=4. The user requested the combined SSH/RDP ingress policy. Q=4 RDP proofs alone do not certify the full Q=8 combined statement.'}
    ]
    report = {'complete':True, 'audit_kind':'acceptance_scope_audit_not_full_scan',
      'generated_utc':datetime.now(timezone.utc).isoformat(),
      'source':{'repository_path':str(REPO),'origin':origin,'head_commit_sha':head,'shallow':shallow=='true','reachable_commits':int(history)},
      'existing_scan_claims_complete':existing.get('complete'),
      'full_stageA_acceptance_passed':False,'stageB_full_requested_policy_accepted':False,
      'dependency_candidate_scope':dependency_paths,
      'network_input_commit_count':len(network_commits),
      'network_input_omission_examples':examples,
      'example_limit':10,'findings':findings,
      'preserved_artifacts':{'scanner_sha256':digest(HERE/'run_stageA_moj_audit.py'),
        'existing_inventory_sha256':digest(HERE/'stageA_inventory_and_ledger.json'),
        'policy_sha256':actual_policy,'policy_sidecar_sha256':digest(HERE/'preregistered_policy.sha256')},
      'required_next_step':'Preserve the current artifacts as a limited pilot. Reconstruct all relevant historical module/caller/JSON input snapshots, export per-rule provenance and unsupported/unresolved records, rank all fully resolved ingress histories, and prove the requested combined policy at genuine N_fit.'}
    out = HERE/'stageA_acceptance_scope_audit.json'
    out.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    status = {'status':'source_available_existing_scan_needs_acceptance_remediation','complete':False,
      'repository':origin,'head_commit':head,'source_acquisition_complete':True,
      'history_scan_complete':False,'ledger_complete':False,'stageB_gate':False,
      'note':'Earlier acquisition attempts were unavailable in this child session, but a complete local clone subsequently appeared. This status supersedes the earlier source-blocked status; it does not certify the existing scan.',
      'acceptance_audit':'stageA_acceptance_scope_audit.json'}
    (HERE/'stageA_acquisition_status.json').write_text(json.dumps(status,indent=2),encoding='utf-8')
    print(json.dumps({'head':head,'module_commits':len(module_commits),'dependency_candidates':len(unique_candidates),
      'absent_candidates':len(absent),'policy_sidecar_matches':actual_policy==sidecar,
      'acceptance_passed':False,'audit_file':str(out)}))

if __name__ == '__main__':
    main()
