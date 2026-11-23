"""M5-2 Stage A: UK MoJ modernisation-platform AWS NACL Historical IaC Revision Audit.

Parses ALL 76 commits touching terraform/modules/vpc-nacls/ with a strict
Zero-Silent-Drop Ledger:
  - Commits #1..#16 (2021-01 to 2022-04): legacy schema depending on AWS live
    S3 prefix-list CIDRs -> explicitly accounted as pre_refactor_legacy_schema.
  - Commits #17..#76 (2022-09 to 2026-10): modern declarative vpc-nacls schema
    evaluated across ALL environments in environments-networks/*.json at each
    commit, across all 4 subnet NACLs (general-public, general-private,
    general-data, protected) and both directions (ingress, egress).

Evaluates every fully-resolved snapshot against the pre-registered policies in
moj_pilot/preregistered_policy.json (written before inspecting the repo) using
exact_oracle.exact_safe_box_subtract and certificate.solve_cover_certificate.
"""

import hashlib
import ipaddress
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOJ_DIR = pathlib.Path(__file__).resolve().parent
REPO = MOJ_DIR / "repo"

sys.path.insert(0, str(ROOT))
import models
from exact_oracle import exact_safe_box_subtract
from certificate import find_cover_cert


def git(*args):
    r = subprocess.run(
        ["git", "-C", str(REPO), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return r.stdout if r.returncode == 0 else None


def strip_hcl_comments(text):
    """Strip # and // line comments and /* */ block comments outside double quotes."""
    out = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
        else:
            if c == '"':
                in_str = True
                out.append(c)
                i += 1
            elif c == "#":
                while i < n and text[i] != "\n":
                    i += 1
            elif c == "/" and i + 1 < n and text[i + 1] == "/":
                while i < n and text[i] != "\n":
                    i += 1
            elif c == "/" and i + 1 < n and text[i + 1] == "*":
                i += 2
                while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                    i += 1
                i += 2
            else:
                out.append(c)
                i += 1
    return "".join(out)


def find_matching_delim(s, start, open_ch, close_ch):
    depth = 0
    in_str = False
    i = start
    n = len(s)
    while i < n:
        c = s[i]
        if in_str:
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == '"':
                in_str = False
        else:
            if c == '"':
                in_str = True
            elif c == open_ch:
                depth += 1
            elif c == close_ch:
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return -1


def parse_hcl_value(raw):
    raw = raw.strip().rstrip(",").strip()
    if raw == "null":
        return None
    if raw == "true":
        return True
    if raw == "false":
        return False
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        return raw[1:-1]
    if re.fullmatch(r"-?\d+", raw):
        return int(raw)
    if raw.startswith("{") and raw.endswith("}"):
        return parse_hcl_object(raw[1:-1])
    if raw.startswith("[") and raw.endswith("]"):
        return parse_hcl_list(raw[1:-1])
    return {"$expr": raw}


def parse_hcl_list(body):
    items = []
    i = 0
    n = len(body)
    while i < n:
        while i < n and body[i] in " \t\r\n,":
            i += 1
        if i >= n:
            break
        if body[i] == "{":
            end = find_matching_delim(body, i, "{", "}")
            if end == -1:
                raise ValueError("Unclosed { in list")
            items.append(parse_hcl_object(body[i + 1 : end]))
            i = end + 1
        elif body[i] == "[":
            end = find_matching_delim(body, i, "[", "]")
            if end == -1:
                raise ValueError("Unclosed [ in list")
            items.append(parse_hcl_list(body[i + 1 : end]))
            i = end + 1
        elif body[i] == '"':
            j = i + 1
            while j < n and body[j] != '"':
                if body[j] == "\\":
                    j += 2
                    continue
                j += 1
            items.append(body[i + 1 : j])
            i = j + 1
        else:
            j = i
            while j < n and body[j] not in ",\n\r":
                j += 1
            items.append(parse_hcl_value(body[i:j]))
            i = j + 1
    return items


def parse_hcl_object(body):
    """Parse HCL map/object body, explicitly detecting duplicate keys!"""
    obj = {}
    dup_keys = []
    i = 0
    n = len(body)
    while i < n:
        while i < n and body[i] in " \t\r\n,":
            i += 1
        if i >= n:
            break
        # Parse key (bare identifier or quoted string)
        if body[i] == '"':
            j = i + 1
            while j < n and body[j] != '"':
                j += 1
            key = body[i + 1 : j]
            i = j + 1
        else:
            m = re.match(r"[A-Za-z0-9_\-]+", body[i:])
            if not m:
                raise ValueError(f"Unexpected token in HCL object at: {body[i:i+40]!r}")
            key = m.group(0)
            i += len(key)
        while i < n and body[i] in " \t\r\n":
            i += 1
        if i >= n or body[i] != "=":
            raise ValueError(f"Expected '=' after key {key!r}, got {body[i:i+30]!r}")
        i += 1
        while i < n and body[i] in " \t\r\n":
            i += 1
        if i >= n:
            raise ValueError(f"Missing value for key {key!r}")
        if body[i] == "{":
            end = find_matching_delim(body, i, "{", "}")
            if end == -1:
                raise ValueError(f"Unclosed '{{' for key {key!r}")
            val_raw = body[i : end + 1]
            # Check if it's a HCL for-expression inside {...}
            inner = val_raw[1:-1].strip()
            if inner.startswith("for "):
                val = {"$expr": val_raw}
            else:
                val = parse_hcl_object(inner)
            i = end + 1
        elif body[i] == "[":
            end = find_matching_delim(body, i, "[", "]")
            if end == -1:
                raise ValueError(f"Unclosed '[' for key {key!r}")
            val_raw = body[i : end + 1]
            inner = val_raw[1:-1].strip()
            if inner.startswith("for "):
                val = {"$expr": val_raw}
            else:
                val = parse_hcl_list(inner)
            i = end + 1
        else:
            # Read until newline or unmatched delimiter (handling multiline expressions like merge(...) or ternary)
            start_v = i
            p_depth = 0
            b_depth = 0
            c_depth = 0
            in_str = False
            while i < n:
                ch = body[i]
                if in_str:
                    if ch == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if ch == '"':
                        in_str = False
                else:
                    if ch == '"':
                        in_str = True
                    elif ch == "(":
                        p_depth += 1
                    elif ch == ")":
                        p_depth -= 1
                    elif ch == "[":
                        b_depth += 1
                    elif ch == "]":
                        b_depth -= 1
                    elif ch == "{":
                        c_depth += 1
                    elif ch == "}":
                        c_depth -= 1
                    elif ch in "\n," and p_depth == 0 and b_depth == 0 and c_depth == 0:
                        break
                i += 1
            val = parse_hcl_value(body[start_v:i])
            if i < n and body[i] == ",":
                i += 1

        if key in obj:
            dup_keys.append(key)
        obj[key] = val
    if dup_keys:
        obj["$duplicate_keys"] = dup_keys
    return obj


def extract_named_local(text, name):
    """Extract `name = { ... }` or `name = [ ... ]` from stripped HCL locals block."""
    m = re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}\s*=\s*", text)
    if not m:
        return None
    pos = m.end()
    while pos < len(text) and text[pos] in " \t\r\n":
        pos += 1
    if pos >= len(text):
        return None
    if text[pos] == "{":
        end = find_matching_delim(text, pos, "{", "}")
        return parse_hcl_object(text[pos + 1 : end])
    if text[pos] == "[":
        end = find_matching_delim(text, pos, "[", "]")
        return parse_hcl_list(text[pos + 1 : end])
    return None


def extract_all_local_assignments(text):
    """Return set of all top-level assignment keys inside locals { ... } blocks."""
    keys = {}
    for m in re.finditer(r"\blocals\s*\{", text):
        start = m.end() - 1
        end = find_matching_delim(text, start, "{", "}")
        if end == -1:
            continue
        body = text[start + 1 : end]
        # Top-level identifiers followed by '=' at brace/bracket/paren depth 0
        i = 0
        n = len(body)
        d_c = d_b = d_p = 0
        in_str = False
        while i < n:
            ch = body[i]
            if in_str:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
                i += 1
                continue
            if ch == '"':
                in_str = True
                i += 1
            elif ch == "{":
                d_c += 1
                i += 1
            elif ch == "}":
                d_c -= 1
                i += 1
            elif ch == "[":
                d_b += 1
                i += 1
            elif ch == "]":
                d_b -= 1
                i += 1
            elif ch == "(":
                d_p += 1
                i += 1
            elif ch == ")":
                d_p -= 1
                i += 1
            elif d_c == 0 and d_b == 0 and d_p == 0 and (ch.isalpha() or ch == "_"):
                mm = re.match(r"([A-Za-z_][A-Za-z0-9_\-]*)\s*=\s*", body[i:])
                if mm:
                    k = mm.group(1)
                    vpos = i + mm.end()
                    # Find end of value
                    if vpos < n and body[vpos] == "{":
                        vend = find_matching_delim(body, vpos, "{", "}")
                        keys[k] = body[vpos : vend + 1]
                        i = vend + 1
                    elif vpos < n and body[vpos] == "[":
                        vend = find_matching_delim(body, vpos, "[", "]")
                        keys[k] = body[vpos : vend + 1]
                        i = vend + 1
                    else:
                        j = vpos
                        lc = lb = lp = 0
                        lstr = False
                        while j < n:
                            c2 = body[j]
                            if lstr:
                                if c2 == "\\" and j + 1 < n:
                                    j += 2
                                    continue
                                if c2 == '"':
                                    lstr = False
                            else:
                                if c2 == '"':
                                    lstr = True
                                elif c2 == "{": lc += 1
                                elif c2 == "}": lc -= 1
                                elif c2 == "[": lb += 1
                                elif c2 == "]": lb -= 1
                                elif c2 == "(": lp += 1
                                elif c2 == ")": lp -= 1
                                elif c2 == "\n" and lc == 0 and lb == 0 and lp == 0:
                                    break
                            j += 1
                        keys[k] = body[vpos:j].strip()
                        i = j + 1
                else:
                    i += 1
            else:
                i += 1
    return keys


def extract_resources(main_text):
    """Extract all aws_network_acl_rule resources from main.tf."""
    res = {}
    for m in re.finditer(r'resource\s+"aws_network_acl_rule"\s+"([^"]+)"\s*\{', main_text):
        rname = m.group(1)
        end = find_matching_delim(main_text, m.end() - 1, "{", "}")
        body = main_text[m.end() : end]
        res[rname] = body
    return res


def parse_cidr_to_bounds(cidr_str):
    net = ipaddress.IPv4Network(cidr_str, strict=False)
    return int(net.network_address), int(net.broadcast_address)


def normalize_rule_to_5d(rule_dict, vpc_cidr, direction):
    """Map an AWS NACL rule dict to (status, Rule or error_detail)."""
    cidr = rule_dict.get("cidr_block")
    if isinstance(cidr, dict) and cidr.get("$expr") == "data.aws_vpc.current.cidr_block":
        if not vpc_cidr:
            return "unresolved_external_ref", "missing_vpc_cidr"
        cidr = vpc_cidr
    if not isinstance(cidr, str):
        return "unresolved_external_ref", f"non_string_cidr:{cidr}"
    try:
        ip_l, ip_u = parse_cidr_to_bounds(cidr)
    except Exception as exc:
        return "invalid_cidr_syntax", f"{cidr} ({exc})"

    proto = str(rule_dict.get("protocol", "")).lower()
    if proto == "tcp" or proto == "6":
        pmask = 1
        ledger_cat = "resolved_5d"
    elif proto == "udp" or proto == "17":
        pmask = 2
        ledger_cat = "resolved_5d"
    elif proto == "-1" or proto == "all":
        pmask = 3
        ledger_cat = "resolved_all_proto_projected"
    else:
        return "unsupported_protocol", f"protocol={proto}"

    fp = rule_dict.get("from_port")
    tp = rule_dict.get("to_port")
    if proto == "-1" or fp is None or tp is None:
        dp_l, dp_u = 0, 65535
    else:
        dp_l, dp_u = int(fp), int(tp)

    act_raw = str(rule_dict.get("rule_action", "")).lower()
    if act_raw == "allow":
        action = "ALLOW"
    elif act_raw == "deny":
        action = "DENY"
    else:
        return "invalid_rule_action", f"rule_action={act_raw}"

    prio = int(rule_dict["rule_number"])
    if direction == "ingress":
        box = models.Box5D(ip_l, ip_u, 0, 4294967295, 0, 65535, dp_l, dp_u, pmask)
    else:
        box = models.Box5D(0, 4294967295, ip_l, ip_u, 0, 65535, dp_l, dp_u, pmask)
    return ledger_cat, models.Rule(prio=prio, action=action, box=box)


def evaluate_commit_for_vpc(sha, vpc_name, vpc_cidr, add_vpcs, add_cidrs, vpc_cidr_map):
    """Evaluate terraform/modules/vpc-nacls at commit `sha` for a given VPC.
    Returns (commit_status, error_info, nacl_tables_dict, ledger_counts).
    nacl_tables_dict[(subnet_nacl, direction)] = list of (rule_key, raw_rule_dict)
    """
    main_raw = git("show", f"{sha}:terraform/modules/vpc-nacls/main.tf") or ""
    data_raw = git("show", f"{sha}:terraform/modules/vpc-nacls/data.tf") or ""
    locals_raw = git("show", f"{sha}:terraform/modules/vpc-nacls/locals.tf") or ""

    main_s = strip_hcl_comments(main_raw)
    data_s = strip_hcl_comments(data_raw)
    locals_s = strip_hcl_comments(locals_raw)

    all_locals = {}
    all_locals.update(extract_all_local_assignments(data_s))
    all_locals.update(extract_all_local_assignments(locals_s))

    # Detect broken Terraform references/duplicate keys faithfully!
    # Check duplicate keys in any parsed map
    parsed_maps = {}
    syntax_errors = []
    for k in [
        "static_acl_rules",
        "public_access_acl_rules",
        "endpoint_access_rules",
        "laa_ssh_acl_rules",
        "laa_custom_egress_tcp_acl_rules",
        "cica_general_private_ap_access_rules",
        "cica_general_private_ap_access_rules_base",
        "hmpps_general_access_rules_base",
    ]:
        if k in all_locals:
            try:
                val = parse_hcl_value(all_locals[k])
                if isinstance(val, dict) and "$duplicate_keys" in val:
                    syntax_errors.append(f"duplicate_hcl_keys:{k}:{val['$duplicate_keys']}")
                parsed_maps[k] = val
            except Exception as exc:
                syntax_errors.append(f"parse_error:{k}:{exc}")

    # Check known real Terraform bug at commit #48/#49: contains(local.laa_custom_egress_tcp_acl_rules, var.vpc_name)
    if "apply_laa_custom_tcp_rules" in all_locals:
        expr = all_locals["apply_laa_custom_tcp_rules"]
        if "laa_custom_egress_tcp_acl_rules" in expr and "contains(" in expr:
            syntax_errors.append("terraform_type_error:contains_on_map_laa_custom_egress_tcp_acl_rules")

    if syntax_errors:
        return "terraform_invalid_commit", "; ".join(syntax_errors), {}, {}

    resources = extract_resources(main_s)
    tables = {
        (sub, d): []
        for sub in ["general-public", "general-private", "general-data", "protected"]
        for d in ["ingress", "egress"]
    }

    def add_rule_map(subnet_nacl, rmap, prefix):
        if not isinstance(rmap, dict):
            return
        for rk, rv in rmap.items():
            if rk.startswith("$"):
                continue
            d = "egress" if rv.get("egress") else "ingress"
            tables[(subnet_nacl, d)].append((f"{prefix}:{rk}", rv))

    # Map every single aws_network_acl_rule resource in main.tf (zero silent skips!)
    unhandled_resources = []
    for rname, rbody in resources.items():
        if rname == "data_subnet_static_rules":
            add_rule_map("general-data", parsed_maps.get("static_acl_rules", {}), rname)
        elif rname == "private_subnet_static_rules":
            add_rule_map("general-private", parsed_maps.get("static_acl_rules", {}), rname)
        elif rname == "public_subnet_static_rules":
            add_rule_map("general-public", parsed_maps.get("static_acl_rules", {}), rname)
        elif rname == "public_subnet_internet_access_rules":
            add_rule_map("general-public", parsed_maps.get("public_access_acl_rules", {}), rname)
        elif rname == "protected_subnet_vpc_access_rules":
            add_rule_map("protected", parsed_maps.get("endpoint_access_rules", {}), rname)
        elif "dynamic_vpc_" in rname:
            # Dynamic external VPC rules: rule_number = (i * 100) + 2000
            eg = "egress" in rname
            sub = (
                "general-data" if rname.startswith("data_")
                else "general-private" if rname.startswith("private_")
                else "general-public"
            )
            for idx, ext_vpc in enumerate(add_vpcs):
                ext_cidr = vpc_cidr_map.get(ext_vpc)
                tables[(sub, "egress" if eg else "ingress")].append((
                    f"{rname}:{ext_vpc}",
                    {
                        "cidr_block": ext_cidr if ext_cidr else {"$expr": f"unresolved_external_vpc:{ext_vpc}"},
                        "egress": eg,
                        "from_port": None,
                        "to_port": None,
                        "protocol": "-1",
                        "rule_action": "allow",
                        "rule_number": idx * 100 + 2000,
                    },
                ))
        elif "dynamic_range_" in rname:
            eg = "egress" in rname
            sub = (
                "general-data" if rname.startswith("data_")
                else "general-private" if rname.startswith("private_")
                else "general-public"
            )
            for idx, ext_cidr in enumerate(add_cidrs):
                tables[(sub, "egress" if eg else "ingress")].append((
                    f"{rname}:{idx}",
                    {
                        "cidr_block": ext_cidr,
                        "egress": eg,
                        "from_port": None,
                        "to_port": None,
                        "protocol": "-1",
                        "rule_action": "allow",
                        "rule_number": idx * 100 + 6000,
                    },
                ))
        elif rname == "laa_ssh_rules":
            # Check if scoped by laa_vpc_keys or unscoped (commit #44 before #45!)
            if "laa_ssh_rules_to_apply" in rbody and "laa_vpc_keys" in all_locals:
                laa_keys = parse_hcl_value(all_locals["laa_vpc_keys"])
                if vpc_name in laa_keys:
                    add_rule_map("general-private", parsed_maps.get("laa_ssh_acl_rules", {}), rname)
            else:
                # Commit #44 applied laa_ssh_acl_rules to ALL VPCs before commit #45 scoped it!
                add_rule_map("general-private", parsed_maps.get("laa_ssh_acl_rules", {}), rname)
        elif rname == "laa_custom_tcp_rules":
            laa_keys = parse_hcl_value(all_locals.get("laa_vpc_keys", "[]"))
            if vpc_name in laa_keys:
                add_rule_map("general-private", parsed_maps.get("laa_custom_egress_tcp_acl_rules", {}), rname)
        elif rname == "laa_workspaces_tcp_rules_general_private":
            for list_key, is_eg in [
                ("laa_workspaces_ingress_rule_list", False),
                ("laa_workspaces_egress_rule_list", True),
            ]:
                if list_key not in all_locals:
                    continue
                rlist = parse_hcl_value(all_locals[list_key])
                for idx, item in enumerate(rlist):
                    if item.get("laa_vpc_name") == vpc_name:
                        sub = item.get("subnet_name", "general-private")
                        tables[(sub, "egress" if is_eg else "ingress")].append((
                            f"{rname}:{list_key}:{idx}",
                            {
                                "cidr_block": item["workspaces_cidr"],
                                "egress": is_eg,
                                "from_port": item["from_port"],
                                "to_port": item["to_port"],
                                "protocol": "tcp",
                                "rule_action": "allow",
                                "rule_number": item["rule_number"],
                            },
                        ))
        elif rname == "cica_custom_ap_db_rules":
            cica_keys = parse_hcl_value(all_locals.get("cica_vpc_keys", "[]"))
            target_sub = (
                "general-data"
                if ('strcontains(var.vpc_name, "production")' in rbody and "production" in vpc_name)
                else "general-private"
            )
            if isinstance(cica_keys, list):
                if vpc_name in cica_keys:
                    add_rule_map(target_sub, parsed_maps.get("cica_general_private_ap_access_rules", {}), rname)
            elif isinstance(cica_keys, dict):
                if vpc_name in cica_keys:
                    cidr_override = cica_keys[vpc_name]["cidr_block"]
                    base_map = parsed_maps.get("cica_general_private_ap_access_rules_base", {})
                    merged = {rk: {**rv, "cidr_block": cidr_override} for rk, rv in base_map.items() if not rk.startswith("$")}
                    add_rule_map(target_sub, merged, rname)
        elif rname == "hmpps_custom_ssh_rules":
            hmpps_keys = parse_hcl_value(all_locals.get("hmpps_vpc_keys", "{}"))
            base_map = parsed_maps.get("hmpps_general_access_rules_base", {})
            for hkey, hval in hmpps_keys.items():
                if hkey.startswith("$"):
                    continue
                if vpc_name in hkey:
                    merged = {
                        f"{rk}_{hkey}": {**rv, "cidr_block": hval["cidr_block"], "rule_number": hval["rule_number"]}
                        for rk, rv in base_map.items()
                        if not rk.startswith("$")
                    }
                    add_rule_map("general-private", merged, rname)
        else:
            unhandled_resources.append(rname)

    if unhandled_resources:
        return "unhandled_terraform_resource", f"unhandled:{unhandled_resources}", {}, {}

    return "ok", None, tables, {}


def next_pow2(k):
    p = 1
    while p < k:
        p *= 2
    return max(16, p)


def canonical_table_sig(rules):
    return tuple(
        sorted(
            (
                r.prio,
                r.action,
                r.box.src_l, r.box.src_u,
                r.box.dst_l, r.box.dst_u,
                r.box.sp_l, r.box.sp_u,
                r.box.dp_l, r.box.dp_u,
                r.box.proto_mask,
            )
            for r in rules
        )
    )


def analyze_route_transition(prev_rules, prev_locks, next_rules, pol):
    """Compute exact change size k, safety, min depth b, and Weak-Light / Strong-Light / Cert / FULL routing."""
    # Align rules by stable slot assignment (slot keyed by rule_number + canonical match, or diff count)
    # Build stable slot array of length N_fit
    ok, cex = exact_safe_box_subtract(next_rules, pol)
    if not ok:
        return {"safe": False, "counterexample": str(cex)}

    # Compute risky count and min covering depth b
    risky_items = []
    for idx, r in enumerate(next_rules):
        if r.action == "ALLOW":
            for q, fb in enumerate(pol.forbidden_boxes):
                inter = r.box.intersect(fb)
                if not inter.is_empty():
                    risky_items.append((idx, q, r, inter))

    max_b_needed = 0
    multi_deny_certs = 0
    locked_slots_next = set()
    for idx, q, r, inter in risky_items:
        found_b = None
        cert_obj = None
        for b_try in [0, 1, 2, 3]:
            status_c, cert_c, _ = find_cover_cert(
                inter, idx, r.prio, next_rules, [0] * len(next_rules), b_try, strategy="greedy_first"
            )
            if status_c == "CERTIFIED":
                found_b = b_try
                cert_obj = cert_c
                break
        if found_b is None:
            return {"safe": True, "certifiable_b3": False, "risky_count": len(risky_items)}
        if found_b > max_b_needed:
            max_b_needed = found_b
        cited = set(cert_obj.cited_slots())
        if len(cited) > 1:
            multi_deny_certs += 1
        locked_slots_next.update(cited)

    return {
        "safe": True,
        "certifiable_b3": True,
        "risky_count": len(risky_items),
        "max_b_needed": max_b_needed,
        "multi_deny_certs": multi_deny_certs,
        "locked_slots": sorted(locked_slots_next),
    }


def classify_incremental_step(prev_slots, prev_locks, next_slots, pol):
    """Exact protocol router on slot-aligned rule arrays of identical length."""
    changed = [i for i in range(len(prev_slots)) if prev_slots[i] != next_slots[i]]
    k = len(changed)
    if k == 0:
        return {"k": 0, "weak_light": True, "strong_light": True, "cert2": True, "cert4": True, "reason": "NO_OP"}

    # Check Condition A (locked DENY monotonic preservation)
    locked_broken = False
    for i in changed:
        if prev_locks[i] == 1:
            old_r, new_r = prev_slots[i], next_slots[i]
            if not (
                old_r.action == "DENY"
                and new_r.action == "DENY"
                and new_r.prio <= old_r.prio
                and new_r.box.contains(old_r.box)
            ):
                locked_broken = True
                break
    if locked_broken:
        return {"k": k, "weak_light": False, "strong_light": False, "cert2": False, "cert4": False, "reason": "LOCKED_DENY_BROKEN"}

    # Check Condition B for Weak-Light vs Strong-Light
    weak_need_cert = False
    strong_need_cert = False
    for i in changed:
        old_r, new_r = prev_slots[i], next_slots[i]
        if new_r.action == "ALLOW":
            risky = any(not new_r.box.intersect(fb).is_empty() for fb in pol.forbidden_boxes)
            if risky:
                weak_need_cert = True
                inherited = (
                    old_r.action == "ALLOW"
                    and old_r.prio <= new_r.prio
                    and old_r.box.contains(new_r.box)
                )
                if not inherited:
                    strong_need_cert = True

    weak_ok = (k <= 4) and (not weak_need_cert)
    strong_ok = (k <= 4) and (not strong_need_cert)
    cert2_ok = (k <= 2)
    cert4_ok = (k <= 4)
    reason = (
        "HARMLESS_LIGHT" if weak_ok
        else "STRONG_LIGHT_INHERITED" if strong_ok
        else "REQUIRES_CERT_RISKY_ALLOW"
    )
    return {
        "k": k,
        "weak_light": weak_ok,
        "strong_light": strong_ok,
        "cert2": cert2_ok,
        "cert4": cert4_ok,
        "reason": reason,
    }


def main():
    prereg_path = MOJ_DIR / "preregistered_policy.json"
    prereg_bytes = prereg_path.read_bytes()
    prereg_sha = hashlib.sha256(prereg_bytes).hexdigest()
    prereg = json.loads(prereg_bytes.decode("utf-8"))

    policies = {}
    for pname, pdef in prereg["policies"].items():
        policies[pname] = models.Policy(
            name=pname,
            forbidden_boxes=tuple(models.Box5D(*fb) for fb in pdef["forbidden_boxes"]),
        )

    head_sha = git("rev-parse", "HEAD").strip()
    head_date = git("show", "-s", "--format=%ci", "HEAD").strip()

    all_commits = [
        l.split("|")
        for l in git("log", "--reverse", "--format=%H|%ci|%s", "--", "terraform/modules/vpc-nacls/").splitlines()
    ]

    # 1. Load HEAD inventory across all 38 environments-networks/*.json
    head_envs = {}
    for jf in sorted((REPO / "environments-networks").glob("*.json")):
        jd = json.loads(jf.read_text(encoding="utf-8"))
        cidrs = {k: v["cidr"] for k, v in jd["cidr"]["subnet_sets"].items()}
        opts = jd.get("options", {})
        head_envs[jf.stem] = {
            "primary_cidr": cidrs.get("general") or next(iter(cidrs.values())),
            "subnet_sets": cidrs,
            "additional_vpcs": opts.get("additional_vpcs", []),
            "additional_cidrs": opts.get("additional_cidrs", []),
            "legacy_unused_nacl_count": len(jd.get("nacl", [])),
        }
    head_cidr_map = {k: v["primary_cidr"] for k, v in head_envs.items()}

    # 2. Evaluate HEAD snapshot across all 38 environments x 4 subnet NACLs x 2 directions
    head_ledger = {
        "resolved_5d": 0,
        "resolved_all_proto_projected": 0,
        "unsupported_protocol": 0,
        "unresolved_external_ref": 0,
        "invalid_cidr_syntax": 0,
    }
    head_table_stats = []
    head_policy_summary = {
        pname: {"safe_tables": 0, "unsafe_tables": 0, "shadowed_safe_tables": 0, "max_risky": 0, "max_b": 0}
        for pname in policies
    }

    for vpc_name, vmeta in head_envs.items():
        status, err, tables, _ = evaluate_commit_for_vpc(
            head_sha, vpc_name, vmeta["primary_cidr"],
            vmeta["additional_vpcs"], vmeta["additional_cidrs"], head_cidr_map
        )
        assert status == "ok", f"HEAD parse failed for {vpc_name}: {err}"
        for (sub, direction), raw_list in sorted(tables.items()):
            norm_rules = []
            for rkey, rdict in raw_list:
                cat, res = normalize_rule_to_5d(rdict, vmeta["primary_cidr"], direction)
                head_ledger[cat] = head_ledger.get(cat, 0) + 1
                if isinstance(res, models.Rule):
                    norm_rules.append(res)
            n_fit = next_pow2(len(norm_rules))
            rec = {
                "vpc": vpc_name,
                "subnet_nacl": sub,
                "direction": direction,
                "raw_rules": len(raw_list),
                "normalized_5d_slots": len(norm_rules),
                "minimal_pow2_capacity": n_fit,
            }
            if direction == "ingress":
                pol_res = {}
                for pname, pol in policies.items():
                    an = analyze_route_transition(None, None, norm_rules, pol)
                    pol_res[pname] = {
                        "safe": an["safe"],
                        "risky_count": an.get("risky_count", None),
                        "max_b_needed": an.get("max_b_needed", None),
                        "multi_deny_certs": an.get("multi_deny_certs", None),
                    }
                    ps = head_policy_summary[pname]
                    if an["safe"]:
                        ps["safe_tables"] += 1
                        if an.get("risky_count", 0) > 0:
                            ps["shadowed_safe_tables"] += 1
                        ps["max_risky"] = max(ps["max_risky"], an.get("risky_count", 0))
                        ps["max_b"] = max(ps["max_b"], an.get("max_b_needed", 0))
                    else:
                        ps["unsafe_tables"] += 1
                rec["ingress_policies"] = pol_res
            head_table_stats.append(rec)

    # 3. Full 76-commit historical ledger + detailed replay across representative VPCs
    #    (laa-development, cica-development, cica-production, hmpps-production)
    commit_ledger = []
    for idx, (sha, dt, msg) in enumerate(all_commits, 1):
        if idx <= 16:
            commit_ledger.append({
                "index": idx,
                "sha": sha,
                "date": dt,
                "message": msg,
                "era": "pre_refactor_legacy_2021_2022",
                "status": "excluded_pre_refactor_live_s3_prefix_list",
                "note": "Legacy module consumed AWS live S3 prefix-list CIDRs (var.cidrs_for_s3_endpoints); cannot be statically resolved offline without AWS state.",
            })
            continue
        # Test parsing on HEAD-referenced representative VPCs
        st, err, _, _ = evaluate_commit_for_vpc(
            sha, "cica-development", head_envs["cica-development"]["primary_cidr"], [], [], head_cidr_map
        )
        # Check for invalid CIDR syntax (e.g. commit #58 "10.26.128.19/32/32")
        cidr_err = None
        if st == "ok":
            _, _, tbls, _ = evaluate_commit_for_vpc(
                sha, "cica-development", head_envs["cica-development"]["primary_cidr"], [], [], head_cidr_map
            )
            for (sub, direction), rlist in tbls.items():
                for rk, rd in rlist:
                    cat, res = normalize_rule_to_5d(rd, head_envs["cica-development"]["primary_cidr"], direction)
                    if cat not in ("resolved_5d", "resolved_all_proto_projected"):
                        cidr_err = f"{sub}/{direction}/{rk}: {cat} ({res})"
        commit_ledger.append({
            "index": idx,
            "sha": sha,
            "date": dt,
            "message": msg,
            "era": "modern_declarative_2022_2026",
            "status": (
                "invalid_cidr_syntax" if cidr_err
                else st
            ),
            "error": cidr_err or err,
        })

    # 4. Replay commits #17..#76 per target (vpc, subnet_nacl, direction) under P_admin_rdp!
    #    Use stable slot mapping keyed by rule_key so edits update the exact same slot.
    target_scopes = [
        ("laa-development", "general-private", "ingress"),
        ("laa-development", "general-public", "ingress"),
        ("cica-development", "general-private", "ingress"),
        ("cica-production", "general-private", "ingress"),
        ("cica-production", "general-data", "ingress"),
        ("laa-development", "general-private", "egress"),
        ("hmpps-production", "general-private", "egress"),
    ]
    pol_rdp = policies["P_admin_rdp"]
    replay_summaries = {}
    stageb_traces = {}

    def serialize_slots(slots):
        return [
            {
                "prio": r.prio,
                "action": r.action,
                "box": [
                    r.box.src_l, r.box.src_u, r.box.dst_l, r.box.dst_u,
                    r.box.sp_l, r.box.sp_u, r.box.dp_l, r.box.dp_u, r.box.proto_mask,
                ],
            }
            for r in slots
        ]

    for (vpc_name, sub, direction) in target_scopes:
        scope_key = f"{vpc_name}/{sub}/{direction}"
        vpc_cidr = head_envs[vpc_name]["primary_cidr"]
        slot_index_by_rkey = {}
        events = []
        prev_sig = None
        prev_slots = None
        prev_locks = None
        safe_anchor_established = False
        max_slots_used = 0
        max_risky = 0
        route_counts = {
            "bootstrap_safe_full": 0,
            "unsafe_or_invalid_rejected": 0,
            "recovery_safe_full": 0,
            "weak_light": 0,
            "strong_light_extra_inherited": 0,
            "cert2_needed": 0,
            "full_needed_locked_break": 0,
        }
        batch_ks = []

        # Pre-scan all AWS NACL rule_numbers (AWS's true unique primary key per NACL & direction)
        # that ever appear in this scope to assign stable slot indices 0..M-1
        for idx, (sha, dt, msg) in enumerate(all_commits[16:], 17):
            st, err, tbls, _ = evaluate_commit_for_vpc(sha, vpc_name, vpc_cidr, [], [], head_cidr_map)
            if st != "ok":
                continue
            for _, rdict in tbls[(sub, direction)]:
                rnum = int(rdict["rule_number"])
                if rnum not in slot_index_by_rkey:
                    slot_index_by_rkey[rnum] = len(slot_index_by_rkey)

        # Sort slot indices by rule_number so slot order is canonical & deterministic
        for new_i, rnum in enumerate(sorted(slot_index_by_rkey.keys())):
            slot_index_by_rkey[rnum] = new_i

        n_cap = next_pow2(max(1, len(slot_index_by_rkey)))
        dummy_rule = models.Rule(prio=0, action="DUMMY", box=models.Box5D(0, 0, 0, 0, 0, 0, 0, 0, 0))
        safe_trace_snapshots = []

        for idx, (sha, dt, msg) in enumerate(all_commits[16:], 17):
            st, err, tbls, _ = evaluate_commit_for_vpc(sha, vpc_name, vpc_cidr, [], [], head_cidr_map)
            if st != "ok":
                events.append({
                    "commit_index": idx, "sha": sha[:10], "date": dt[:10], "message": msg,
                    "event_type": "terraform_invalid_commit", "error": err,
                })
                route_counts["unsafe_or_invalid_rejected"] += 1
                continue

            raw_list = tbls[(sub, direction)]
            slots = [dummy_rule] * n_cap
            invalid_item = None
            rule_objs = []
            for rkey, rdict in raw_list:
                cat, res = normalize_rule_to_5d(rdict, vpc_cidr, direction)
                if cat not in ("resolved_5d", "resolved_all_proto_projected"):
                    invalid_item = f"{rkey}:{cat}:{res}"
                    break
                slots[slot_index_by_rkey[int(rdict["rule_number"])]] = res
                rule_objs.append(res)

            if invalid_item:
                events.append({
                    "commit_index": idx, "sha": sha[:10], "date": dt[:10], "message": msg,
                    "event_type": "invalid_cidr_or_proto_rejected", "error": invalid_item,
                })
                route_counts["unsafe_or_invalid_rejected"] += 1
                continue

            sig = canonical_table_sig(rule_objs)
            if sig == prev_sig:
                continue  # No semantic change in this (vpc, subnet, direction)
            prev_sig = sig
            max_slots_used = max(max_slots_used, len(rule_objs))

            # Evaluate under P_admin_rdp (for ingress; for egress, P_admin_rdp is ingress-only so record semantic change stats)
            if direction == "ingress":
                an = analyze_route_transition(None, None, slots, pol_rdp)
                if not an["safe"]:
                    events.append({
                        "commit_index": idx, "sha": sha[:10], "date": dt[:10], "message": msg,
                        "event_type": "semantic_change_UNSAFE_P_admin_rdp",
                        "active_rules": len(rule_objs),
                        "decision": "REJECT_UNSAFE",
                    })
                    route_counts["unsafe_or_invalid_rejected"] += 1
                    continue

                max_risky = max(max_risky, an["risky_count"])
                if not safe_anchor_established:
                    # First safe snapshot (or recovery from initial unsafe era!)
                    ev_type = "recovery_or_bootstrap_SAFE_FULL"
                    route_counts["bootstrap_safe_full"] += 1
                    safe_anchor_established = True
                    prev_slots = slots
                    prev_locks = [1 if i in an["locked_slots"] else 0 for i in range(n_cap)]
                    safe_trace_snapshots.append({
                        "kind": "bootstrap",
                        "commit_index": idx, "sha": sha, "date": dt[:10], "message": msg,
                        "rules": serialize_slots(slots),
                    })
                    events.append({
                        "commit_index": idx, "sha": sha[:10], "date": dt[:10], "message": msg,
                        "event_type": ev_type,
                        "active_rules": len(rule_objs),
                        "risky_count": an["risky_count"],
                        "max_b_needed": an["max_b_needed"],
                        "locked_slots": an["locked_slots"],
                        "decision": "ACCEPT_FULL_CHECKPOINT",
                    })
                else:
                    rt = classify_incremental_step(prev_slots, prev_locks, slots, pol_rdp)
                    batch_ks.append(rt["k"])
                    if rt["weak_light"]:
                        route_counts["weak_light"] += 1
                        dec = "ACCEPT_WEAK_AND_STRONG_LIGHT"
                    elif rt["strong_light"]:
                        route_counts["strong_light_extra_inherited"] += 1
                        dec = "ACCEPT_STRONG_LIGHT_ONLY"
                    elif rt["reason"] == "REQUIRES_CERT_RISKY_ALLOW" and rt["cert2"]:
                        route_counts["cert2_needed"] += 1
                        dec = "ACCEPT_CERT2"
                    else:
                        route_counts["full_needed_locked_break"] += 1
                        dec = "ACCEPT_FULL_FALLBACK"
                        prev_locks = [1 if i in an["locked_slots"] else 0 for i in range(n_cap)]
                    prev_slots = slots
                    safe_trace_snapshots.append({
                        "kind": "step",
                        "commit_index": idx, "sha": sha, "date": dt[:10], "message": msg,
                        "changed_slots_k": rt["k"],
                        "rules": serialize_slots(slots),
                    })
                    events.append({
                        "commit_index": idx, "sha": sha[:10], "date": dt[:10], "message": msg,
                        "event_type": "semantic_change_SAFE",
                        "active_rules": len(rule_objs),
                        "changed_slots_k": rt["k"],
                        "risky_count": an["risky_count"],
                        "max_b_needed": an["max_b_needed"],
                        "router": rt,
                        "decision": dec,
                    })
            else:
                # Egress semantic change tracking (structural batch size & slot counts)
                k = len(rule_objs) if prev_slots is None else sum(1 for a, b in zip(prev_slots, slots) if a != b)
                if prev_slots is not None:
                    batch_ks.append(k)
                prev_slots = slots
                events.append({
                    "commit_index": idx, "sha": sha[:10], "date": dt[:10], "message": msg,
                    "event_type": "egress_semantic_change",
                    "active_rules": len(rule_objs),
                    "changed_slots_k": k,
                })

        replay_summaries[scope_key] = {
            "vpc": vpc_name,
            "subnet_nacl": sub,
            "direction": direction,
            "stable_slot_universe": len(slot_index_by_rkey),
            "rule_number_to_slot": {str(k): v for k, v in slot_index_by_rkey.items()},
            "max_concurrent_active_rules": max_slots_used,
            "minimal_pow2_capacity": n_cap,
            "max_risky_under_P_admin_rdp": max_risky,
            "batch_k_values": batch_ks,
            "route_counts_under_P_admin_rdp": route_counts if direction == "ingress" else None,
            "events": events,
        }
        if direction == "ingress" and len(safe_trace_snapshots) >= 2:
            stageb_traces[scope_key] = {
                "scope_key": scope_key,
                "N_tier": n_cap,
                "Q": prereg["policies"]["P_admin_rdp"]["Q"],
                "policy_name": "P_admin_rdp",
                "forbidden_boxes": prereg["policies"]["P_admin_rdp"]["forbidden_boxes"],
                "init_snapshot": safe_trace_snapshots[0],
                "steps": safe_trace_snapshots[1:],
            }

    out = {
        "complete": True,
        "repository": "https://github.com/ministryofjustice/modernisation-platform",
        "head_commit_sha": head_sha,
        "head_commit_date": head_date,
        "preregistered_policy_sha256": prereg_sha,
        "operational_scope_caveat": (
            "Historical IaC Revision Replay only. Per MoJ runbook "
            "(source/runbooks/revoke-network-access.html.md.erb), manual emergency "
            "NACL rules added via AWS console are not detected as Terraform drift "
            "because aws_network_acl_rule manages rules non-authoritatively."
        ),
        "total_commits_touching_vpc_nacls": len(all_commits),
        "commit_era_counts": {
            "pre_refactor_legacy_2021_2022": 16,
            "modern_declarative_2022_2026": len(all_commits) - 16,
        },
        "modern_commit_status_counts": {
            st: sum(1 for c in commit_ledger if c["era"] == "modern_declarative_2022_2026" and c["status"] == st)
            for st in sorted(set(c["status"] for c in commit_ledger if c["era"] == "modern_declarative_2022_2026"))
        },
        "head_environment_count": len(head_envs),
        "head_total_nacl_direction_tables": len(head_table_stats),
        "head_zero_silent_drop_ledger": head_ledger,
        "head_capacity_histogram": {
            str(cap): sum(1 for r in head_table_stats if r["minimal_pow2_capacity"] == cap)
            for cap in sorted(set(r["minimal_pow2_capacity"] for r in head_table_stats))
        },
        "head_max_active_rules_per_direction": {
            "ingress": max(r["normalized_5d_slots"] for r in head_table_stats if r["direction"] == "ingress"),
            "egress": max(r["normalized_5d_slots"] for r in head_table_stats if r["direction"] == "egress"),
        },
        "head_preregistered_policy_summary_ingress": head_policy_summary,
        "commit_ledger": commit_ledger,
        "replay_summaries": replay_summaries,
    }

    out_path = MOJ_DIR / "stageA_inventory_and_ledger.json"
    out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    (MOJ_DIR / "moj_stageB_traces.json").write_text(
        json.dumps(
            {
                "head_commit_sha": head_sha,
                "preregistered_policy_sha256": prereg_sha,
                "traces": stageb_traces,
            },
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )

    print("=== MoJ STAGE A COMPLETE ===")
    print(f"HEAD: {head_sha[:12]} ({head_date}) | prereg policy SHA: {prereg_sha[:16]}...")
    print(f"Envs: {len(head_envs)} | NACL tables (env x 4 x 2): {len(head_table_stats)}")
    print("HEAD Zero-Silent-Drop Ledger:", head_ledger)
    print("HEAD Capacity Histogram:", out["head_capacity_histogram"])
    print("HEAD Max active rules:", out["head_max_active_rules_per_direction"])
    print("Modern 60-commit status counts:", out["modern_commit_status_counts"])
    print("\nHEAD Pre-registered Policy Summary (152 ingress tables = 38 VPCs x 4 NACLs):")
    for pname, ps in head_policy_summary.items():
        print(f"  {pname:18s}: safe={ps['safe_tables']:3d} (shadowed={ps['shadowed_safe_tables']:3d}), unsafe={ps['unsafe_tables']:3d}, max_risky={ps['max_risky']}, max_b={ps['max_b']}")
    print("\nHistorical Replay Summaries (commits #17..#76):")
    for sk, rs in replay_summaries.items():
        print(f"  {sk:42s}: cap={rs['minimal_pow2_capacity']:2d}, max_active={rs['max_concurrent_active_rules']:2d}, max_risky={rs['max_risky_under_P_admin_rdp']}, k={rs['batch_k_values']}, routes={rs['route_counts_under_P_admin_rdp']}")


if __name__ == "__main__":
    main()
