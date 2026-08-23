# rtc CLI — offline sovereignty loop
import argparse
import base64
import json
import pathlib
import sys


def _data_dir(args) -> pathlib.Path:
    return pathlib.Path(args.data_dir) if hasattr(args, "data_dir") and args.data_dir else pathlib.Path.cwd() / ".rtc"


def cmd_node_init(args):
    from rtc.node.identity import NodeIdentity

    d = _data_dir(args)
    ident = NodeIdentity(d)
    node = ident.init(display_name=args.display_name)
    print(json.dumps(node, indent=2))
    print(f"\nInitialized node {node['id']} in {d}", file=sys.stderr)


def cmd_node_info(args):
    from rtc.node.identity import NodeIdentity

    d = _data_dir(args)
    ident = NodeIdentity(d)
    node = ident.load()
    print(json.dumps(node, indent=2))


def cmd_cap_show(args):
    from rtc.capability.provider import CapabilityProvider
    from rtc.node.identity import NodeIdentity

    d = _data_dir(args)
    cp = CapabilityProvider(d)
    try:
        cap = cp.load()
        print(json.dumps(cap, indent=2))
    except FileNotFoundError:
        # build on the fly
        ident = NodeIdentity(d)
        node = ident.load()
        cap = cp.build(node["id"], ident.get_private_key())
        print(json.dumps(cap, indent=2))


def cmd_cap_set(args):
    from rtc.capability.provider import CapabilityProvider

    d = _data_dir(args)
    cp = CapabilityProvider(d)
    delegation = json.loads(pathlib.Path(args.file).read_text())
    cp.set_delegation(delegation)
    print(f"Wrote delegation to {d}/delegation.json")
    # optionally rebuild cap
    from rtc.node.identity import NodeIdentity

    ident = NodeIdentity(d)
    node = ident.load()
    cap = cp.build(node["id"], ident.get_private_key())
    print(json.dumps(cap, indent=2))


def cmd_policy_show(args):
    from rtc.policy.engine import PolicyEngine

    d = _data_dir(args)
    pe = PolicyEngine(d)
    print(json.dumps(pe.load_policy(), indent=2))


def cmd_policy_set(args):
    from rtc.policy.engine import PolicyEngine

    d = _data_dir(args)
    pe = PolicyEngine(d)
    pol = json.loads(pathlib.Path(args.file).read_text())
    pe.save_policy(pol)
    print(json.dumps(pe.load_policy(), indent=2))


def cmd_workload_submit(args):
    from rtc.node.runner import WorkloadRunner
    import hashlib

    d = _data_dir(args)
    runner = WorkloadRunner(d)
    # support --inline-code path for convenience
    if args.inline_code:
        code = pathlib.Path(args.inline_code).read_text()
        b64 = base64.b64encode(code.encode()).decode()
        h = "sha256:" + hashlib.sha256(code.encode()).hexdigest()
        # Build minimal workload envelope around code
        from rtc.protocol.ids import generate_ulid
        import datetime

        wl = {
            "protocol_version": "rtc/v0",
            "id": generate_ulid(),
            "author_public_key": runner.identity.load()["public_key"],
            "kind": "python_function",
            "requirements": {"time_limit_s": args.time_limit, "max_cost_credits": 0, "network": "none"},
            "artifact": {"kind": "inline", "hash": h, "inline_b64": b64},
            "outputs": {"required": [{"name": "result", "kind": "json"}]},
            "verification": {"kind": "deterministic", "redundancy": 1},
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        if args.inputs_json:
            # not needed for Phase 1
            pass
        wl = runner.submit(wl)
    else:
        wl = runner.submit(pathlib.Path(args.file))
    print(json.dumps(wl, indent=2))
    print(f"\nSubmitted workload {wl['id']}", file=sys.stderr)


def cmd_workload_list(args):
    d = _data_dir(args)
    wd = d / "workloads"
    if not wd.exists():
        print("[]")
        return
    items = []
    for p in wd.glob("*.json"):
        items.append(json.loads(p.read_text()))
    print(json.dumps(items, indent=2))


def cmd_authorize(args):
    from rtc.node.runner import WorkloadRunner

    d = _data_dir(args)
    runner = WorkloadRunner(d)
    auth = runner.authorize(args.workload_id)
    print(json.dumps(auth, indent=2))


def cmd_approve(args):
    from rtc.node.runner import WorkloadRunner

    d = _data_dir(args)
    runner = WorkloadRunner(d)
    auth = runner.approve(args.workload_id)
    print(json.dumps(auth, indent=2))


def cmd_execute(args):
    from rtc.node.runner import WorkloadRunner

    d = _data_dir(args)
    runner = WorkloadRunner(d)
    execution, evidence = runner.execute(args.workload_id)
    print("=== execution ===")
    print(json.dumps(execution, indent=2))
    print("\n=== evidence ===")
    print(json.dumps(evidence, indent=2))


def cmd_evidence_list(args):
    from rtc.ledger.ledger import Ledger

    d = _data_dir(args)
    ledger = Ledger(d)
    print(json.dumps(ledger.list_evidence(), indent=2))


def cmd_audit_list(args):
    from rtc.ledger.ledger import Ledger

    d = _data_dir(args)
    ledger = Ledger(d)
    print(json.dumps(ledger.list_audit(), indent=2))


def cmd_export(args):
    from rtc.node.runner import WorkloadRunner

    d = _data_dir(args)
    runner = WorkloadRunner(d)
    bundle = pathlib.Path(args.bundle_dir)
    runner.export_bundle(bundle)
    print(f"Exported bundle to {bundle}")


def cmd_verify(args):
    from rtc.verify.bundle import verify_bundle

    errors = verify_bundle(pathlib.Path(args.bundle_dir))
    if not errors:
        print("✓ bundle verified: all hashes, signatures, and chains valid")
        sys.exit(0)
    else:
        print("✗ bundle verification failed:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        sys.exit(1)


def build_parser():
    p = argparse.ArgumentParser(prog="rtc", description="Right-to-Compute — offline sovereignty loop")
    p.add_argument("--data-dir", dest="data_dir", default=None, help="data directory (default: ./.rtc)")
    sub = p.add_subparsers(dest="cmd", required=True)

    # node
    sp = sub.add_parser("node", help="node identity")
    nsub = sp.add_subparsers(dest="sub", required=True)
    s = nsub.add_parser("init", help="init node identity")
    s.add_argument("--display-name", default=None)
    s.set_defaults(func=cmd_node_init)
    s = nsub.add_parser("info", help="show node.json")
    s.set_defaults(func=cmd_node_info)

    # capability
    sp = sub.add_parser("capability", help="capability")
    csub = sp.add_subparsers(dest="sub", required=True)
    s = csub.add_parser("show")
    s.set_defaults(func=cmd_cap_show)
    s = csub.add_parser("set", help="set delegation from JSON file")
    s.add_argument("file")
    s.set_defaults(func=cmd_cap_set)

    # policy
    sp = sub.add_parser("policy", help="policy")
    csub = sp.add_subparsers(dest="sub", required=True)
    s = csub.add_parser("show")
    s.set_defaults(func=cmd_policy_show)
    s = csub.add_parser("set", help="set policy from JSON file")
    s.add_argument("file")
    s.set_defaults(func=cmd_policy_set)

    # workload
    sp = sub.add_parser("workload", help="workload")
    csub = sp.add_subparsers(dest="sub", required=True)
    s = csub.add_parser("submit", help="submit workload")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--file", help="workload JSON file")
    g.add_argument("--inline-code", help="python source file to wrap as inline workload")
    s.add_argument("--time-limit", type=int, default=30)
    s.add_argument("--inputs-json", default=None)
    s.set_defaults(func=cmd_workload_submit)
    s = csub.add_parser("list")
    s.set_defaults(func=cmd_workload_list)
    # authorize / approve / execute as top-level
    sp = sub.add_parser("authorize", help="authorize workload")
    sp.add_argument("workload_id")
    sp.set_defaults(func=cmd_authorize)
    sp = sub.add_parser("approve", help="approve human_approval_required")
    sp.add_argument("workload_id")
    sp.set_defaults(func=cmd_approve)
    sp = sub.add_parser("execute", help="execute granted workload")
    sp.add_argument("workload_id")
    sp.set_defaults(func=cmd_execute)
    sp = sub.add_parser("evidence", help="list evidence")
    csub = sp.add_subparsers(dest="sub", required=True)
    s = csub.add_parser("list")
    s.set_defaults(func=cmd_evidence_list)
    sp = sub.add_parser("audit", help="list audit")
    csub = sp.add_subparsers(dest="sub", required=True)
    s = csub.add_parser("list")
    s.set_defaults(func=cmd_audit_list)
    sp = sub.add_parser("export", help="export bundle")
    sp.add_argument("bundle_dir")
    sp.set_defaults(func=cmd_export)
    sp = sub.add_parser("verify", help="verify bundle")
    sp.add_argument("bundle_dir")
    sp.set_defaults(func=cmd_verify)

    # Also support `rtc workload submit` etc via second-level dispatch
    # For simplicity, flatten: check if cmd is workload and sub handles
    return p


def main():
    parser = build_parser()
    # Handle `rtc workload submit` etc: argparse already covers via subparsers
    # But `rtc workload submit --file X` needs nested sub detection
    args = parser.parse_args()
    # workload subdispatch
    if args.cmd == "workload":
        if args.sub == "submit":
            cmd_workload_submit(args)
            return
        elif args.sub == "list":
            cmd_workload_list(args)
            return
    if args.cmd == "capability":
        if args.sub == "show":
            cmd_cap_show(args)
            return
        elif args.sub == "set":
            cmd_cap_set(args)
            return
    if args.cmd == "policy":
        if args.sub == "show":
            cmd_policy_show(args)
            return
        elif args.sub == "set":
            cmd_policy_set(args)
            return
    if args.cmd == "node":
        if args.sub == "init":
            cmd_node_init(args)
            return
        elif args.sub == "info":
            cmd_node_info(args)
            return
    if args.cmd == "evidence":
        cmd_evidence_list(args)
        return
    if args.cmd == "audit":
        cmd_audit_list(args)
        return
    # direct func
    if hasattr(args, "func"):
        args.func(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
