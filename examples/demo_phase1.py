"""Full lifecycle demo — REQUEST → ... → AUDIT, air-gapped verify."""
import base64, hashlib, json, pathlib, tempfile, datetime, shutil
from rtc.node.identity import NodeIdentity
from rtc.capability.provider import CapabilityProvider
from rtc.policy.engine import PolicyEngine
from rtc.node.runner import WorkloadRunner
from rtc.protocol.ids import generate_ulid
from rtc.verify.bundle import verify_bundle

def demo():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        data = tmp / ".rtc"
        print("== REQUEST — create node ==")
        ident = NodeIdentity(data)
        node = ident.init(display_name="demo-node")
        print(f"Node {node['id']} pub {node['public_key'][:24]}...")

        print("\n== INTENT — delegation (owner consent) ==")
        cp = CapabilityProvider(data)
        cp.set_delegation({"cpu_cores":2,"memory_mb":1024,"accelerator_share":0,"max_concurrent_jobs":1,"allowed_runtimes":["python_function"],"network":"none"})
        cap = cp.build(node["id"], ident.get_private_key())
        print(f"Delegation cpu={cap['delegation']['cpu_cores']} rt={cap['delegation']['allowed_runtimes']}")

        print("\n== PLAN — workload intake (content-addressed) ==")
        code = b"def main(inputs):\n    # sovereign compute: 6*7 + len(inputs)\n    return {'result': 6*7}\n"
        h = "sha256:" + hashlib.sha256(code).hexdigest()
        b64 = base64.b64encode(code).decode()
        wl = {
            "protocol_version":"rtc/v0",
            "id": generate_ulid(),
            "author_public_key": node["public_key"],
            "kind":"python_function",
            "requirements":{"time_limit_s":10,"max_cost_credits":0,"network":"none","cpu":{"min_cores":1}},
            "artifact":{"kind":"inline","hash":h,"inline_b64":b64},
            "outputs":{"required":[{"name":"result","kind":"json"}]},
            "verification":{"strategies":["deterministic"],"quorum":"all_equal"},
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00","Z"),
        }
        runner = WorkloadRunner(data)
        wl = runner.submit(wl)
        print(f"Workload {wl['id']} artifact {wl['artifact']['hash'][:16]}...")

        print("\n== AUTHORIZATION — policy decision ==")
        pe = PolicyEngine(data)
        pe.save_policy({"default":"deny","allowlist":[h],"human_approval_for":[],"max_time_s":60,"allowed_runtimes":["python_function"]})
        auth = runner.authorize(wl["id"])
        print(f"Decision {auth['decision']} matched {auth['policy_matched']} granted={auth.get('granted_capabilities')}")

        print("\n== APPROVAL — (not needed; already granted) ==")
        print("No human approval required for allowlisted artifact")

        print("\n== EXECUTION — sandbox run ==")
        execution, evidence = runner.execute(wl["id"])
        print(f"Execution {execution['id']} status={execution['status']} metering={execution['metering']}")
        print(f"Output hashes {execution['output_hashes']}")

        print("\n== OBSERVATION — metering ==")
        print(json.dumps(execution["metering"], indent=2))

        print("\n== EVIDENCE — signed, hash-chained ==")
        print(f"Evidence {evidence['id']} hash={evidence['hash']} prev={evidence['prev_hash'][:8]}... sig={evidence['signature'][:24]}...")

        print("\n== VERIFICATION — chain + sig ==")
        from rtc.ledger.ledger import Ledger
        errs = Ledger(data).verify_chain(node["public_key"])
        print("Chain verify:", "ok" if not errs else errs)

        print("\n== ARTIFACT — output hash ==")
        print(evidence["output_hashes"])

        print("\n== AUDIT — hash-chained ==")
        audit = Ledger(data).list_audit()
        print(f"Audit records {len(audit)} last outcome={audit[-1]['outcome']}")

        print("\n== EXPORT — offline bundle ==")
        bundle = tmp / "bundle"
        runner.export_bundle(bundle)
        print("Bundle", sorted(p.name for p in bundle.iterdir()))
        print("  evidence.jsonl:", (bundle/"evidence.jsonl").read_text().splitlines()[0][:80]+"...")
        print("  node.json signature:", json.loads((bundle/"node.json").read_text())["signature"][:24]+"...")

        print("\n== AIR-GAPPED VERIFY — copy bundle without private key ==")
        bundle2 = tmp / "bundle2"
        shutil.copytree(bundle, bundle2)
        # prove private key not in bundle
        assert not (bundle2/"identity.key").exists()
        errs = verify_bundle(bundle2)
        if not errs:
            print("✓ bundle verified air-gapped (public material only)")
        else:
            print("✗ failed", errs)
            raise SystemExit(1)

        print("\n== SANDBOX LIMITATION ==")
        print("SubprocessSandbox kind=subprocess — NOT isolated. Host filesystem/env shared. Use Docker/Podman for untrusted.")

        print("\nDemo complete — REQUEST → AUDIT verified.")

if __name__ == "__main__":
    demo()
