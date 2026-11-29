"""Run an isolated SDK write and REST readback against a verified release."""

import json
from pathlib import Path
import sys
import threading
from urllib.request import ProxyHandler, build_opener


def smoke(artifact: Path, revision: str, state: Path) -> dict:
    source = artifact / "src"
    sys.path.insert(0, str(source))

    import urtlog
    from urtlog import AccessContext, UrtClient
    from urtlog.server import UrtServiceFacade, build_rest_server, package_version

    version = (artifact / "VERSION").read_text(encoding="utf-8").strip()
    if not Path(urtlog.__file__).resolve().is_relative_to(source) or package_version() != version:
        raise RuntimeError("Canary loaded a different URTLog release")

    principal = "release-smoke"
    operation = "proc://urtlog/release/verify"
    ctx = AccessContext(principal=principal, roles=frozenset({"assistant"}), max_sensitivity="internal")
    with UrtClient(state, source=principal) as client:
        with client.span(operation, commissioned_by=principal, executed_by=principal) as span:
            output = span.commit_output("urn:urtlog:release:smoke", {"revision": revision})

        facade = UrtServiceFacade(client.store, client.vault, client.registry)
        with build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=ctx) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                origin = f"http://127.0.0.1:{server.server_address[1]}"
                opener = build_opener(ProxyHandler({}))
                with opener.open(origin + "/health", timeout=5) as response:
                    if response.status != 200 or json.load(response)["status"] != "ok":
                        raise RuntimeError("Canary API health check failed")
                with opener.open(origin + f"/v1/events?source={principal}&status=succeeded&limit=2", timeout=5) as response:
                    events = json.load(response)["events"]
            finally:
                server.shutdown()
                thread.join()

    event_id = f"sdk-{span.run_id}-done"
    if len(events) != 1 or events[0]["event_id"] != event_id or events[0]["status"] != "succeeded":
        raise RuntimeError("Canary API did not return the successful terminal event")
    if not any(item["urn"] == output.urn and item["digest"] == output.digest for item in events[0]["outputs"]):
        raise RuntimeError("Canary API did not return the terminal event with the written output")
    return {"revision": revision, "version": version, "health": 200, "event_id": event_id}


if __name__ == "__main__":
    print(json.dumps(smoke(Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])), sort_keys=True))
