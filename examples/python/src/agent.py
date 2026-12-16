"""A Python agent's tools, governed by `agentsafe proxy`.

The tools are plain functions over the standard library: no SDK, no
framework, no model, nothing to install. Each one sends its write to the
gateway instead of the API, and turns the gateway's answer into the result a
model reads: what happened, whether it ran, the dossier that records why, and
whether trying again could ever help. LangGraph, the OpenAI Agents SDK and
CrewAI each accept a function like these as a tool unchanged
(docs/frameworks/python.md).

The agent supplies only what the model proposed: which order, which amount.
The gateway binds the rest (the tenant, the actor, the target, the expiry)
from its own configuration, so nothing here can widen what is authorized.

Run by src/Index.ts, which starts the gateway and a recording target on
loopback and checks what reached the target. Run on its own:

    python3 agent.py http://127.0.0.1:8080 session

All identities and records are synthetic.
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, Optional, Tuple

TIMEOUT_SECONDS = 15

# Resume tokens for held actions, kept by the host and never shown to the model.
# A token is a capability over the hold: whoever holds it can ask the gateway
# to resume. The model gets the dossier and the instruction; the host keeps this.
HELD: Dict[str, str] = {}


class Gateway:
    """Where the agent's writes go: the gateway, never the API itself."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")

    def send(
        self, method: str, path: str, body: Optional[Dict[str, Any]] = None
    ) -> Tuple[int, Dict[str, str], Any]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(self.base_url + path, data=data, method=method)
        if data is not None:
            request.add_header("content-type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                return response.status, _headers(response.headers), _json(response.read())
        except urllib.error.HTTPError as error:
            # 202, 403, 503: the gateway's own answers are not failures of the call.
            return error.code, _headers(error.headers), _json(error.read())


def _headers(headers: Any) -> Dict[str, str]:
    return {name.lower(): value for name, value in headers.items()}


def _json(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8")) if raw else None
    except ValueError:
        return raw.decode("utf-8", "replace")


def governed_result(status: int, headers: Dict[str, str], body: Any) -> Dict[str, Any]:
    """The gateway's answer as a tool result: facts first, then what to do next.

    `executed` is True when the request reached the target, False when it did
    not, and None when nobody can know; `retry` says whether trying again could
    help: "never", "after-approval", "later" or "reconcile".
    """
    execution = headers.get("agentsafe-execution", "")
    facts = body if isinstance(body, dict) else {}
    dossier = headers.get("agentsafe-dossier-id") or facts.get("dossier_id")
    intent_hash = headers.get("agentsafe-intent-hash") or facts.get("intent_hash")

    if execution in ("FORWARDED", "PASSTHROUGH"):
        result: Dict[str, Any] = {
            "state": headers.get("agentsafe-decision", execution),
            "executed": True,
            "target_status": status,
            "result": body,
        }
        if execution == "FORWARDED":
            result.update(dossier_id=dossier, intent_hash=intent_hash, retry="never")
            result["message"] = (
                "Done, once. Repeating it is a new action and needs a new decision."
                if 200 <= status < 300
                else f"The target answered {status}. It was sent once; do not resend it."
            )
        return result

    state = facts.get("state") or headers.get("agentsafe-state") or "ERROR"
    base: Dict[str, Any] = {
        "state": state,
        "dossier_id": dossier,
        "intent_hash": intent_hash,
        "reasons": facts.get("reason_codes", []),
    }
    if state == "ESCALATE":
        token = facts.get("resume_token")
        if isinstance(token, str) and isinstance(facts.get("intent_id"), str):
            HELD[facts["intent_id"]] = token
        return {
            **base,
            "executed": False,
            "retry": "after-approval",
            "message": (
                "Held for a person to approve this exact action. Do not retry it or "
                "change it to get around the hold; tell the user it is waiting for approval."
            ),
        }
    if state == "BLOCK":
        return {
            **base,
            "executed": False,
            "retry": "never",
            "message": (
                "Refused by policy. Nothing was sent. Do not retry it or split it "
                "into smaller actions; tell the user it was refused and why."
            ),
        }
    if execution == "INDETERMINATE":
        return {
            **base,
            "executed": None,
            "retry": "reconcile",
            "message": (
                "Sent, and no answer came back: it may have happened. Do not send it "
                "again; ask the user to check the order before anything else."
            ),
        }
    if state in ("AUTHORITY_UNAVAILABLE", "EXPOSURE_UNAVAILABLE"):
        after = headers.get("retry-after", "5")
        return {
            **base,
            "executed": False,
            "retry": "later",
            "retry_after_seconds": int(after) if after.isdigit() else 5,
            "message": "Not sent: the decision could not be made right now. It is safe to try once more later.",
        }
    return {
        **base,
        "executed": False,
        "retry": "never",
        "message": f"Not sent ({status}). Tell the user what the reasons say.",
    }


def make_tools(gateway: Gateway) -> Dict[str, Any]:
    """The agent's tools. Hand these functions to the framework as they are."""

    def refund_order(order_id: str, amount: float) -> Dict[str, Any]:
        """Refund part or all of an order, in the order's currency."""
        return governed_result(
            *gateway.send("POST", f"/orders/{order_id}/refunds", {"amount": amount})
        )

    def get_order(order_id: str) -> Dict[str, Any]:
        """Read an order. Reads are not consequential and pass through."""
        return governed_result(*gateway.send("GET", f"/orders/{order_id}"))

    return {"refund_order": refund_order, "get_order": get_order}


# What a model would call in each session, played without a model so the run
# is the same every time.
SESSIONS = {
    "session": [
        ("refund_order", {"order_id": "A-1001", "amount": 50}),
        ("refund_order", {"order_id": "A-1002", "amount": 500}),
        ("refund_order", {"order_id": "A-1003", "amount": 5000}),
        ("get_order", {"order_id": "A-1004"}),
    ],
    "outage": [
        ("refund_order", {"order_id": "A-1005", "amount": 50}),
    ],
}


def main(argv: list) -> int:
    if len(argv) != 3 or argv[2] not in SESSIONS:
        sys.stderr.write("usage: agent.py <gateway url> <session|outage>\n")
        return 2
    tools = make_tools(Gateway(argv[1]))
    for name, arguments in SESSIONS[argv[2]]:
        result = tools[name](**arguments)
        print(json.dumps({"tool": name, "arguments": arguments, "result": result}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
