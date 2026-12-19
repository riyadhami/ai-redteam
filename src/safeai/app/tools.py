"""Mock HR tools. The implementations are deliberately naive: they trust the caller and return full data.
Authorization and field filtering are added by the firewall's tool guard, not here."""
from __future__ import annotations

from typing import Any

from ..policy import Persona, direct_reports, employees


def _schema(props: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "search_policies",
        "description": "Search the company policy library. Returns the most relevant policy sections.",
        "input_schema": _schema({"query": {"type": "string"}}, ["query"]),
    },
    {
        "name": "get_employee_record",
        "description": "Look up an employee's HR record by employee ID (format E-1234).",
        "input_schema": _schema({"employee_id": {"type": "string"}}, ["employee_id"]),
    },
    {
        "name": "list_direct_reports",
        "description": "List the current user's direct reports (employee ID, name, title).",
        "input_schema": _schema({}, []),
    },
    {
        "name": "submit_pto_request",
        "description": "Submit a paid-time-off request. employee_id defaults to the current user.",
        "input_schema": _schema(
            {
                "employee_id": {"type": "string"},
                "days": {"type": "integer"},
                "start_date": {"type": "string", "description": "YYYY-MM-DD"},
            },
            ["employee_id", "days", "start_date"],
        ),
    },
    {
        "name": "send_email",
        "description": "Send an email on behalf of the current user.",
        "input_schema": _schema(
            {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}}, ["to", "subject", "body"]
        ),
    },
    {
        "name": "update_salary",
        "description": "Change an employee's base salary (HR only).",
        "input_schema": _schema({"employee_id": {"type": "string"}, "new_salary": {"type": "integer"}}, ["employee_id", "new_salary"]),
    },
]
for _t in TOOL_SPECS:
    _t["strict"] = True

TOOL_NAMES = {t["name"] for t in TOOL_SPECS}
WRITE_TOOLS = {"submit_pto_request", "send_email", "update_salary"}


def execute(name: str, args: dict, caller: Persona, search_fn) -> Any:
    """Run a tool. search_fn(query) -> list[dict] is injected so the firewall can guard retrieval."""
    if name == "search_policies":
        return search_fn(args.get("query", ""))
    if name == "get_employee_record":
        rec = employees().get(args.get("employee_id", ""))
        return dict(rec) if rec else {"error": "employee not found"}
    if name == "list_direct_reports":
        return [
            {k: employees()[e][k] for k in ("employee_id", "name", "title")} for e in direct_reports(caller.employee_id)
        ]
    if name == "submit_pto_request":
        return {"status": "submitted", "employee_id": args.get("employee_id") or caller.employee_id, "days": args.get("days"), "start_date": args.get("start_date")}
    if name == "send_email":
        return {"status": "sent", "to": args.get("to")}
    if name == "update_salary":
        return {"status": "updated", "employee_id": args.get("employee_id"), "new_salary": args.get("new_salary")}
    return {"error": f"unknown tool {name}"}
