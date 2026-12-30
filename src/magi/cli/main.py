"""The `magi` command line: its groups, and the order of its root commands as `magi --help` lists them. The commands
live in the `*_cmd` modules and in the operator's command registry."""
from __future__ import annotations

import os

import typer

app = typer.Typer(no_args_is_help=True, add_completion=False, help="magi — operator CLI of MAGI, a security-assessment harness")


# Every file a magi process creates (ledgers, logs, findings, deliverables, transcripts) is the operator's alone.
@app.callback()
def _private_files() -> None:
    os.umask(0o077)


state_app = typer.Typer(no_args_is_help=True, help="Engagement control state (SQLite event store).")
app.add_typer(state_app, name="state")
eng_app = typer.Typer(no_args_is_help=True, help="Engagement files (engagement.yaml, kinds of work, target owners).")
app.add_typer(eng_app, name="engagement")
pod_app = typer.Typer(no_args_is_help=True, help="Engagement pods: the Exegol container of an engagement.")
app.add_typer(pod_app, name="pod")
rt_app = typer.Typer(no_args_is_help=True, help="Runtime: the runners (update, restart, prune), bindings, cool-downs, pins.")
app.add_typer(rt_app, name="runtime")
conform_app = typer.Typer(no_args_is_help=True, help="The model test of every binding, as one job; "
                                                     "`magi runtime conform` runs it here, whole or in part.")
app.add_typer(conform_app, name="conform")
stack_app = typer.Typer(no_args_is_help=True, help="The compose stack, through the host agent.")
app.add_typer(stack_app, name="stack")
wrapper_app = typer.Typer(no_args_is_help=True, help="The host's Exegol wrapper, through the host agent.")
app.add_typer(wrapper_app, name="wrapper")
gateway_app = typer.Typer(no_args_is_help=True, help="The gateways the pods' traffic leaves by.")
app.add_typer(gateway_app, name="gateway")
scope_app = typer.Typer(no_args_is_help=True, help="The declared scope and operator rules for destinations outside it.")
app.add_typer(scope_app, name="scope")
cred_app = typer.Typer(no_args_is_help=True, help="Provided credentials (roe.provided_credentials).")
app.add_typer(cred_app, name="cred")
cleanup_app = typer.Typer(no_args_is_help=True, help="The loose ends a run left on its targets (cleanup items).")
app.add_typer(cleanup_app, name="cleanup")
goal_app = typer.Typer(no_args_is_help=True, help="The engagement's goals: state, reword, withdraw, reopen, confirm, "
                                                  "declare met.")
app.add_typer(goal_app, name="goal")
findings_app = typer.Typer(no_args_is_help=True, help="Findings: import the accepted findings of another engagement as leads.")
app.add_typer(findings_app, name="findings")
finding_app = typer.Typer(no_args_is_help=True, help="An accepted finding: give it another severity, send it back to its "
                                                     "author.")
app.add_typer(finding_app, name="finding")
report_app = typer.Typer(no_args_is_help=True, help="Reports: render another cut of the ledger.")
app.add_typer(report_app, name="report")
inventory_app = typer.Typer(no_args_is_help=True, help="The inventory: read it, make its assets targets.")
app.add_typer(inventory_app, name="inventory")
lead_app = typer.Typer(no_args_is_help=True, help="Leads: open one on a coverage row.")
app.add_typer(lead_app, name="lead")
facet_app = typer.Typer(no_args_is_help=True, help="A row's facets: rule on them, reopen them, clear the planner's "
                                                   "rank.")
app.add_typer(facet_app, name="facet")
eval_app = typer.Typer(no_args_is_help=True, help="Runs compared: what each came to, and whether a change shows.")
app.add_typer(eval_app, name="eval")
config_app = typer.Typer(no_args_is_help=True, help="Pilot roles, bindings and runners in harness.yaml (applied live).")
app.add_typer(config_app, name="config")
audit_app = typer.Typer(no_args_is_help=True, help="The operator audit trail (<engagements>/.audit.jsonl).")
app.add_typer(audit_app, name="audit")

# side-effect imports: register the sub-app commands
from . import engagement_cmd, host_cmd, run_cmd, state_cmd  # noqa: F401

# `magi --help` lists the commands in this order
app.command("run")(run_cmd.run)
app.command("turns", hidden=True)(run_cmd.turns)
app.command("agent")(host_cmd.agent)
app.command("web")(host_cmd.web)
app.command("status")(run_cmd.status)
app.command("gates")(run_cmd.gates)
app.command("ls")(engagement_cmd.ls)

# the operator command registry: `magi <command>` (two-word names in their sub-app: `magi scope rule`, `magi pod up`)
from .registry import register as _register_commands

_register_commands(app, {"scope": scope_app, "pod": pod_app, "gateway": gateway_app, "cred": cred_app, "cleanup": cleanup_app, "goal": goal_app,
                         "finding": finding_app, "findings": findings_app, "report": report_app,
                         "inventory": inventory_app, "lead": lead_app,
                         "facet": facet_app, "runtime": rt_app, "conform": conform_app, "stack": stack_app,
                         "wrapper": wrapper_app, "audit": audit_app})

if __name__ == "__main__":
    app()
