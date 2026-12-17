"""Decide whether one piece of SQL only reads data. Anything we cannot prove is a read is a write.

The text is parsed into a tree with sqlglot and the tree is checked, never the raw text, so
comments, string literals and odd spacing cannot fool it. The rule order is the contract.
"""

import logging

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

from gatekeeper.models import SqlVerdict

# Functions that are not writes themselves but must never run on a "read" path: they sleep, change
# settings or counters, or read files and servers outside the database.
DENIED_FUNCTIONS = frozenset(
    {
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_sleep",
        "pg_sleep_for",
        "pg_sleep_until",
        "set_config",
        "pg_reload_conf",
        "pg_rotate_logfile",
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "pg_stat_file",
        "nextval",
        "setval",
        "pg_advisory_lock",
        "pg_advisory_xact_lock",
        "txid_current",
    }
)
DENIED_FUNCTION_PREFIXES = ("lo_", "dblink")
UNSUPPORTED_COMMANDS = frozenset({"COPY", "LISTEN", "NOTIFY", "UNLISTEN"})
MODIFYING_NODES = (exp.Insert, exp.Update, exp.Delete, exp.Merge, exp.Create, exp.Drop, exp.Alter)

# When sqlglot falls back to a plain command it logs the statement itself. SQL text must never
# reach our logs, so only real errors from the library are let through.
logging.getLogger("sqlglot").setLevel(logging.ERROR)


def classify(sql: str) -> SqlVerdict:
    """Return ("read" | "write" | "control" | "unsupported", short reason)."""
    if not sql.strip():
        return "control", "empty"

    try:
        parsed = sqlglot.parse(sql, dialect="postgres")
    except SqlglotError, RecursionError:
        # The error message would contain the SQL, so it is not logged or returned.
        return "write", "parse_error"

    statements = [statement for statement in parsed if statement is not None]
    if not statements:
        return "control", "comment_only"
    if len(statements) > 1:
        return "write", "multiple_statements"
    statement = statements[0]

    if isinstance(statement, exp.Copy):
        return "unsupported", "copy"
    if isinstance(statement, exp.Command):
        command = str(statement.this).upper()
        if command in UNSUPPORTED_COMMANDS:
            return "unsupported", command.lower()
        if command == "SHOW":
            return "read", "show"
    if isinstance(statement, exp.Transaction | exp.Commit | exp.Rollback):
        return "control", "transaction"

    if not isinstance(statement, exp.Select):
        return "write", "not_select"
    if statement.args.get("into"):
        return "write", "select_into"
    if statement.args.get("locks"):
        return "write", "locking_clause"
    if statement.find(*MODIFYING_NODES) is not None:
        return "write", "modifying_cte"

    for function in statement.find_all(exp.Func):
        if isinstance(function, exp.Anonymous):
            name = function.name.lower()
        else:
            name = function.sql_name().lower()
        if name in DENIED_FUNCTIONS or name.startswith(DENIED_FUNCTION_PREFIXES):
            return "write", "denylisted_function"

    return "read", "plain_select"
