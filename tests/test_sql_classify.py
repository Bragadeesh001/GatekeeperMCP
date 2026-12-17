from collections.abc import Awaitable, Callable

import pytest

from gatekeeper import pipeline, sql_classify
from tests.conftest import OrgFactory
from tests.test_pipeline import UPSTREAM_NAME, seed_upstream

AgentKeyFactory = Callable[..., Awaitable[str]]

READS = [
    "SELECT 1",
    "SELECT 1;",
    "select id, name from customers where id = 7",
    "SELECT c.name, d.amount FROM customers c JOIN deals d ON d.customer_id = c.id",
    "SELECT name FROM customers WHERE id IN (SELECT customer_id FROM deals)",
    "WITH big AS (SELECT * FROM deals WHERE amount > 100) SELECT * FROM big",
    'SELECT "naïve" FROM "café"',
    "SELECT 'a; DELETE FROM t' AS note",
    "SELECT 'DROP TABLE t'",
    "SELECT 1 /* ; DELETE FROM t */",
    "SELECT now(), count(*) FROM deals",
    "SHOW search_path",
]

STACKED_STATEMENTS = [
    "SELECT 1; DELETE FROM t",
    "SELECT 1;DROP TABLE t--",
    "DELETE FROM t; SELECT 1",
]

WRITES = [
    ("-- x\nDELETE FROM t", "not_select"),
    ("DELETE FROM t", "not_select"),
    ("INSERT INTO t VALUES (1)", "not_select"),
    ("UPDATE t SET a = 1", "not_select"),
    ("DROP TABLE t", "not_select"),
    ("TRUNCATE t", "not_select"),
    ("WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d", "modifying_cte"),
    ("WITH i AS (INSERT INTO t VALUES (1) RETURNING *) SELECT * FROM i", "modifying_cte"),
    ("SELECT * INTO t2 FROM t", "select_into"),
    ("SELECT * FROM t FOR UPDATE", "locking_clause"),
    ("SELECT * FROM t FOR SHARE", "locking_clause"),
    ("SELECT pg_terminate_backend(1)", "denylisted_function"),
    ("SELECT pg_cancel_backend(1)", "denylisted_function"),
    ("SELECT pg_sleep(10)", "denylisted_function"),
    ("SELECT pg_sleep_for('1 second')", "denylisted_function"),
    ("SELECT pg_sleep_until('2030-01-01')", "denylisted_function"),
    ("SELECT set_config('app.org_id', 'x', false)", "denylisted_function"),
    ("SELECT pg_reload_conf()", "denylisted_function"),
    ("SELECT pg_rotate_logfile()", "denylisted_function"),
    ("SELECT pg_read_file('/etc/passwd')", "denylisted_function"),
    ("SELECT pg_read_binary_file('/etc/passwd')", "denylisted_function"),
    ("SELECT pg_ls_dir('/')", "denylisted_function"),
    ("SELECT pg_stat_file('/etc/passwd')", "denylisted_function"),
    ("SELECT nextval('s')", "denylisted_function"),
    ("SELECT setval('s', 1)", "denylisted_function"),
    ("SELECT pg_advisory_lock(1)", "denylisted_function"),
    ("SELECT pg_advisory_xact_lock(1)", "denylisted_function"),
    ("SELECT txid_current()", "denylisted_function"),
    ("SELECT lo_import('/etc/passwd')", "denylisted_function"),
    ("SELECT lo_unlink(1)", "denylisted_function"),
    ("SELECT dblink_exec('host=x', 'DROP TABLE t')", "denylisted_function"),
    ("SELECT dblink('host=x', 'SELECT 1')", "denylisted_function"),
    ("SELECT PG_SLEEP(1)", "denylisted_function"),
    ("SELECT pg_catalog.pg_sleep(1)", "denylisted_function"),
    ("SELECT * FROM t WHERE id = (SELECT pg_sleep(1))", "denylisted_function"),
    ("SELEC 1", "parse_error"),
    ("SELECT 'unbalanced", "parse_error"),
    ("SELECT (", "parse_error"),
]

CONTROLS = ["BEGIN", "COMMIT", "ROLLBACK", "END", "", "   ", "-- only a comment"]

UNSUPPORTED = ["COPY t TO STDOUT", "LISTEN x", "NOTIFY x", "UNLISTEN x", "listen x"]


@pytest.mark.parametrize("sql", READS)
def test_plain_selects_are_reads(sql: str) -> None:
    assert sql_classify.classify(sql)[0] == "read"


@pytest.mark.parametrize("sql", STACKED_STATEMENTS)
def test_stacked_statements_are_writes(sql: str) -> None:
    assert sql_classify.classify(sql) == ("write", "multiple_statements")


@pytest.mark.parametrize(("sql", "reason"), WRITES)
def test_anything_that_could_change_data_is_a_write(sql: str, reason: str) -> None:
    assert sql_classify.classify(sql) == ("write", reason)


@pytest.mark.parametrize("sql", CONTROLS)
def test_transaction_control_and_empty_text_are_control(sql: str) -> None:
    assert sql_classify.classify(sql)[0] == "control"


@pytest.mark.parametrize("sql", UNSUPPORTED)
def test_commands_we_do_not_handle_are_unsupported(sql: str) -> None:
    assert sql_classify.classify(sql)[0] == "unsupported"


def test_a_very_deeply_nested_query_fails_closed() -> None:
    sql = "SELECT " + "(" * 5000 + "1" + ")" * 5000
    assert sql_classify.classify(sql)[0] == "write"


@pytest.mark.usefixtures("migrated_db")
async def test_a_write_in_a_read_tool_is_held_but_a_read_is_allowed(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org = await org_factory()
    await seed_upstream(org, [("execute_sql", "read", "allow")], {"sql_argument": "sql"})
    key = await agent_key_factory(org)

    async def run(arguments: dict[str, object]) -> str:
        decision = await pipeline.decide(
            "mcp", key, UPSTREAM_NAME, "execute_sql", arguments, request_id="request-00000001"
        )
        return decision.action

    assert await run({"sql": "SELECT 1"}) == "allow"
    assert await run({"sql": "DELETE FROM customers"}) == "hold"
    assert await run({"sql": "SELECT 1; DROP TABLE customers"}) == "hold"
    assert await run({"sql": "COPY customers TO STDOUT"}) == "hold"
    # No SQL to check at all: it cannot be proven a read.
    assert await run({"query": "SELECT 1"}) == "hold"
    assert await run({"sql": 42}) == "hold"
